import assert from "node:assert/strict";
import { parseArgs } from "node:util";

const providers = {
  openai: ["OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions"],
  gemini: ["GEMINI_API_KEY", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"],
  anthropic: ["ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/messages"],
};

// Each turn is a fresh request. Only the task, public tool schemas and this worker's
// transcript cross the provider boundary. No provider-side conversation is needed.
export function configure(args, send = fetch, env = process.env) {
  const { values: { mock, provider, model } } = parseArgs({
    args, options: { mock: { type: "boolean" }, provider: { type: "string" }, model: { type: "string" } },
  });
  if (mock && !provider && !model) return null;
  assert(!mock && Object.hasOwn(providers, provider) && model,
    "Use --mock or --provider openai|anthropic|gemini --model MODEL");
  const [variable, url] = providers[provider];
  const key = env[variable];
  assert(key, "Set " + variable);
  const anthropic = provider === "anthropic";
  let tokens = 0;
  let turns = 0;
  return async (task, transcript, tools) => {
    const messages = [{ role: "user", content: JSON.stringify({ task, transcript }) }];
    const headers = { "Content-Type": "application/json" };
    const body = { model, messages };
    if (anthropic) {
      headers["x-api-key"] = key;
      headers["anthropic-version"] = "2023-06-01";
      body.max_tokens = 1024;
      body.tool_choice = { type: "any", disable_parallel_tool_use: true };
      body.tools = tools.map(({ name, description, parameters }) => ({ name, description, input_schema: parameters }));
    } else {
      headers.Authorization = "Bearer " + key;
      body.tool_choice = "required";
      body.tools = tools.map(tool => ({ type: "function", function: tool }));
      if (provider === "openai") {
        body.store = false;
        body.parallel_tool_calls = false;
      }
    }
    const response = await send(url, {
      method: "POST", headers, body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(45000),
    });
    if (!response.ok) throw Error(provider + " returned HTTP " + response.status);
    const result = await response.json();
    const usage = result.usage;
    tokens += usage.total_tokens ?? usage.input_tokens + usage.output_tokens;
    const calls = anthropic ? result.content.filter(c => c.type === "tool_use")
      : result.choices[0].message.tool_calls.map(c => c.function);
    assert.equal(calls.length, 1, "Expected one tool per turn");
    const [call] = calls;
    assert(tools.some(t => t.name === call.name), "Unexpected tool " + call.name);
    console.log(provider, "turn", ++turns, call.name, "total tokens", tokens);
    return { name: call.name, args: anthropic ? call.input : JSON.parse(call.arguments) };
  };
}

export function tool(name, description, fields = {}) {
  return {
    name, description, parameters: {
      type: "object", additionalProperties: false, required: Object.keys(fields),
      properties: Object.fromEntries(Object.entries(fields).map(([key, description]) => [key, { type: "string", description }])),
    },
  };
}
