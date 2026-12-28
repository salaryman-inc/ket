import assert from "node:assert/strict";
import { configure, tool } from "../../examples/pure-agent-swarm/model.mjs";

export function provider(options, send = fetch, env = process.env) {
  const { provider, model, mock, input, output } = options;
  if (mock) return null;
  // Capture only the selected credential before entering the clean workspace.
  const args = ["--provider", provider, "--model", model];
  const auth = { [provider.toUpperCase() + "_API_KEY"]: env[provider.toUpperCase() + "_API_KEY"] };
  configure(args, send, auth);
  return (usage, task, transcript, tools) =>
    configure(
      args,
      async (...args) => {
        const response = await send(...args);
        if (response.ok) {
          const { usage: u } = await response.clone().json();
          const a = u.prompt_tokens ?? u.input_tokens,
            b = u.completion_tokens ?? u.output_tokens;
          assert(Number.isSafeInteger(a) && Number.isSafeInteger(b));
          usage.tokens += a + b;
          usage.usd += (a * input + b * output) / 1e6;
        }
        return response;
      },
      auth,
    )(task, transcript, tools);
}

export const meter = () => ({ tokens: 0, usd: 0 });
export async function edit(model, usage, job, context, feedback) {
  const edits = feedback ? job.repair : job.edits;
  if (!model) return edits;
  const fields = Object.fromEntries(Object.keys(edits).map((name) => [name, "Return expression for " + name]));
  const result = await model(
    usage,
    {
      intent: job.intent,
      instructions:
        "Supply only arithmetic expressions with x, integer literals, + - * ( ), calls to core or moved if present, and factor only in updated core. Preserve concurrent requirements. The host supplies declarations and the requested signature.",
    },
    [{ context, feedback }],
    [tool("implement", "Implement each named function", fields)],
  );
  assert.deepEqual(Object.keys(result.args).sort(), Object.keys(fields).sort());
  return result.args;
}
