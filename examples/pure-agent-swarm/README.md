# Pure MCP agent swarm

From the repository root on Linux or macOS, run

```sh
examples/pure-agent-swarm/run --mock
```

Use Node.js 24+, npm, the workspace Rust toolchain and a working Ket witness sandbox (bubblewrap with user namespaces on Linux, Seatbelt on macOS). The launcher builds the locked CLI and installs the TypeScript SDK's pinned compiler if missing. Set `KET_BIN` to an absolute path to reuse a matching build. The first build may need network access. The mock makes no model calls and needs no credentials.

The runner copies five [TypeScript fixture](../../tests/fixtures/typescript/basic/) sources into a temporary workspace, creates fresh ML-DSA-87 keys outside it and starts a managed full-profile loopback daemon on a free port. It uses an isolated Ket home, enables the example's project runner and keeps OS sandboxing enabled. It closes proxies, stops the daemon and deletes the temporary directory on success or error. No Git repository, worktrees or existing Ket identity are required inside the demo.

## Follow the run

1. **Contract.** The read-only planner explores and searches the graph. A models worker lands the optional EU receipt field under `eu-vat`. Signed metadata carries ticket `VAT-20`.
2. **Parallel edits.** Four independent [SDK](../../sdk/typescript/) proxies search, read with context and dry-run surgical edits against F1. Orders labels the receipt and ledger signs the EU-prefixed payload. Those writes commute in either order. A deliberate pricing-to-ledger write must be rejected before the first landing.
3. **Collision.** Both pricing agents read the original tax function. One changes the rate and supplies a whole-euro witness. The other changes rounding. The runner orders those two commits so the rounding worker owns the conflict. It prints both rendered variants, checks `canSelfResolve` and calls `ket_resolve` using the rate variant and a rounding edit.
4. **Review.** The submitter signs Goal completion. The reviewer subscribes to `ket://tracks` over MCP SSE before submission. The submission RPC can stay open until verification finishes, so the runner processes notifications concurrently and inspects the durable Proposal events. It checks the [semantic range](../../docs/range-diffs.md) via the daemon equivalent of `ket diff staging..proposal:vat-staging --json`, compares authors and patch IDs with the revision and `ket_story`, and runs the VAT witness. The trusted host signs only an approval matching the reviewed endpoint, revision and destination. Ket handles integration automatically.

| Destination | Expected result |
| --- | --- |
| staging, revision 1 | A destination probe catches an order with a negative quantity. The failed revision stays open. The pricing worker adds a guard, reopening the Goal. The submitter signs completion again and revises the same slug. |
| staging, revision 2 | Review finishes first. The probe holds a five-second window after its assertions. Verification then unlocks integration. |
| qa | Verification finishes first. The runner checks that the Proposal stays open with only review outstanding before approving. |
| preview | This Track requires no approval. The submitter has destination authority and the review timestamp must stay null. |

The run asserts the actual gate timestamps, integrated events, complete membership on every Track, no outstanding superpositions or tentative work, and a passing `ket fsck` with seven signed entries. IDs, timing and disjoint commit order vary. An overloaded machine that misses the review window fails the ordering assertion. Use `ket doctor` to investigate sandbox failures.

## Live models

Set one provider key in your shell and set `MODEL` to a tool-capable model ID available to that account. Run one of these commands.

```sh
# OPENAI_API_KEY
examples/pure-agent-swarm/run --provider openai --model "$MODEL"
# ANTHROPIC_API_KEY
examples/pure-agent-swarm/run --provider anthropic --model "$MODEL"
# GEMINI_API_KEY
examples/pure-agent-swarm/run --provider gemini --model "$MODEL"
```

Live mode sends sample source, tool results and QA evidence to the selected provider and can incur charges. Review local changes to the sample before running. Each worker gets up to eight stateless requests to search, read, propose a replacement, retry failed checks and land the checked edit. QA gets one independent approval or rejection vote. The host logs turns and reported token totals. Planning, the collision schedule, resolution and the time-sensitive staging reviewer stay scripted. A rejection, incompatible edit, expired certificate or unexpected tool call stops the run. No live calls run in CI.

## Trust boundaries and reuse

- [workspace.mjs](workspace.mjs) keeps the issuer separate from the planner. Ket requires the issuer to cover all delegated modules. Its 15-minute certificate mints 12-minute, single-module, Goal-pinned worker certificates. The issuer never gets a proxy. Review and submission use distinct keys with no writable nodes. Only the reviewer can approve staging or QA.
- [workers.mjs](workers.mjs) exposes a small tool allowlist. Workers receive no shell, filesystem, keys, daemon token or environment. The trusted host owns the full-profile connection and supplies targets, tests and signing context. Keep that boundary when adapting the example.
- [model.mjs](model.mjs) adapts Anthropic Messages and the OpenAI-compatible Chat Completions endpoints. Run `node --test examples/pure-agent-swarm/model.test.mjs` for offline transport tests.
- [proposals.mjs](proposals.mjs) handles wakeups, review and approval. This short run reads a single journal page per wakeup. For long-running consumers, persist the cursor, drain subsequent pages and recover after reconnect as described in [Proposal workflows](../../docs/tracks-proposals-and-workflows.md).
