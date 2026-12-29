# Authenticated MCP Fixed-Task Replay & TypeScript SDK Harness

Measures end-to-end objective-to-verified-change latency, first useful feedback, model turns, tool calls, underlying round trips, tokens, cost, and separated client/server phase timings for `@ket/agent` (`sdk/typescript`) and direct `ket agent-proxy` across both fine-grained and grouped MCP tool workflows with controlled loopback-only latency injection.

## Quick deterministic CI run (offline, zero paid calls)

```sh
cargo build --locked -p ket-cli -p ket-lang-ts -p ket-lang-python -p ket-lang-svelte
npm ci --prefix sdk/typescript --ignore-scripts
node --test benchmarks/mcp-latency/suite.test.mjs
KET_BIN=target/debug/ket node benchmarks/mcp-latency/run.mjs --mock --out target/mcp-latency
node benchmarks/mcp-latency/verify.mjs target/mcp-latency
node --test benchmarks/mcp-latency/resumable.test.mjs
KET_BIN=target/debug/ket node benchmarks/mcp-latency/resumable.mjs --mock --latency 0,10,50 --runs 3 --out target/mcp-resumable
```

For release-mode measurements, build with `--release` and pass `KET_BIN=target/release/ket --latency 0,10,50 --samples 5 --runs 3`.

## Optional budgeted live Suite C runs

Live mode is opt-in and never runs in CI. Always pass explicit rate flags and hard budget caps (`--max-usd`, `--max-tokens`):

```sh
KET_BIN=target/release/ket node benchmarks/mcp-latency/run.mjs \
  --provider openai --model "$MODEL" \
  --input "$INPUT_USD_PER_M" --output "$OUTPUT_USD_PER_M" \
  --max-usd 0.25 --max-tokens 25000 \
  --latency 0,10,50 --runs 1 --samples 3 \
  --out target/mcp-latency-live
```

## Outcome equivalence and security invariants

- Every replay runs against a fresh signed workspace with a scoped ML-DSA-87 certificate (`allowed_modules: ["src__pricing"]` for the single-module task, and `allowed_modules` / `allowed_read_modules: ["src__pricing", "src__orders", "src__billing"]` for the cross-module task with `src/internal_audit.ts` hidden).
- Controlled latency injection binds strictly to `127.0.0.1:0` and forwards only to `127.0.0.1:<daemon_port>`, never exposing loopback services.
- `fine-grained`, `grouped`, and `grouped-context` runs (plus `single-item` vs `grouped-context` cross-module runs) must pass the private TypeScript evaluation oracle and converge to the identical normalized outcome SHA-256 hash and Frontier Merkle root.
- Outputs are strictly redacted (no tokens, private keys, or local paths).
