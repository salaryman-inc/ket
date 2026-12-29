# Authenticated MCP Latency & Objective-to-Verified-Change Study

This study benchmarks Ket's authenticated Model Context Protocol (MCP) transports, SDKs, and tool granularities across the 1k–1M node scale ladder and a fixed multi-symbol coding task (issue [#298](https://github.com/salaryman-inc/ket/issues/298), extending [#11](https://github.com/salaryman-inc/ket/issues/11) and [#205](https://github.com/salaryman-inc/ket/issues/205)).

Raw redacted release-mode data for all tables below is committed in:

- [`benchmarks/mcp-latency/results/sample-release-mcp-ladder.json`](../benchmarks/mcp-latency/results/sample-release-mcp-ladder.json) (1k, 10k, 50k, 100k, and 1M node release runs; 357 aggregated rows across 1,663 recorded trials)
- [`benchmarks/mcp-latency/results/sample-release-mcp-task.json`](../benchmarks/mcp-latency/results/sample-release-mcp-task.json) (release fixed-task fine-grained vs grouped replay and `@ket/agent` TypeScript SDK microbenchmarks across 0, 10, and 50 ms controlled loopback RTT)
- [`benchmarks/mcp-latency/results/sample-release-mcp-context.json`](../benchmarks/mcp-latency/results/sample-release-mcp-context.json) (release comparison for issue [#300](https://github.com/salaryman-inc/ket/issues/300): grouped multi-symbol & bounded `depth=1` context `ket_read` + atomic `changes` vs single-item workflows across single-module and cross-module tasks with restricted callers hidden, zero paid LLM calls)
- [`benchmarks/mcp-latency/results/sample-release-mcp-resumable.json`](../benchmarks/mcp-latency/results/sample-release-mcp-resumable.json) (release comparison for issue [#303](https://github.com/salaryman-inc/ket/issues/303): zero-poll scoped MCP subscriptions + `ket_changes` deltas vs unscoped full-reload across 0/10/50 ms controlled loopback RTT, zero paid LLM calls)
- [`benchmarks/mcp-latency/results/sample-release-proxy-concurrency.json`](../benchmarks/mcp-latency/results/sample-release-proxy-concurrency.json) (release concurrency sweep for issue [#301](https://github.com/salaryman-inc/ket/issues/301): single-client authenticated `ket agent-proxy` throughput, burst/request tail latency, `#300` grouped read concurrency, and head-of-line isolation across `--serialized` `c=1` and `--max-concurrent-reads` `c=2, 4, 8` at `0/10/50 ms` RTT)
- [`benchmarks/mcp-latency/results/sample-release-mcp-signed-overhead.json`](../benchmarks/mcp-latency/results/sample-release-mcp-signed-overhead.json) (release before/after comparison for issue [#302](https://github.com/salaryman-inc/ket/issues/302): compact `certRef` credential references, cross-frontier digest-verified `BindingContext` deltas, O(k) worker subgraph binding, lazy `Snapshot` status/UI materialization, and O(|touched|+|restricted|) info-flow/effect checks across 1k disk-seeded and 10k/50k/100k memory-seeded repositories, cold and warm, single-symbol and 3-symbol atomic batches, zero paid LLM calls)

## 1. Pinned Environment & Reproducible Commands

### Measured environment

| Field | Value |
| --- | --- |
| Ket version | `0.2.0` |
| Git base commit | `57a1d0a4ac80` |
| Build profile | `release` (`debug_assertions = false`, `opt-level = 3`, `lto = "thin"`) |
| Compiler / Runtime | `rustc 1.101.0`, Node `v26.15.1` |
| Platform | `macos-aarch64`, 16 CPUs, 64 GiB RAM, local APFS NVMe |
| Latency injection | Strictly loopback-only (`127.0.0.1:0` -> `127.0.0.1:<daemon_port>`); never binds external interfaces |
| Live paid LLM runs | None executed (scripted deterministic CI mode; live Suite C mode is strictly opt-in with explicit `--max-usd` / `--max-tokens` budget caps) |

### Building pinned release binaries

Release builds enforce compile-time SHA-512 pinning of standalone language workers via `KET_BUNDLED_LANGUAGE_DIGESTS`:

```sh
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust

KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(shasum -a 512 "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
```

### Reproducing the deterministic CI fixtures (fast, offline)

```sh
# Rust MCP CI fixture (60 nodes, all 6 transports, 0/10ms RTT, faults & timeouts)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --locked -p ket-cli --test bench_mcp

# Node/TypeScript fixed-task replay & @ket/agent CI fixture
npm ci --prefix sdk/typescript --ignore-scripts
node --test benchmarks/mcp-latency/suite.test.mjs
KET_BIN=target/debug/ket node benchmarks/mcp-latency/run.mjs --mock --out target/mcp-latency
node benchmarks/mcp-latency/verify.mjs target/mcp-latency
```

### Reproducing the full release-mode study

```sh
# 1k, 10k (disk-seeded) and 50k, 100k (memory-seeded daemon) release ladder
target/release/ket bench --suite mcp \
  --tiers 1000,10000,50000,100000 \
  --samples 5 --latency-ms 0,10,50 --concurrency 4,8 --timeout-ms 20000 \
  --out target/release-mcp-ladder

# 1M-node release tier (memory-seeded daemon)
target/release/ket bench --suite mcp \
  --tiers 1000000 \
  --samples 3 --latency-ms 0,10 --concurrency 4 --timeout-ms 30000 \
  --out target/release-mcp-1m

# Fixed-task fine-grained vs grouped replay + @ket/agent microbenchmarks (release)
KET_BIN=target/release/ket node benchmarks/mcp-latency/run.mjs \
  --mock --latency 0,10,50 --samples 5 --runs 3 \
  --out target/release-mcp-task
node benchmarks/mcp-latency/verify.mjs target/release-mcp-task

# Single-client agent-proxy bounded concurrent reads sweep (Issue #301, release)
target/release/ket bench --suite proxy-concurrency \
  --tiers 1000,10000 --samples 5 --latency-ms 0,10,50 --concurrency 1,2,4,8 \
  --out target/release-proxy-concurrency
```

### Optional budgeted live Suite C replay (opt-in only)

```sh
KET_BIN=target/release/ket node benchmarks/mcp-latency/run.mjs \
  --provider openai --model "$MODEL" \
  --input "$INPUT_USD_PER_M" --output "$OUTPUT_USD_PER_M" \
  --max-usd 0.25 --max-tokens 25000 \
  --latency 0,10,50 --runs 1 --samples 3 \
  --out target/release-mcp-task-live
```

## 2. Authorization & Control Labels

Controls with reduced authorization cost are explicitly labeled in every JSON row and table so they are never conflated with full-auth paths:

| System | Auth Label | Security Scope |
| --- | --- | --- |
| `stdio-unauth-control` | `control:stdio-no-read-sig-no-bearer` | Direct `ket serve --profile agent` over stdio; no bearer auth and no ML-DSA-87 read signature on `ping`/`search`/`read`. |
| `stdio-signed` | `full-auth:stdio+ml-dsa-87` | Direct `ket serve --profile agent` wrapped with `ket_agent::AgentSigner` (ML-DSA-87 cert + signed reads + 2-RT prepared/validated/signed lands). |
| `http-direct-unauth-control` | `control:http-bearer-no-read-sig` | Persistent loopback Streamable HTTP `/mcp` with bearer token and session ID, omitting per-request ML-DSA-87 read signing (isolates read signing cost). |
| `http-direct-signed` | `full-auth:http-bearer+ml-dsa-87` | Persistent loopback Streamable HTTP `/mcp` with bearer token, session ID, and full `AgentSigner` ML-DSA-87 signing. |
| `agent-proxy` | `full-auth:proxy-stdio->http-bearer+ml-dsa-87` | `ket agent-proxy` child process (stdio) forwarding to persistent loopback Streamable HTTP `/mcp` + SSE with local ML-DSA-87 signing. |
| `sdk-rust` | `full-auth:rust-sdk-http-bearer+ml-dsa-87` | In-process `ket_agent::AgentClient` over persistent loopback Streamable HTTP `/mcp` + SSE with local ML-DSA-87 signing. |
| `sdk-ts` | `full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87` | `@ket/agent` (`sdk/typescript`) spawning `ket agent-proxy` over stdio with local ML-DSA-87 signing and SSE updates. |

## 3. Transport & Phase Comparison (1,000 Nodes, Release, 0 ms RTT)

All times are in milliseconds (`p50` / `p99`), wire totals are mean request + response bytes per logical operation, and phase columns are mean milliseconds per trial.

| Workload | System | Cache | p50 (ms) | p99 (ms) | Ops/s | RT | Bytes | Queue | Transport | Ser | Access | Sign | Prep | Verify | Storage | SnapPub |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Startup | `daemon-open` | cold | 22.50 | 22.50 | 44.4 | 0.0 | 0 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 14533.71 | 22.50 |
| Startup | `stdio-signed` | cold | 13.76 | 16.99 | 69.1 | 2.0 | 444 | 0.00 | 13.25 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Startup | `http-direct-signed` | cold | 7.60 | 7.65 | 133.1 | 3.0 | 501 | 0.00 | 6.87 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Startup | `agent-proxy` | cold | 15.65 | 18.68 | 60.0 | 2.0 | 444 | 0.00 | 16.06 | 0.02 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Startup | `sdk-rust` | cold | 12.24 | 14.63 | 80.7 | 3.0 | 500 | 0.00 | 4.36 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Ping | `stdio-unauth-control` | warm | 0.129 | 2.392 | 1654.7 | 1.0 | 77 | 0.00 | 0.11 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Ping | `http-direct-signed` | warm | 0.122 | 0.139 | 7997.4 | 1.0 | 76 | 0.00 | 0.12 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Ping | `agent-proxy` | warm | 0.209 | 4.015 | 597.9 | 1.0 | 77 | 0.00 | 1.65 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Ping | `sdk-rust` | warm | 0.127 | 0.163 | 7494.8 | 1.0 | 78 | 0.00 | 0.13 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Read | `http-direct-unauth-control` | warm | 0.193 | 0.302 | 4717.2 | 1.0 | 963 | 0.00 | 0.20 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Read | `http-direct-signed` | warm | 0.957 | 1.170 | 1054.3 | 1.0 | 17153 | 0.00 | 0.32 | 0.01 | 0.29 | 0.32 | 0.00 | 0.00 | 0.00 | 0.00 |
| Read | `sdk-rust` | warm | 0.937 | 1.327 | 1017.0 | 1.0 | 17153 | 0.00 | 0.32 | 0.01 | 0.29 | 0.36 | 0.00 | 0.00 | 0.00 | 0.00 |
| Read | `agent-proxy` | warm | 4.268 | 5.168 | 238.6 | 1.0 | 17153 | 0.00 | 3.60 | 0.02 | 0.29 | 0.26 | 0.00 | 0.00 | 0.00 | 0.00 |
| Read | `stdio-signed` | warm | 4.990 | 5.354 | 200.8 | 1.0 | 17154 | 0.05 | 0.40 | 0.01 | 0.18 | 0.33 | 0.00 | 0.00 | 0.00 | 0.00 |
| Search | `http-direct-unauth-control` | warm | 0.765 | 0.992 | 1234.1 | 1.0 | 1080 | 0.00 | 0.80 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Search | `sdk-rust` | warm | 0.954 | 1.067 | 1032.6 | 1.0 | 11058 | 0.00 | 0.31 | 0.01 | 0.63 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Search | `agent-proxy` | warm | 1.093 | 1.096 | 932.9 | 1.0 | 11057 | 0.00 | 0.35 | 0.02 | 0.68 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Check | `sdk-rust` | cold | 5.876 | 6.240 | 168.6 | 1.0 | 10955 | 0.08 | 0.38 | 0.02 | 0.00 | 0.00 | 0.97 | 4.48 | 0.00 | 0.00 |
| Check | `sdk-rust` | warm | 3.613 | 3.631 | 278.4 | 1.0 | 10761 | 0.08 | 0.37 | 0.01 | 0.00 | 0.00 | 0.95 | 2.18 | 0.00 | 0.00 |
| Signed land | `stdio-signed` | warm | 55.09 | 121.75 | 14.8 | 2.0 | 30568 | 0.33 | 29.99 | 0.03 | 0.37 | 0.47 | 1.17 | 2.88 | 32.38 | 0.00 |
| Signed land | `agent-proxy` | warm | 70.27 | 71.63 | 14.4 | 2.0 | 30565 | 0.81 | 10.24 | 0.03 | 0.38 | 0.35 | 0.62 | 4.44 | 52.76 | 11.40 |
| Signed land | `http-direct-signed` | warm | 81.23 | 120.30 | 11.2 | 2.0 | 30566 | 0.72 | 14.30 | 0.02 | 0.39 | 0.28 | 13.29 | 5.01 | 55.02 | 11.90 |
| Signed land | `sdk-rust` | warm | 83.54 | 84.61 | 12.0 | 2.0 | 30562 | 0.90 | 11.44 | 0.02 | 0.39 | 0.32 | 11.61 | 4.50 | 54.33 | 12.89 |
| Atomic batch (3 syms) | `agent-proxy` | warm | 81.39 | 84.62 | 12.2 | 2.0 | 34076 | 1.17 | 14.83 | 0.03 | 0.38 | 0.35 | 1.16 | 4.47 | 59.23 | 17.15 |
| Atomic batch (3 syms) | `sdk-rust` | warm | 97.66 | 101.10 | 10.3 | 2.0 | 34077 | 1.36 | 16.34 | 0.03 | 0.41 | 0.25 | 12.95 | 4.85 | 61.16 | 18.76 |
| Subscription catch-up | `stdio-signed` | warm | 546.14 | 554.75 | 1.8 | 1.0 | 400 | 1.47 | 502.03 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 43.26 | 43.26 |
| Subscription catch-up | `agent-proxy` | warm | 0.291 | 0.310 | 3422.2 | 1.0 | 400 | 0.00 | 0.26 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Subscription catch-up | `sdk-rust` | warm | 0.233 | 0.244 | 4316.1 | 1.0 | 401 | 0.00 | 0.23 | 0.01 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |

### Controlled Latency Injection (`sdk-rust`, 1,000 nodes, warm)

| Workload | RT | 0 ms RTT p50 | 10 ms RTT p50 | 50 ms RTT p50 | Observed Delta (0 -> 50 ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Ping` | 1.0 | 0.13 ms | 14.60 ms | 69.27 ms | +69.1 ms |
| `Search` | 1.0 | 0.95 ms | 20.37 ms | 73.79 ms | +72.8 ms |
| `Read` | 1.0 | 0.94 ms | 19.72 ms | 70.88 ms | +69.9 ms |
| `Check` | 1.0 | 3.61 ms | 25.02 ms | 92.15 ms | +88.5 ms |
| `Signed land` | 2.0 | 83.54 ms | 142.90 ms | 313.90 ms | +230.4 ms |
| `Atomic batch` (3 syms) | 2.0 | 97.66 ms | 151.68 ms | 317.30 ms | +219.6 ms |
| `Subscription catch-up` | 1.0 | 0.23 ms | 15.14 ms | 71.81 ms | +71.6 ms |

## 4. Scale Ladder: 1k -> 10k -> 50k -> 100k -> 1M Nodes (`sdk-rust`, 0 ms RTT)

| Metric | 1,000 (disk) | 10,000 (disk) | 50,000 (memory) | 100,000 (memory) | 1,000,000 (memory) | Observed Scaling |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Cold genesis `persist_all()` | 14,533.7 ms | 101,573.7 ms | skipped (`memory`) | skipped (`memory`) | skipped (`memory`) | **O(N)** (~10–14 ms/node APFS `F_FULLFSYNC` per loose object) |
| `daemon-open` (`Snapshot::capture`) | 22.50 ms | 34.66 ms | 137.81 ms | 289.43 ms | 3,120.77 ms | **O(N)** (`build_ui_state` serializes all N nodes eagerly) |
| Process RSS (post-open) | 31.0 MiB | 185.6 MiB | 639.4 MiB | 1,278.4 MiB | 7,983.8 MiB | **O(N)** (~8 KiB/node incl. eager `ui_state` JSON) |
| `Ping` p50 | 0.127 ms | 0.118 ms | 0.152 ms | 0.130 ms | 0.183 ms | **O(1)** |
| `Read` (`http-direct-unauth-control`) p50 | 0.193 ms | 0.216 ms | 0.210 ms | 0.232 ms | 0.247 ms | **O(log N)** |
| `Read` (`sdk-rust`, ML-DSA-87 signed) p50 | 0.937 ms | 0.937 ms | 0.778 ms | 1.045 ms | 0.783 ms | **O(log N)** (sub-millisecond at 1M nodes) |
| `Search` (`sdk-rust`) p50 | 0.954 ms | 5.364 ms | 31.897 ms | 69.542 ms | 847.112 ms | **O(N)** (linear scan over all nodes) |
| `Signed land` / `Signed prepare+queue` p50 | 83.54 ms | 348.18 ms | 1,201.51 ms | 2,751.39 ms | **timeout** (15.94 s prep; worker timed out at 9.47 s) | **O(N)** (`compile_change_specs` + `AgentSigner::validate` + `build_ui_state`) |
| `Errors: access-denied` | 3/3 rejected | 3/3 rejected | 3/3 rejected | 3/3 rejected | 3/3 rejected | Deterministic `security_rejected` |
| `Errors: timeout` (300 ms RTT vs 80 ms budget) | 3/3 timed out | 3/3 timed out | 3/3 timed out | 3/3 timed out | 3/3 timed out | Deterministic client timeout |

### Concurrent Disjoint Agents (1k & 10k, 0 ms RTT)

| Size | System | Agents | Succeeded | Errors | p50 (ms) | Mean Retries | Mean RT | Queue (ms) | Storage (ms) | SnapPub (ms) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | `sdk-rust` | 4 | 3 / 4 | 1 | 708.43 | 2.50 | 5.5 | 483.99 | 204.32 | 111.17 |
| 1,000 | `sdk-rust` | 8 | 0 / 8 | 8 | — | 3.50 | 6.3 | 1,516.53 | 241.50 | 129.91 |
| 10,000 | `sdk-rust` | 4 | 3 / 4 | 1 | 2,378.61 | 2.75 | 5.5 | 1,507.27 | 253.92 | 158.01 |
| 10,000 | `sdk-rust` | 8 | 2 / 8 | 6 | 1,750.45 | 3.50 | 6.3 | 4,099.75 | 297.50 | 185.76 |

Every failed concurrent write was caused by exhausting `AgentSigner::forward`'s 3-attempt `retryPreparation` limit because concurrent `ket_land` calls contend on a single global `patch_counter` and `self.writer` mutex even when editing completely disjoint symbols.

## 5. Fixed-Task Replay: Fine-Grained vs Grouped Tools & `@ket/agent`

Fixed 3-symbol TypeScript task (`subtotal`, `discount`, `invoiceTotal` in `src/pricing.ts`) with an intentional first-pass arity bug in `invoiceTotal` to measure real `tsc` diagnostic feedback before repair and verified landing. Every configuration passed the private execution oracle and converged to the exact same normalized outcome SHA-256 (`c8d089d0d5513df0d1eacdce8b96e448f2cd91050d4bed29153707a8b2fb268d`) and identical Frontier Merkle root.

| Transport | Granularity | RTT (ms) | Turns | Tool Calls | Round Trips | Scripted Tokens | Billed USD | First Feedback p50 (ms) | Verified Change p50 (ms) | Signing (ms) | Verify (ms) | Storage (ms) | Transport (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sdk-ts` (`@ket/agent`) | fine-grained | 0 | 5 | 9 | 12 | 1,820 | 0.00 | 517.20 | 1,320.06 | 2.57 | 886.15 | 136.14 | 12.30 |
| `sdk-ts` (`@ket/agent`) | grouped | 0 | 3 | 3 | 4 | 1,117 | 0.00 | 512.09 | **867.38** (-34.3%) | 1.30 | 538.11 | 46.63 | 6.13 |
| `agent-proxy` (raw stdio) | fine-grained | 0 | 5 | 9 | 12 | 1,820 | 0.00 | 531.37 | 1,342.00 | 2.77 | 905.79 | 139.19 | 12.79 |
| `agent-proxy` (raw stdio) | grouped | 0 | 3 | 3 | 4 | 1,117 | 0.00 | 541.78 | **897.20** (-33.1%) | 0.88 | 539.57 | 47.21 | 5.73 |
| `sdk-ts` (`@ket/agent`) | fine-grained | 10 | 5 | 9 | 12 | 1,820 | 0.00 | 673.18 | 1,557.82 | 4.59 | 897.20 | 134.63 | 164.80 |
| `sdk-ts` (`@ket/agent`) | grouped | 10 | 3 | 3 | 4 | 1,117 | 0.00 | 615.52 | **1,009.06** (-35.2%) | 1.65 | 556.88 | 46.61 | 58.23 |
| `sdk-ts` (`@ket/agent`) | fine-grained | 50 | 5 | 9 | 12 | 1,820 | 0.00 | 911.49 | 2,180.81 | 7.50 | 941.95 | 135.04 | 671.00 |
| `sdk-ts` (`@ket/agent`) | grouped | 50 | 3 | 3 | 4 | 1,117 | 0.00 | 757.56 | **1,234.22** (-43.4%) | 2.46 | 562.71 | 47.13 | 228.57 |

At 0 ms RTT, `@ket/agent` (`sdk-ts`) cold startup is 7.92 ms, `Ping` p50 is 0.34 ms, `Read` p50 is 1.10 ms (ML-DSA-87 sign = 0.30 ms), and `Subscription catch-up` p50 is 3.12 ms (13.11 ms at 10 ms RTT, 56.21 ms at 50 ms RTT).

### 5.1 Multi-Symbol & Cross-Module Context Read Comparison (Issue #300, Release, No Paid Calls)

Measured with pinned release binaries (`ket` + `ket-lang-*`) via `benchmarks/mcp-latency/run.mjs --mock --latency 0,10,50 --samples 5 --runs 3` ([`sample-release-mcp-context.json`](../benchmarks/mcp-latency/results/sample-release-mcp-context.json)). Both single-module (`src/pricing.ts`, outcome SHA-256 `c8d089d0d5513df0d1eacdce8b96e448f2cd91050d4bed29153707a8b2fb268d`) and cross-module (`src/pricing.ts` + `src/orders.ts` + `src/billing.ts`, with read-restricted `src/internal_audit.ts` hidden, outcome SHA-256 `bd6e273e9dda78b5c971a94a4fc70584484245ca3424633e2360bc03e4e0dd72`) tasks passed 100% of oracle checks with identical authorized outcome hashes and Frontier Merkle roots (`billedTokens = 0`, `usdCost = 0.00`).

#### Fixed 3-Symbol Task (`sdk-ts`, `@ket/agent`)

| Granularity | RTT (ms) | Turns | Tool Calls | Round Trips | Scripted Tokens | Response Bytes | First Feedback p50 (ms) | Verified Change p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fine-grained` | 0 | 5 | 9 | 12 | 1,820 | 18,831 | 527.47 | 1,352.82 |
| `grouped-context` (`ket_read(symbols)`) | 0 | 3 | 3 | 4 | 1,237 (-32.0%) | **11,445** (-39.2%) | 534.76 | **957.40** (-29.2%) |
| `fine-grained` | 10 | 5 | 9 | 12 | 1,820 | 18,820 | 624.33 | 1,681.44 |
| `grouped-context` (`ket_read(symbols)`) | 10 | 3 | 3 | 4 | 1,237 (-32.0%) | **11,446** (-39.2%) | 561.82 | **943.78** (-43.9%) |
| `fine-grained` | 50 | 5 | 9 | 12 | 1,820 | 18,828 | 873.84 | 2,119.89 |
| `grouped-context` (`ket_read(symbols)`) | 50 | 3 | 3 | 4 | 1,237 (-32.0%) | **11,453** (-39.2%) | 783.12 | **1,280.68** (-39.6%) |

#### Cross-Module Dependency Context Task (`sdk-ts`, `src/pricing.ts` + `src/orders.ts` + `src/billing.ts`, restricted `src/internal_audit.ts` hidden)

| Granularity | RTT (ms) | Turns | Tool Calls | Round Trips | Scripted Tokens | Response Bytes | First Feedback p50 (ms) | Verified Change p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `single-item` (`ket_search` + 4× `ket_read`) | 0 | 4 | 8 | 9 | 5,275 | 19,899 | 561.41 | 920.32 |
| `grouped-context` (`ket_read(depth=1, limit=8)`) | 0 | 3 | 3 | 4 | **2,895** (-45.1%) | **15,839** (-20.4%) | 525.16 | **900.35** (-2.2%) |
| `single-item` (`ket_search` + 4× `ket_read`) | 10 | 4 | 8 | 9 | 5,275 | 19,900 | 655.03 | 1,064.55 |
| `grouped-context` (`ket_read(depth=1, limit=8)`) | 10 | 3 | 3 | 4 | **2,895** (-45.1%) | **15,841** (-20.4%) | 575.68 | **977.79** (-8.2%) |
| `single-item` (`ket_search` + 4× `ket_read`) | 50 | 4 | 8 | 9 | 5,275 | 19,892 | 952.05 | 1,440.89 |
| `grouped-context` (`ket_read(depth=1, limit=8)`) | 50 | 3 | 3 | 4 | **2,895** (-45.1%) | **15,850** (-20.3%) | **679.54** (-28.6%) | **1,165.87** (-19.1%) |

#### Bounded Expansion Check (`@ket/agent`, 0 ms RTT, Release)

Simple single-item `ket_read({ symbol })` defaults to `depth = 0` with no graph expansion, keeping single requests cheap (`1.13 ms` p50, `836` response bytes) while grouped `ket_read` amortizes round trips and wire overhead (`Read (grouped 3 syms)`: `1.18 ms` p50, `2,424` response bytes vs `3 × 836 = 2,508` bytes across 3 separate calls; `Read (bounded depth=1)`: `1.24 ms` p50, `1,469` response bytes).

### 5.2 Resumable Scoped Subscriptions vs Full Reload (Issue #303, Release, No Paid Calls)

Measured with pinned release binaries via `KET_BIN=target/release/ket node benchmarks/mcp-latency/resumable.mjs --mock --latency 0,10,50 --runs 3` ([`sample-release-mcp-resumable.json`](../benchmarks/mcp-latency/results/sample-release-mcp-resumable.json), see [`docs/resumable-subscriptions.md`](resumable-subscriptions.md)). Comparing a zero-poll scoped watcher (`ket://symbol/src__pricing::taxRate` + `ket_changes`) against an unscoped `ket://frontier` full-reload consumer across 6 events (3 irrelevant `src/catalog.ts` edits, 1 restricted `src/internal_audit.ts` edit hidden by policy, and 2 relevant `src/pricing.ts::taxRate` edits) with identical authorized outcomes (`billedTokens = 0`, `usdCost = 0.00`, `polls = 0`):

| RTT (ms) | Baseline Delay p50 (ms) | Scoped Delay p50 (ms) | Baseline Wire Bytes | Scoped Wire Bytes | Bytes Saved | Response Bytes Saved | Model Calls (Base -> Scoped) | Model Calls Saved | Tokens Saved | Recovery p50 (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| 0 | 2.87 | **1.07** (-62.7%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 0.77 |
| 10 | 33.29 | **19.42** (-41.7%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 13.62 |
| 50 | 139.87 | **82.71** (-40.9%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 57.87 |

### 5.3 Bounded Concurrent MCP Reads Through `ket agent-proxy` (Issue #301, Release)

Measured with pinned release binaries (`rustc 1.101.0`, `macos-aarch64`, 16 CPUs, `debug_assertions = false`, full `full-auth:proxy-stdio->http-bearer+ml-dsa-87` signing on every request, zero errors across all trials) via `target/release/ket bench --suite proxy-concurrency --tiers 1000,10000 --samples 5 --latency-ms 0,10,50 --concurrency 1,2,4,8` ([`sample-release-proxy-concurrency.json`](../benchmarks/mcp-latency/results/sample-release-proxy-concurrency.json)). Each trial pipelines a 16-request burst of independent signed reads over a single `ket agent-proxy` stdio connection; `c=1` runs `--serialized` fallback mode.

#### Single-Symbol Signed `ket_read` Burst (16 ops × 5 trials = 80 ops/row, 10,000 Nodes)

| RTT (ms) | Concurrency | Mode | Throughput (ops/s) | Speedup vs `c=1` | Burst p50 (ms) | Req p50 (ms) | Req p95 (ms) | Req p99 (ms) |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | `serialized` | 1,023.7 | 1.00× | 15.23 | 7.88 | 15.21 | 17.06 |
| 0 | 2 | `concurrent` | 1,955.0 | 1.91× | 7.86 | 4.52 | 8.15 | 9.10 |
| 0 | 4 | `concurrent` | **3,179.1** | **3.11×** | **5.14** | 2.90 | 4.79 | 5.36 |
| 0 | 8 | `concurrent` | **4,220.3** | **4.12×** | **2.87** | 2.12 | 4.00 | 7.61 |
| 10 | 1 | `serialized` | 57.8 | 1.00× | 263.80 | 142.36 | 263.75 | 319.35 |
| 10 | 2 | `concurrent` | 110.8 | 1.92× | 134.74 | 78.77 | 148.89 | 171.46 |
| 10 | 4 | `concurrent` | **241.9** | **4.19×** | **66.30** | 34.62 | 66.36 | 68.76 |
| 10 | 8 | `concurrent` | **462.5** | **8.01×** | **33.84** | 22.81 | 34.03 | 38.99 |
| 50 | 1 | `serialized` | 13.6 | 1.00× | 1,178.02 | 600.60 | 1,161.51 | 1,189.81 |
| 50 | 2 | `concurrent` | 26.5 | 1.95× | 610.55 | 313.16 | 607.44 | 619.90 |
| 50 | 4 | `concurrent` | **52.7** | **3.88×** | **305.98** | 156.07 | 304.19 | 320.55 |
| 50 | 8 | `concurrent` | **106.2** | **7.81×** | **152.31** | 83.32 | 152.01 | 156.54 |

#### Grouped Context Signed `ket_read` (`#300`, 3 symbols + `depth=1`, 10,000 Nodes)

| RTT (ms) | Concurrency | Mode | Throughput (ops/s) | Speedup vs `c=1` | Burst p50 (ms) | Req p50 (ms) | Req p95 (ms) | Req p99 (ms) |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | `serialized` | 312.4 | 1.00× | 47.71 | 27.14 | 55.33 | 60.36 |
| 0 | 2 | `concurrent` | 623.6 | 2.00× | 25.04 | 15.02 | 27.35 | 32.95 |
| 0 | 4 | `concurrent` | **843.9** | **2.70×** | **19.94** | 10.89 | 22.49 | 23.05 |
| 0 | 8 | `concurrent` | 811.4 | 2.60× | 18.62 | 15.30 | 23.49 | 24.18 |
| 10 | 1 | `serialized` | 59.8 | 1.00× | 256.47 | 143.27 | 258.44 | 311.26 |
| 10 | 2 | `concurrent` | 125.1 | 2.09× | 128.64 | 65.45 | 128.61 | 130.15 |
| 10 | 4 | `concurrent` | **249.5** | **4.17×** | **64.00** | 32.69 | 64.59 | 64.90 |
| 10 | 8 | `concurrent` | **480.2** | **8.03×** | **32.99** | 20.83 | 33.22 | 35.73 |
| 50 | 1 | `serialized` | 13.5 | 1.00× | 1,169.22 | 596.69 | 1,159.90 | 1,252.86 |
| 50 | 2 | `concurrent` | 27.2 | 2.01× | 592.44 | 297.67 | 591.45 | 595.53 |
| 50 | 4 | `concurrent` | **54.6** | **4.03×** | **293.16** | 149.27 | 293.77 | 295.94 |
| 50 | 8 | `concurrent` | **117.6** | **8.68×** | **138.25** | 80.34 | 137.77 | 141.70 |

#### Head-of-Line Isolation (`ket_search` Followed Immediately by Independent `ket_read`, 0 ms RTT)

| Tier | Concurrency | Mode | Fast Read p50 (ms) | Fast Read p99 (ms) | Slow Search p50 (ms) | Fast Finished First | HoL Speedup vs `c=1` |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1 | `serialized` | 5.39 | 6.32 | 3.46 | 0 / 5 | 1.00× |
| 1,000 | 4 | `concurrent` | **1.28** | 8.16 | 2.70 | **4 / 5** | **4.22×** |
| 10,000 | 1 | `serialized` | 12.03 | 13.13 | 11.01 | 0 / 5 | 1.00× |
| 10,000 | 4 | `concurrent` | **1.24** | 8.12 | 10.30 | **5 / 5** | **9.74×** |
| 10,000 | 8 | `concurrent` | **1.28** | **6.08** | 10.34 | **5 / 5** | **9.43×** |

**Takeaways & Default Tuning:**
- Default `--max-concurrent-reads 4` delivers `3.1×–4.2×` throughput gains on single-symbol reads, `2.7×–4.2×` on `#300` grouped reads, and cuts head-of-line read p50 latency behind a 10k-node `ket_search` by **9.7×** (`12.03 ms` -> `1.24 ms`) without saturating daemon CPU or raising RSS materially (`~112–118 MiB` across all levels at 10k nodes).
- Raising concurrency to `--max-concurrent-reads 8` scales nearly linearly (`7.6×–8.7×`) whenever network/relay RTT dominates (`10–50 ms`), while CPU-bound `0 ms` RTT grouped reads plateau around `c=4`.
- Hosts that require strict FIFO request-response order can fall back to `--serialized` (or `--max-concurrent-reads 1` / `KET_PROXY_SERIALIZED=1`), matching the `c=1` baseline above.

### 5.4 Signed Read & Edit Overhead Reduction (Issue #302, Release)

Measured on the same machine (`macos-aarch64`, 16 CPUs, `rustc 1.101.0`, pinned release binaries via `KET_BUNDLED_LANGUAGE_DIGESTS`, zero paid LLM calls, full ML-DSA-87 signing and independent local patch validation unchanged) against the committed `#298` release baseline ([`sample-release-mcp-ladder.json`](../benchmarks/mcp-latency/results/sample-release-mcp-ladder.json)) and saved in [`sample-release-mcp-signed-overhead.json`](../benchmarks/mcp-latency/results/sample-release-mcp-signed-overhead.json).

#### Reproducible Commands

```sh
# 1. Build pinned release workers and ket CLI (see Section 1)
# 2. Small disk-seeded repository (1,000 nodes, full verified ket_land + 3-symbol atomic batch, cold & warm)
target/release/ket bench --suite mcp --tiers 1000 --samples 5 --latency-ms 0 \
  --concurrency 4 --cache-state both --seed-mode disk --timeout-ms 20000 \
  --out target/release-302-1k-disk

# 3. Large memory-seeded repositories (10k, 50k, 100k nodes, cold & warm single-symbol & 3-symbol batch)
target/release/ket bench --suite mcp --tiers 10000,50000,100000 --samples 5 --latency-ms 0 \
  --concurrency 4 --cache-state both --seed-mode memory --timeout-ms 20000 \
  --out target/release-302-large

# 4. Matched dev-mode CI fixture & 1k/10k comparison (before/after cb95552)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --locked \
  -p ket-lang-ts -p ket-lang-rust -p ket-lang-python -p ket-lang-svelte -p ket-cli
target/debug/ket bench --suite mcp --ci-fixture --samples 3 --latency-ms 0 --cache-state both --out target/dev-302-60
target/debug/ket bench --suite mcp --tiers 1000,10000 --samples 3 --latency-ms 0 \
  --concurrency 4 --cache-state both --seed-mode memory --timeout-ms 20000 --out target/dev-302-1k-10k
```

#### Before (`#298` Release Ladder) vs After (`#302` Release, `0 ms` RTT, `sdk-rust` unless noted)

| Tier | Workload | System / Cache | p50 Before -> After (ms) | Prep Before -> After (ms) | SnapPub Before -> After (ms) | Wire Bytes Before -> After | Cred / Rebind (ms) | Cache Hit/Miss | RSS Before -> After (MiB) |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: |
| 1,000 (disk) | `daemon-open` | `daemon-open` (cold) | 22.50 -> **10.33** (-54.1%) | 0.00 -> 0.00 | 22.50 -> **10.33** | 0 -> 0 | 0.00 / 0.00 | 0.0 / 0.0 | 31.0 -> **26.7** |
| 1,000 (disk) | `Read` | `sdk-rust` (warm) | 0.94 -> **0.83** (-11.7%) | 0.00 -> 0.00 | 0.00 -> 0.00 | 17,153 -> **7,316** (-57.3%) | 0.03 / 0.00 | 1.0 / 0.0 | 36.5 -> **32.8** |
| 1,000 (disk) | `Read` | `agent-proxy` (warm) | 4.27 -> **0.88** (-79.4%) | 0.00 -> 0.00 | 0.00 -> 0.00 | 17,153 -> **7,316** (-57.3%) | 0.03 / 0.00 | 1.0 / 0.0 | 36.4 -> **32.8** |
| 1,000 (disk) | `Search` | `sdk-rust` (warm) | 0.95 -> **0.89** (-6.3%) | 0.00 -> 0.00 | 0.00 -> 0.00 | 11,058 -> **3,406** (-69.2%) | 0.03 / 0.00 | 1.0 / 0.0 | 36.1 -> **32.3** |
| 1,000 (disk) | `Signed land` | `sdk-rust` (cold) | 74.60 -> **59.44** (-20.3%) | 12.26 -> **0.74** (-94.0%) | 7.37 -> **3.45** (-53.2%) | 30,178 -> **20,656** (-31.6%) | 0.12 / 0.11 | 2.0 / 1.0 | 60.9 -> **53.0** |
| 1,000 (disk) | `Signed land` | `sdk-rust` (warm) | 83.54 -> **65.97** (-21.0%) | 11.61 -> **0.63** (-94.6%) | 12.89 -> **6.36** (-50.7%) | 30,562 -> **11,356** (-62.8%) | 0.08 / 0.09 | 2.0 / 1.0 | 67.3 -> **61.5** |
| 1,000 (disk) | `Atomic batch` (3 syms) | `sdk-rust` (cold) | — -> **74.26** | — -> **1.52** | — -> **8.73** | — -> **24,146** | 0.10 / 0.28 | 2.0 / 3.0 | — -> **63.3** |
| 1,000 (disk) | `Atomic batch` (3 syms) | `sdk-rust` (warm) | 97.66 -> **87.00** (-10.9%) | 12.95 -> **2.14** (-83.5%) | 18.76 -> **11.68** (-37.7%) | 34,077 -> **14,978** (-56.0%) | 0.09 / 0.44 | 2.0 / 3.0 | 70.1 -> **66.7** |
| 10,000 (mem) | `daemon-open` | `daemon-open` (cold) | 34.66 -> **12.04** (-65.3%) | 0.00 -> 0.00 | 34.66 -> **12.04** | 0 -> 0 | 0.00 / 0.00 | 0.0 / 0.0 | 185.6 -> **48.3** |
| 10,000 (mem) | `Signed prepare+queue` | `sdk-rust` (warm) | — -> **59.37** | — -> **0.28** | — -> **0.36** | — -> **10,143** | 0.07 / 0.08 | 3.0 / 0.0 | — -> **57.3** |
| 10,000 (mem) | `Atomic batch prepare+queue` | `sdk-rust` (warm) | — -> **67.16** | — -> **0.99** | — -> **0.38** | — -> **12,261** (-47.5% vs cold) | 0.08 / 0.26 | 5.0 / 0.0 | — -> **60.0** |
| 50,000 (mem) | `daemon-open` | `daemon-open` (cold) | 137.81 -> **29.87** (-78.3%) | 0.00 -> 0.00 | 137.81 -> **29.87** | 0 -> 0 | 0.00 / 0.00 | 0.0 / 0.0 | 639.4 -> **173.0** |
| 50,000 (mem) | `Signed prepare+queue` | `sdk-rust` (cold) | 1,200.69 -> **70.01** (-94.2%) | 913.26 -> **0.34** (-99.96%) | 124.74 -> **2.09** (-98.3%) | 29,459 -> **19,935** (-32.3%) | 0.16 / 0.10 | 1.8 / 1.2 | 1,013.6 -> **174.8** |
| 50,000 (mem) | `Signed prepare+queue` | `sdk-rust` (warm) | 1,201.51 -> **66.28** (-94.5%) | 834.65 -> **0.36** (-99.96%) | 123.13 -> **2.10** (-98.3%) | 29,269 -> **10,145** (-65.3%) | 0.11 / 0.10 | 3.0 / 0.0 | 1,093.5 -> **174.9** |
| 50,000 (mem) | `Atomic batch prepare+queue` | `sdk-rust` (warm) | — -> **41.61** | — -> **1.05** | — -> **1.72** | — -> **12,261** (-47.5% vs cold) | 0.08 / 0.28 | 5.0 / 0.0 | — -> **175.1** |
| 100,000 (mem) | `daemon-open` | `daemon-open` (cold) | 289.43 -> **30.13** (-89.6%) | 0.00 -> 0.00 | 289.43 -> **30.13** | 0 -> 0 | 0.00 / 0.00 | 0.0 / 0.0 | 1,278.4 -> **316.2** |
| 100,000 (mem) | `Signed prepare+queue` | `sdk-rust` (cold) | 2,602.17 -> **40.84** (-98.4%) | 1,893.74 -> **0.47** (-99.98%) | 273.29 -> **3.65** (-98.7%) | 29,459 -> **19,935** (-32.3%) | 0.16 / 0.20 | 1.8 / 1.2 | 1,957.7 -> **317.8** |
| 100,000 (mem) | `Signed prepare+queue` | `sdk-rust` (warm) | 2,751.39 -> **41.14** (-98.5%) | 1,869.91 -> **0.39** (-99.98%) | 286.38 -> **3.25** (-98.9%) | 29,269 -> **10,145** (-65.3%) | 0.08 / 0.11 | 3.0 / 0.0 | 1,906.8 -> **317.8** |
| 100,000 (mem) | `Atomic batch prepare+queue` | `sdk-rust` (warm) | — -> **42.90** | — -> **1.12** | — -> **3.31** | — -> **12,261** (-47.5% vs cold) | 0.08 / 0.28 | 5.0 / 0.0 | — -> **318.0** |

In matched `dev` runs on base commit `cb95552` before vs after (`--seed-mode memory`, 0 ms RTT), 10,000-node `Signed prepare+queue` (`sdk-rust`, warm) dropped from **467.54 ms -> 43.91 ms (-90.6%, 10.6× faster)** with `preparation_us` dropping from **240.10 ms -> 0.46 ms (-99.8%)**, `snapshot_publish_us` from **107.71 ms -> 1.41 ms (-98.7%)**, and wire bytes from **29,269 B -> 10,144 B (-65.3%)**; on the 60-node disk fixture, warm `Signed land` dropped from **73.96 ms -> 65.13 ms** (`30,571 B -> 11,365 B`, **-62.8%**) and warm `Atomic batch` dropped from **90.13 ms -> 80.94 ms** (`34,082 B -> 14,983 B`, **-56.0%**).

#### Security & Correctness Invariants Preserved, and Limitations

- **Unchanged cryptography & verification**: ML-DSA-87 `readSignature` and `clientSignature` and SHA-512 `CausalPatch` digests remain mandatory on every request; `certRef` only replaces re-transmitting the ~10 KB `ShortLivedCert` JSON body after server verification and is keyed by `(authorityFingerprint, certId, certDigest)` with live wall-clock expiry, CRL, `revoked_actors`, `revoked_cert_ids`, and `active_certs` checks on every lookup.
- **Strict scope isolation & `#301` rotation barriers**: `BindingContextCache` keys by `(workspaceId, actorId, certId, policyFingerprint)`; `build_binding_context` filters out `NodeReadAccess::Denied` stubs; cross-frontier deltas require exact digest verification (`omittedTargetDigests` / `omittedStubDigests`) and fail closed on missing/mismatched digests or same-frontier Merkle root drift. Signer rotation clears binding caches, `certRef`, and the cached `LanguageRegistry`.
- **Bounded retries & lost-response reconciliation**: `AgentSigner` bounds edit attempts (`MAX_EDIT_ATTEMPTS = 3`) and lost-response reconciliation (`MAX_RECONCILE_ATTEMPTS = 2`), querying read-only `reconcileOnly: true` against actor-scoped `recent_submissions`, durable `log.entries`, `active_superpositions`, and `pending_patches` before any resend; transport failure during reconciliation fails closed without resending.
- **Remaining limitations**:
  1. Per-commit APFS `F_FULLFSYNC` metadata persistence (`storage_us` ~35–55 ms) now dominates `Signed land` / `Signed prepare+queue` latency across all repo sizes (1k–100k); packing or group-committing `.ket` metadata is left for a separate storage effort.
  2. Cold `Signed land` / `Read` still transmits the full ~10 KB ML-DSA-87 certificate on the first call of a session or after cache eviction/rotation; only subsequent warm calls within the same authority epoch save the certificate bytes.
  3. On an actor's very first write ever to a workspace (when `remember_signer` adds their public key to `ws.keys`), `authority_fingerprint` changes once after that commit, causing one bounded full-cert fallback on the next request before stabilizing for all subsequent requests.
  4. `ket_land` writes still contend on a single global `patch_counter` and `self.writer` mutex for concurrent disjoint writers (P0 item #3 below).
  5. `1,000,000`-node release ladder was not re-run in this pass; `100,000`-node `preparation_us` (`0.39 ms`) and `snapshot_publish_us` (`3.25 ms`) demonstrate the O(N) bottleneck elimination on the preparation and snapshot paths, while `ket_search` remains O(N) (P1 item #5).

## 6. Evidence-Based Recommendations (Preserving MCP Compatibility & Equivalent Security)

Every proposed optimization below preserves 100% MCP protocol compatibility (`initialize`, `tools/*`, `resources/*`, Streamable HTTP + SSE) and keeps identical ML-DSA-87 certificate, read-signing, and patch-signing guarantees.

### Priority P0 — High-Impact Bottlenecks Proven by the Data

1. **Pass minimal `BindingContext` to language workers on single-symbol edits & cache `LanguageRegistry` on `AgentSigner`**:
   - *Evidence*: `preparation_us` dominates writes above 10k nodes (`12.3 ms` @ 1k -> `137.6 ms` @ 10k -> `913 ms` @ 50k -> `1,894 ms` @ 100k -> `15.94 s` + sandbox timeout @ 1M, spiking RSS by +3.3 GiB). `AgentSigner::validate` also recreates `create_default_language_registry()` on every call instead of reusing a persistent registry.
   - *Change*: Bind edits against the minimal `BindingContext` (`targets + stubs`, already proven O(k) in Suite B) in both `compile_change_specs` and `AgentSigner::validate`, and hold a persistent `LanguageRegistry` on `AgentSigner`.
2. **Compute Web UI `nodes: Vec<Value>` lazily instead of inside `Snapshot::capture` (`build_ui_state`)**:
   - *Evidence*: `Snapshot::capture` runs eagerly on daemon startup and after every write (`22.5 ms` @ 1k -> `34.7 ms` @ 10k -> `137.8 ms` @ 50k -> `289.4 ms` @ 100k -> `3,120.8 ms` @ 1M) and accounts for a large fraction of the 8 GiB RSS at 1M nodes, even when no Web UI is connected.
   - *Change*: Keep `Snapshot` O(1) structurally shared (`SemanticGraph` + frontier/status/tracks) and materialize `ui_state.nodes` on demand when Web UI endpoints are requested.
3. **Decouple `ket_land` patch IDs from global `patch_counter` and serve `prepareOnly: true` from lock-free `Snapshot`**:
   - *Evidence*: Under 4–8 concurrent disjoint agents, global `patch_counter` increments invalidate in-flight `clientSignature` preparations, driving 2.5–3.5 retries/agent, 484–4,100 ms lock queueing, and retry-exhaustion failures at N=4–8.
   - *Change*: Use per-actor monotonic sequence numbers or actor-scoped unique patch IDs bound inside the signed `CausalPatch` (preserving replay resistance and non-repudiation) and serve `prepareOnly: true` off the lock-free `Snapshot`.

### Priority P1 — Workflow & Storage Improvements

4. **Pack cold genesis/compaction checkpoints in `ContentObjectStore`**:
   - *Evidence*: Writing one loose `write_atomic` file per node (`F_FULLFSYNC` on APFS) takes 14.5 s at 1k and 101.6 s at 10k nodes (~10–14 ms/node), blocking disk-backed 100k–1M initialization. Incremental delta checkpoints are already fast once hydrated.
   - *Change*: Write bulk genesis/compaction checkpoints as a single content-addressed pack + index with one `sync_all`.
5. **Add an incremental symbol/module index for `ket_search`**:
   - *Evidence*: `ket_search` scales linearly O(N) (`0.95 ms` @ 1k -> `69.5 ms` @ 100k -> `847.1 ms` @ 1M), while `ket_read` stays flat O(log N) (`0.78–1.05 ms` across 1k–1M).
   - *Change*: Index symbol names/modules incrementally alongside `SemanticGraph` while applying identical `CapabilityPolicy` and redaction filters.
6. **Promote grouped MCP workflows (`ket_read` by module/file + atomic `changes` batches) as the default agent guidance**:
   - *Evidence*: On the fixed task, grouped tools reduced model turns by 40% (5 -> 3), tool calls and underlying HTTP round trips by 67% (9 -> 3, 12 -> 4), scripted transcript tokens by 39% (1,820 -> 1,117), and objective-to-verified-change latency by 34% at 0 ms RTT and 43% at 50 ms RTT with identical verified outcomes.

### Priority P2 — Transport & SDK Verdict (Avoid Premature Rewrites)

- **Do NOT replace Streamable HTTP or weaken ML-DSA-87 signing**: Post-quantum ML-DSA-87 signing (`0.25–0.44 ms`) and verification (`0.26–0.42 ms`) cost <1 ms total per call, and persistent loopback HTTP (`0.12–0.18 ms` ping, `0.78–1.05 ms` signed read at 1M nodes) is already negligible relative to compilation, preparation, and model turn times.
- **Prefer persistent Streamable HTTP + SSE (`sdk-rust`, `agent-proxy`, `@ket/agent`) over direct `ket serve` stdio for reactive multi-agent loops**: HTTP SSE push achieves `0.23–0.60 ms` subscription catch-up vs `391–546 ms` for `ket serve` stdio's 500 ms poll interval (~650–2,300× faster).
- **Hold off on a pure-TS ML-DSA-87 rewrite in `@ket/agent` for now**: `@ket/agent` over `ket agent-proxy` adds negligible per-call overhead (`<0.2 ms` on reads/pings; parity on full task replays) and keeps private keys isolated in the Rust proxy process. Revisit native in-process HTTP signing in `@ket/agent` only if deployments exceed ~100 concurrent Node agents per host where per-agent proxy process count or `7.9 ms` cold spawn latency becomes material.

## 7. Known Limits & Methodological Caveats

1. **50k, 100k, and 1M tiers use `--seed-mode auto` (in-memory daemon seeding)**: Disk-persisted genesis (`--seed-mode disk`) was run at 60, 1k, and 10k nodes; above 10k, loose-file APFS `F_FULLFSYNC` takes ~10–14 ms/node, so 50k, 100k, and 1M seed the live daemon in memory (skipping `stdio` cold disk reopen and disk-persisted `ket_land` commits) while measuring real `daemon-open`, `Startup`, `Ping`, `Search`, `Read`, `Signed prepare+queue`, and `Errors and timeouts`.
2. **1M-node `Signed prepare+queue` timed out inside the sandboxed Python worker** (`9.47 s` worker timeout after `15.94 s` preparation), directly evidencing P0 recommendation #1; on memory-seeded runs where trial 1 fails inside `mutate`, subsequent trials in the same fixture see disk reload of empty config (`invalid_certificate`).
3. **Controlled RTT injection uses software timers on loopback**: macOS timer coalescing adds ~2–5 ms jitter on `10 ms` / `50 ms` sleeps (e.g., `10 ms` nominal RTT measures ~14–15 ms on `Ping`, `50 ms` measures ~69 ms).
4. **Scripted CI token counts are non-billed estimates**: Offline CI runs report `billedTokens = 0` and `usd = 0.00`; `scriptedTokenEstimate` approximates cumulative multi-turn prompt+output tokens (`bytes / 4`) to compare fine-grained vs grouped context growth offline. Live LLM token/USD measurements require opt-in budgeted live runs.
