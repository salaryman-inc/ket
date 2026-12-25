# `ket` (`|ket⟩`)

**A semantic-graph, patch-algebra version control & preview engine built for autonomous coding agents.**

> **Status:** Active prototype & dogfooding build (17/17 passing test suites, 24 zero-`sorry` Lean 4 theorems, verified against live multi-model agent swarms and external OSS TypeScript repos).

---

## Why `ket`?

Git was designed in 2005 for humans exchanging line-based text patches. Under dense multi-agent concurrency, four foundational Git assumptions break down:

| Git Assumption | Why It Breaks Under Agent Swarms | `ket` Paradigm |
|---|---|---|
| **Code is text files** | Imports, formatting, adjacent declarations, and moves trigger constant false conflicts | **Semantic Graph + Lossless CST:** Code lives as opaque-ID nodes and typed edges; imports derive from edges; comments & top-level glue keep exact order |
| **Merging is 3-way line diffing** | Cannot tell `Rename + MutateBody` from a collision; halts rebases with `<<<<<<<` markers | **Algebraic Patch DAG & First-Class Superpositions (`A ⊕ B`):** Commuting edits merge mathematically; true collisions isolate into typed `A ⊕ B` variants without blocking peers |
| **Branches & serial merge queues** | 50 agents maintain 50 stale copies of reality and queue single-file onto `main` | **Lenses, Continuous Frontier Solver & Multi-Preview Cuts:** Connected components collapse in parallel; `dev → staging → prod` promotions & Vercel-style preview Lenses auto-rebase on every prod update |
| **VCS is blind to semantics & identity** | Write-read breaks merge silently; spoofable commit authors & coarse branch perms fail for agents | **Causal Triples `(assumes, mutates, witnesses)` + CNSA 2.0 Security:** Plain-TS witnesses, vacuous-test falsification, Loop-2 auto-fuzz excision, zero-trust `ML-DSA-87` signing, and causal taint excision |

---

## Key Capabilities

- **Semantic Graph & Plain-Language Authoring (TS + Python 3.14):**
  - Agents write **100% normal TypeScript or Python** (zero `@{nodeId}` tokens, zero manual imports).
  - Real `ts.TypeChecker` binder (`src/core/binder.ts`) and Python 3.14 `ast` frontend (`src/core/python-frontend.ts`) resolve symbols to opaque stable `NodeID`s (`fn_8f3a1c2e`), tracking rename provenance (`previousNames`, `affectedCallerIds`) and preserving leading comments/JSDoc and top-level startup glue order (`orderRank`, `leadingTrivia`).
  - Self-hosts its own `src/core` codebase and cleanly ingests unmodified external OSS TypeScript libraries (verified on `supermacro/neverthrow` with 0 `tsc` errors).
- **Witness-Guided Superposition Collapse & Baseline Falsification:**
  - Plain-TS witnesses are typechecked at queue time and executed inside isolated Node 24 `--permission` sandboxes (`src/core/verifier.ts`) alongside a warm in-memory `ts.LanguageService` (~2.2ms cached incremental checks, `src/core/warm-verifier.ts`).
  - **Baseline Falsification Check:** New witnesses are executed against the *pre-edit* Frontier to catch vacuous tests (e.g., overly broad `catch` blocks) before they land.
- **Autonomous Loop-2 Finality, Decoherence & Live Frontier Visualizer:**
  - Two-stage finality (`F_tentative → F_settled`): an autonomous background Loop-2 worker (`src/core/live-engine.ts`) runs type-directed auto-fuzzing (`src/core/fuzzer.ts`) and differential side-effect probes (`src/core/effects.ts`, including zero-instrumentation `fetch()`/`Date.now()` interception) — automatically excising silent behavioral regressions and broadcasting live `decoherence` events over SSE (`GET /events`).
  - Built-in dark-mode **Semantic Frontier Visualizer** served live at `http://127.0.0.1:4173/` (`src/mcp/visualizer-ui.ts`) featuring an environment promotion rail, preview cards, interactive metro change timeline, line-level diff viewer tied to timeline steps & entities, and click-to-expand provenance/audit drawers.
- **Multi-Environment Promotions & Composable Preview Lenses (`src/core/environments.ts`):**
  - Independent `dev → staging → prod` Frontier cuts with approval gates, emergency `ket_hotfix_prod` commutation (patches `prod` without shipping unpromoted `staging` work, while commuting the same `PatchID` into `staging` & `dev`), and many concurrent Vercel-style `preview:<slug>` Lenses that **auto-rebase** whenever `prod` updates — plus **multi-preview composition** (`composeFrom: ["feat-a", "feat-b"]`).
- **Centralized Zero-Trust Frontier Hub + Offline Lenses + Bi-Directional Git Bridge:**
  - Pure **NSA CNSA 2.0** cryptography (`src/core/security.ts`): client-side `ML-DSA-87` (FIPS 204, Category 5) signing via `KetZeroTrustClient` (`src/core/client.ts`) so the Frontier server holds **zero actor private keys**, backed by a `SHA-512` hash-chained `.ket/log.jsonl` (`src/core/store.ts`), graph-native capability scoping (`module:pricing/*`, effect-escalation gates), and algebraic post-compromise taint excision.
  - Disconnected `OfflineKetLens` push/pull and bi-directional **Git Bridge** (`src/core/git-bridge.ts`) materializing signed-trailer Git commits and lifting human `git commit`s back into the live Frontier.
- **Formal Lean 4 Source-of-Truth Spec (`spec/KetSpec/`):**
  - **24 machine-checked, zero-`sorry` Lean 4 theorems** covering algebraic confluence (`Algebra.lean`), capability authorization & fixed-point taint-closure completeness (`Security.lean`), two-stage finality (`Finality.lean`), bilingual migration safety (`Migration.lean`), and minimal subgraph dependency pulling + supply-chain effect gates (`Dependencies.lean`).
  - Compiled to a native executable oracle (`spec-oracle`) differentially fuzzed against the TypeScript runtime across **500 randomized traces** with 0 mismatches.

---

## Quick Start

### Prerequisites
- **Node.js 24+** (uses native TypeScript execution, built-in `ML-DSA-87` via OpenSSL 3.5+, and `--permission` sandboxing)
- **Python 3.12+** (optional — required for Python AST frontend & bilingual migration tests)
- **Lean 4 / Lake** (optional — required only if rebuilding `spec/` theorems & native `spec-oracle`)

### Install & Verify

```bash
npm install
npm run typecheck      # Strict tsc check across the repo
npm test               # Runs all 17 end-to-end test suites
```

### Run the Live Multi-Agent HTTP Daemon & Visualizer UI

```bash
npm run ket:serve-http
# Listening at http://127.0.0.1:4173
#   GET  /            -> Live Semantic Frontier Visualizer UI
#   GET  /events      -> Real-time SSE event stream
#   GET  /api/graph   -> Live Frontier, environments, previews, timeline & nodes
#   POST /rpc         -> JSON-RPC 2.0 MCP endpoint for coding agents
#   POST /api/action  -> Live UI actions (approve / promote previews & envs)
```

### CLI Commands

```bash
node src/cli/ket.ts ingest <ts-src-dir>            # Ingest TS repo & verify warm tsc round-trip
node src/cli/ket.ts export <ts-src-dir> <out-dir>  # Project SemanticGraph back to disk
node src/cli/ket.ts git-export <src-dir> <git-dir> # Materialize Frontier into a Git commit with SHA-512/ML-DSA-87 trailers
node src/cli/ket.ts serve <ts-src-dir>             # Run stdio JSON-RPC 2.0 MCP server
node src/cli/ket.ts serve-http <ts-src-dir> [port] # Run shared HTTP multi-agent daemon + Visualizer UI
```

### Build the Lean 4 Formal Spec (Optional)

```bash
npm run spec:build     # Builds all 24 theorems + native spec-oracle binary
```

---

## Repository Structure

```txt
├── spec/KetSpec/            # Lean 4 formal specification (24 zero-sorry theorems + spec-oracle)
│   ├── Model.lean
│   ├── Algebra.lean         # Commutation, confluence & superposition symmetry
│   ├── Security.lean        # Capabilities, effect gates & fixed-point taint excision
│   ├── Finality.lean        # Two-stage finality & decoherence guarantees
│   ├── Migration.lean       # Bilingual cutover safety & stale invalidation
│   └── Dependencies.lean    # Minimal Closure(used) pulling & supply-chain effect gate
├── src/
│   ├── core/                # Self-hosting semantic graph VCS kernel
│   │   ├── graph.ts         # SemanticGraph, SHA-384 contract/body hashes, queries
│   │   ├── algebra.ts       # Patch commutation, Superpositions (A ⊕ B), causal checks
│   │   ├── solver.ts        # Continuous Frontier Solver (connected-component integration)
│   │   ├── binder.ts        # Plain-TS code & witness binder (real ts.TypeChecker) + opaque IDs
│   │   ├── ingestor.ts      # Real TS repo ingestor (lossless CST trivia & top-level glue)
│   │   ├── projector.ts     # Auto-import & CST-ordered projection back to source files
│   │   ├── verifier.ts      # Sandboxed Node --permission witnesses & vacuous-test falsification
│   │   ├── warm-verifier.ts # Persistent in-memory ts.LanguageService (~2.2ms incremental)
│   │   ├── python-frontend.ts # Real Python 3.14 AST ingestor, binder, projector & verifier
│   │   ├── environments.ts  # dev/staging/prod promotions, multi-preview Lenses & prod hotfixes
│   │   ├── live-engine.ts   # FrontierEventBus, Autonomous Loop-2 worker & auto-synthesizer
│   │   ├── security.ts      # NSA CNSA 2.0 ML-DSA-87 signing, capabilities & taint excision
│   │   ├── client.ts        # Zero-trust client SDK & disconnected OfflineKetLens
│   │   ├── git-bridge.ts    # Bi-directional Frontier <-> Git commit bridge
│   │   ├── store.ts         # SHA-512 hash-chained append-only .ket/log.jsonl
│   │   ├── effects.ts       # Purity analysis, Effect Cassettes & auto fetch() interception
│   │   ├── fuzzer.ts        # Type-directed zero-config fuzz input generator
│   │   ├── finality.ts      # Two-stage finality controller & DecoherenceEvent subscriptions
│   │   ├── migration.ts     # Bilingual TS -> Python 3.14 differential migration tracker
│   │   ├── dependencies.ts  # Subgraph dependency pulling & Tier-2 ToolchainPins
│   │   ├── polyglot.ts      # Cross-boundary DB/HTTP resource nodes & atomic migration sequencing
│   │   └── narrative.ts     # Intent-grouped Synthetic PR projector
│   ├── mcp/
│   │   ├── ket-server.ts    # Stateful MCP engine (21 tools, cold-restart replay)
│   │   ├── ket-http-server.ts # Shared HTTP daemon, SSE stream & action API
│   │   └── visualizer-ui.ts # Real-time Semantic Frontier Visualizer UI
│   ├── cli/ket.ts           # CLI entrypoint
│   ├── demos/               # 12 runnable scenario demos + live multi-agent daemon launcher
│   └── tests/engine.test.ts # 17 end-to-end automated test suites
├── sample-app/              # Clean multi-file TypeScript sample repo
└── sample-messy-app/        # Torture-test TS repo (barrels, defaults, classes, closures, generics)
```

---

## License & Availability

**Source Available — No License Granted (All Rights Reserved).**

This repository is currently shared as source-available while in active prototyping and dogfooding. No open-source license is granted at this time; a formal license will be chosen before public release.
