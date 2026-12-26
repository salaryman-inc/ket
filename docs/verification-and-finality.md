# Verification & Finality

Merging code cleanly does not help if the combined code fails to compile or silently breaks behavior. Ket builds verification directly into the version control loop so bad edits are caught before they land — or cleanly rolled back without disturbing unrelated work.

## Two-Loop Verification Model

Ket splits verification into two loops so routine landings stay fast while heavier checks still guard the codebase:

1. **Loop 1 — Synchronous Pre-Land Verification:** Runs *before* a patch can enter the active Frontier (`ket_check`, `ket_land`, `ket_resolve`, `ket check`). Covers structural validity, capability checks, typechecking, affected inline witnesses, and affected project test suites (including optional strict per-case red-to-green evidence).
2. **Loop 2 — Asynchronous Behavioral Probes & Two-Stage Finality:** Runs *after* Loop 1 in the background (outside the workspace lock) for slower integration or end-to-end suites. While Loop 2 is running, the patch is marked `Tentative`. If all probes pass, it becomes `Settled`. If a probe fails, Ket excises the bad patch and replays surviving unrelated work.

## 1. Selective Verification (Dirty Cone & Witness Indexing)

Running an entire repository's test suite on every small edit does not scale to multi-agent swarms. Because Ket knows the exact dependency graph:

- **Witness indexing (`crates/ket-core/src/witness.rs`):** Every registered witness and discovered test file is indexed by its target nodes. When a patch edits node `X`, Ket computes `X`'s **dirty cone** (the edited nodes plus their reverse callers/dependents) and runs **only** the witnesses and test files affected by that cone (plus any global/untargeted witnesses).
- **Automatic project test discovery (`crates/ket-lang/src/suites/`):** Ket discovers:
  - TypeScript & JavaScript `*.test.*` / `*.spec.*` files (including TSX) for Vitest and Jest
  - Python `test_*.py` / `*_test.py` files for pytest
  - Rust `#[test]` functions (including inline `#[cfg(test)] mod tests`) for Cargo
- **Real project toolchains:**
  - TypeScript/Svelte runs `tsc` using the project's `tsconfig.json` and linked `node_modules` (overridable via `KET_TSC_CMD`).
  - Rust projects run `cargo check --workspace` (with `--locked` when `Cargo.lock` exists), falling back to `rustc` for standalone fixtures.
  - Python uses the project's `.venv` when present (overridable via `KET_PYTHON_CMD`).

## 2. Warm Incremental Verification & Content-Addressed Verification Cache

Cold-compiling a whole project from scratch on every agent edit adds seconds of unnecessary overhead, and agents frequently retry edits, rebase previews over unrelated advances, or promote already-checked changes. Ket combines two complementary acceleration layers:

1. **Warm incremental overlays (`WarmVerificationPool`, `crates/ket-lang/src/warm.rs`):**
   - Instead of exporting the entire repository to a brand-new temp directory every time, Ket keeps a warm overlay directory per workspace.
   - On each check, it uses the Merkle trie diff (`O(k log N)`) to write **only** the newly modified or added files and delete removed files.
   - Compilers reuse their native incremental state (persistent TypeScript builder program / `--tsBuildInfoFile`, Cargo's build directory, `rustc` incremental state, and persistent Python worker) while guaranteeing identical verdicts to a cold check.
2. **Content-addressed verification cache (`VerificationCache`, `crates/ket-lang/src/cache.rs`):**
   - Keys every cached verdict on the four-part content address `(verifier_fingerprint, witness_or_suite_hash, transitive_subgraph_digest, config_and_asset_digest)`:
     - **Target nodes & transitive dependency cone:** Every node's full semantic Merkle digest (edges, contracts, bodies, language, file path, directives, exports, and external imports) across the transitive closure and same-module siblings.
     - **Witness / suite definition & runner config:** Inline witness body/targets or selected test suite source, selector, and runner argv.
     - **Config & lockfile assets:** Content digests of `tsconfig.json`, `Cargo.toml`, `Cargo.lock`, `package.json`, `pyproject.toml`, type definitions, and other non-test assets.
     - **Verifier & sandbox fingerprint:** Compiler/interpreter/runner binary digest and `--version` output (e.g. `tsc`, `rustc`, `cargo`, `python`, or configured test runner scripts) plus determinism/sandbox tier.
   - **Positive and negative caching:** Exact hits skip redundant typecheck, inline witness, and selected test-suite execution across `ket_check`, `ket_land`, preview auto-rebase, and promotion gates — returning both passing verdicts and cached compiler/test failure diagnostics immediately when an agent regenerates a semantically identical subgraph.
   - **Strict safety & determinism boundaries:**
     - **Red-to-green stays strictly sound:** Base-Frontier and candidate-Frontier outcomes are cached separately under their exact subgraph digests, and per-case red-on-base / green-on-candidate evaluation always runs on the reports.
     - **Determinism tier scoping:** Caches deterministic typechecks and sandboxed local unit witnesses/suites by default, supports seed-keyed bounded-TTL entries, and **never** caches across external-network effects (`EffectNet`), transient infrastructure errors/timeouts, or Loop-2 behavioral probes.
     - **Non-authoritative local artifact:** Stored under `.ket/cache/` as a bounded LRU / size-capped store completely ignored by `log.jsonl` consensus, backups, migrations, and native sync. `ket fsck` reports cache health non-fatally (and `--repair` prunes corrupt cache entries) without ever failing repository integrity if `.ket/cache/` is deleted or corrupted.
   - **Observability & benchmarks:** `VerificationTimings` reports `cacheHits` / `cacheMisses`, `ket_metrics` exposes cache hit/miss/eviction counters, and `ket bench` measures cold vs. warm vs. cache-hit verification latency.

## 3. Strict Per-Case Red-to-Green Evidence

A common failure mode with autonomous coding agents is writing a **vacuous test** — a test that passes trivially even *before* the bug fix is applied (for example, asserting the wrong thing or accidentally catching an exception).

When `tests.redToGreen` is enabled in `.ket/config.json`, Ket enforces real test-driven evidence at the VCS layer:

1. **Inline witnesses:** Every new inline witness must **fail** against the base Frontier and **pass** on the candidate Frontier.
2. **Project test suites (Vitest, Jest, pytest, Cargo):**
   - When a patch adds or edits a test file, Ket **transplants** the changed test file onto the base Frontier and runs it there as well as on the candidate Frontier.
   - Ket collects machine-readable per-test-case reports (Vitest JSON, Jest JSON, pytest JUnit XML, and Cargo test output), matching each test case by a stable case ID (including parameterized test rows).
   - Every new or modified test case must be **red on base** and **green on candidate**.
   - **Fail-closed on ambiguity:** Setup errors, collection failures, skipped tests, missing reports, missing executables, or timeouts fail verification rather than silently passing.

## 4. Two-Stage Finality & Automatic Rollback

When background `probes` are configured in `.ket/config.json` (and opted into via `KET_TRUST_PROJECT_RUNNERS=1`):

```txt
Loop 1 passes ──► Patch lands as Tentative
                        │
                        ▼  (background probe worker, outside workspace lock)
              ┌─────────┴──────────┐
              │ All probes pass    │ Any probe exits non-zero
              ▼                    ▼
          Settled             RolledBack / Excised
                              - Bad patch excised from Frontier & envs
                              - Surviving unrelated patches replayed cleanly
                              - Later tentative patches only excised if they
                                can no longer replay cleanly
                              - Immutable audit log preserves full history
```

- **No silent loss on tool errors:** If a probe executable is missing or times out, the patch stays `Tentative` for retry on the next trusted open rather than silently settling.
- **Live notifications:** Finality state changes (`tentative`, `settled`, `excised`) are exposed in `ket_status` / `ket_explore` and streamed over SSE (`finality` events) and MCP resource subscriptions (`ket://status`).
- **Instant settlement when no probes are configured:** Without background probes, passing Loop 1 settles the patch immediately.

> **Next step (#99):** Extending background finality probes with first-class **stateful model checking and property-based testing** (Quint / TLA+, `fast-check`, `hypothesis`, `proptest`, `kani`), shortest counterexample traces attached to rollback events, and closed-loop pinning of shrunk counterexamples into fast Loop-1 regression witnesses is tracked in **#99**.

## 5. Current Execution Sandbox & Trust Boundary

Because project build scripts and test runners execute arbitrary code:

- **Explicit opt-in:** Configured project test runners and background probes are **disabled by default** and require setting `KET_TRUST_PROJECT_RUNNERS=1` in the process running `ket check`, `ket land`, `ket serve`, or `ket serve-http`.
- **What Ket enforces today (`crates/ket-lang/src/sandbox.rs`):**
  - Scrubs child process environment variables so secrets don't leak into witness processes
  - Enforces strict per-invocation wall-clock timeouts (default 60s, configurable 1–3600s) and kills runaway processes
  - Runs static AST effect detection (`EffectNet`, `EffectDb`) *before* executing witnesses so unauthorized network/DB code is blocked by policy first
- **Honest current limitation:** Today's runner does **not** yet enforce OS-level network, filesystem, or cgroup/AppContainer containment — a trusted runner executes with the host OS user's permissions. Only run project runners on reviewed repos, or inside an isolated container/VM, until **#40** (OS-level sandbox isolation and runtime effect enforcement) lands.
