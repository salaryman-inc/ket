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

Cold-compiling a whole project from scratch on every agent edit adds seconds of unnecessary overhead, and agents frequently retry edits, rebase proposals over unrelated advances, or integrate already-checked changes. Ket combines two complementary acceleration layers:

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
   - **Positive and negative caching:** Exact hits skip redundant typecheck, inline witness, and selected test-suite execution across `ket_check`, `ket_land`, proposal auto-rebase, and integration gates — returning both passing verdicts and cached compiler/test failure diagnostics immediately when an agent regenerates a semantically identical subgraph.
   - **Strict safety & determinism boundaries:**
     - **Red-to-green stays strictly sound:** Base-Frontier and candidate-Frontier outcomes are cached separately under their exact subgraph digests, and per-case red-on-base / green-on-candidate evaluation always runs on the reports.
     - **Determinism tier scoping:** Caches deterministic typechecks and sandboxed local unit witnesses/suites by default, supports seed-keyed bounded-TTL entries, and **never** caches across external-network effects (`EffectNet`), unsandboxed witness runs (`--unsafe-unsandboxed-witnesses`), transient infrastructure errors/timeouts, or Loop-2 behavioral probes.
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

## 4. Two-Stage Finality, Stateful Model Checking & Property-Based Probes

When background `probes` or structured `behavioralProbes` are configured in `.ket/config.json` (and opted into via `KET_TRUST_PROJECT_RUNNERS=1`):

```txt
Loop 1 passes ──► Patch lands as Tentative
                        │
                        ▼  (background probe worker, outside workspace lock, inside OS sandbox)
              ┌─────────┴──────────┐
              │ All probes pass    │ Any probe exits non-zero
              ▼                    ▼
          Settled             RolledBack / Excised
                              - Bad patch excised from Frontier & tracks
                              - Surviving unrelated patches replayed cleanly
                              - Later tentative patches only excised if they
                                can no longer replay cleanly
                              - Structured CounterexampleTrace persisted in finality state
                              - Immutable audit log preserves full history
```

### Declarative Model-Checking & Property-Based Runners (`tests.behavioralProbes`)

`.ket/config.json` supports structured `behavioralProbes` profiles for both finite state-machine model checkers and property-based / stateful fuzzing suites:

- **Finite state-machine model checkers:** `quint`, `tla` (Quint / TLC state-transition exploration)
- **Property-based & stateful fuzzing suites:** `fast-check`, `hypothesis`, `proptest`, `kani`
- **Custom structured adapters:** `json` (structured `{ "passed": false, "counterexample": { ... } }` output) and `command` (auto-detecting counterexample parser)

Each profile supports explicit `id`, `kind`, `command`, `timeoutMs`, `seed`, `maxExamples`, `maxSteps`, `targetPaths`, `specFiles`, `runAsBackgroundProbe` (default `true`), `requireOnIntegrateTracks` (e.g. `["staging", "prod"]`), and `allowCache` (default `false`).

- **Fast Loop-1 + Asynchronous Loop-2 + Synchronous Integration Gates:** Routine `ket_land` calls stay fast by running Loop-1 unit/contract checks synchronously while executing heavier model-checking and property probes asynchronously in Loop 2. Setting `requireOnIntegrateTracks: ["staging", "prod"]` additionally executes those probes **synchronously** during `ket_integrate` / `ket integrate`, blocking integration with the structured counterexample trace whenever an invariant is violated.
- **OS sandbox & cache discipline:** Every behavioral probe executes inside Ket's OS-level sandbox (`crates/ket-lang/src/sandbox.rs`) with scrubbed host environment variables and safe `KET_PROBE_*` configuration variables. Loop-2 background probes and unseeded probabilistic probes **never** read or write `.ket/cache/`; synchronous integration-gate probes may opt into bounded-TTL `SeededBounded` caching only when `allowCache: true`, an explicit `seed` is set, and execution is sandboxed without `EffectNet`.
- **Shortest counterexample traces (`CounterexampleTrace`):** When a structured behavioral probe fails, Ket parses the minimal/shrunk failing input and state-transition steps (Quint `[State N]`, TLA+ `State N:`, `hypothesis` `Falsifying example:`, `proptest` `minimal failing input:`, `fast-check` `Counterexample:` + `Shrunk N time(s)`, `kani` concrete playback, or structured JSON), transitions the tentative patch to `FinalityState::RolledBack` (`"rolled_back"`), persists the `CounterexampleTrace` durably in finality state, and surfaces it in `ket_status`, `ket status`, and `finality` SSE events.
- **No silent loss on tool errors:** If a probe executable is missing or times out, the patch stays `Tentative` for retry on the next trusted open rather than silently settling or falsely rolling back.
- **Instant settlement when no background probes are configured:** Without background probes, passing Loop 1 settles the patch immediately.

### Closed-Loop Counterexample Pinning (Layer 3/4 → Layer 1)

Once a model checker or property-based probe catches a bug and persists a `CounterexampleTrace`, any authorized actor can pin that minimal reproduction as a permanent, millisecond Loop-1 regression `Witness` (Python, TypeScript, or Rust):

- **CLI:** `ket witness pin-counterexample <patch-id-or-witness-id> [--target-node <node-or-symbol>] [--language py|ts|rs] [--code <override>]` (and `ket witness list` to inspect registered witnesses and captured counterexamples).
- **Daemon RPC / MCP:** `ket_pin_counterexample` verifies the synthesized regression witness against the current Frontier, signs a witness-registration patch with ML-DSA-87, and indexes it in `WitnessIndex` so every future `ket_check` and `ket_land` catches that exact regression synchronously in milliseconds.

## 5. OS-Level Execution Sandbox & Runtime Effect Enforcement

Because witnesses, project test runners, and background probes execute repository code, Ket pairs static capability checks (`authorize_patch` / `EffectNet` / `EffectDb`) with **OS-level runtime containment** (`crates/ket-lang/src/sandbox.rs`):

- **Linux:** Runs witnesses inside `bwrap` (bubblewrap) namespaces (`--unshare-net`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`, read-only OS/toolchain bind mounts, writable access restricted strictly to the temporary scratch verification directory, hiding `$HOME/.ket`, `$HOME/.ssh`, `/etc/shadow`, and unrelated host files), paired with `prlimit` resource caps (`RLIMIT_DATA`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`). When `bwrap` is unavailable, Ket probes `unshare -r -n` and `prlimit` and reports the exact primitive status.
- **macOS:** Runs witnesses under Seatbelt (`sandbox-exec -p <profile>`) denying `(deny network*)` unless authorized, restricting writes to the temporary verification workspace, explicitly denying `$HOME/.ket` and `$HOME/.ssh`, and applying POSIX `ulimit` resource caps.
- **Windows:** Runs witnesses inside a **Win32 AppContainer** (denying all outbound/inbound sockets unless authorized `EffectNet` is granted, and restricting filesystem access to system/toolchain roots plus the temporary verification workspace) bound atomically via `PROC_THREAD_ATTRIBUTE_JOB_LIST` to a **Win32 Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_JOB_MEMORY`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`, `JOB_OBJECT_LIMIT_JOB_TIME`) so memory bombs and fork bombs terminate cleanly with zero leaked processes.
- **Capability-threaded network enforcement:** Outbound network is **denied by default** for every witness and test runner invocation. Network access is unlocked only when the verified patch declares/touches `EffectNet` **and** every patch in the batch is authorized by an effective `CapabilityPolicy` / `CertScope` (`allowNewNetworkEffect` / `allowNetworkEffects`) or an independent authorized co-signer.
- **Structured runtime telemetry:** Every witness execution attaches `SandboxTelemetry` (backend, enforced flags, and classified `SandboxViolationKind` violations such as `network_blocked`, `filesystem_blocked`, `memory_limit_exceeded`, `process_limit_exceeded`, `cpu_limit_exceeded`, `timeout_exceeded`, or `sandbox_unavailable`) to `WitnessResult` and `VerificationResult`, failing closed on any blocked effect or resource cap hit.
- **Fail-closed fallback & explicit opt-in:** Ket probes real OS sandbox primitives at runtime (rather than trusting `PATH` presence alone). If required isolation primitives are unavailable (for example, inside a restricted container without unprivileged user namespaces), verification **fails closed** unless the operator explicitly opts in via `--unsafe-unsandboxed-witnesses` (on `ket check`, `ket land`, `ket serve`, `ket daemon start`) or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`. Run `ket doctor` to inspect live OS sandbox primitive availability.
- **Project runners opt-in:** Configured project test runners and Loop-2 probes remain disabled by default until `KET_TRUST_PROJECT_RUNNERS=1` is set in the process running Ket, and run inside the same OS sandbox and wall-clock timeout (default 60s, configurable 1–3600s).

See [Verification attestations and outbound workers](verifier.md) for signed evidence, Track gates, deployment, and the hosted protocol.
