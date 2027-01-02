# Verification & Finality

Merging code cleanly does not help if the combined code fails to compile or silently breaks behavior. Ket builds verification directly into the version control loop so bad edits are caught before they land — or cleanly rolled back without disturbing unrelated work.

## Pre-Publication Isolated Verification & Finality Model

Ket requires **verified local landing before advancing the authoritative Frontier** across standalone CLI (`ket land`), foreground MCP (`ket serve` / `ket_land`), and daemon service mode (`ket daemon` / `/api/lens/land`):

1. **Isolated Candidate Verification (Outside Workspace Lock):** Before any local landing advances the authoritative Frontier or appends to `.ket/log.jsonl`, Ket runs **all** required checks on the exact reconciled candidate in an isolated scratch workspace outside `.ket/lock` and outside the daemon workspace mutex:
   - Structural validity, capability/policy authorization, and information-flow checks
   - Typechecking and affected inline witnesses
   - Affected project test suites (including optional strict per-case red-to-green evidence)
   - All configured local-landing raw `probes` and structured `behavioralProbes` (running independent probes in parallel via isolated per-probe workspaces)
   - Secret/environment contract and resource witnesses
2. **Fail-Closed Publication Gate:** Any check failure, behavioral probe failure, timeout, cancellation, untrusted runner configuration, or missing runner executable **blocks publication immediately** and reports the exact reason (including any parsed `CounterexampleTrace`). Unverified candidates never enter `log.jsonl`, never become visible to other readers, and never create a `Tentative` record.
3. **Commit-Time Revalidation & Immediate Settlement:** After isolated verification succeeds, Ket acquires `.ket/lock`, revalidates both the exact candidate fingerprint/frontier and live authority (including actor revocation and certificate expiry) inside the same lock critical section, and commits directly as `FinalityState::Settled`. If another writer advanced the Frontier concurrently, Ket retries against the new Frontier and re-verifies the combined candidate.
4. **Recovery, Upgrade Safety, Excision & Hosted Gates:**
   - **Edit preservation:** Working directory lens files remain untouched on any failure, timeout, cancellation, or crash, and non-confidential blocked candidates + captured counterexample traces are preserved in the non-authoritative `.ket/recovery/blocked-landings.json` store for recovery and `ket witness pin-counterexample`. A candidate blocked by verification keeps its allocated patch ID (only the patch counter is persisted; the log and frontier are untouched), so later landings in any mode never reuse it and every recovery record maps to exactly one candidate.
   - **Legacy upgrade safety:** Workspaces upgraded from older Ket versions containing legacy `FinalityState::Tentative` records resolve them safely and synchronously on open (settling when no probes are configured or when trusted probes pass, rolling back with Theorem 11 guarantees when trusted probes fail, or blocking new landings with an actionable diagnostic when untrusted/unavailable without silently settling or falsely rolling back).
   - **Retained post-compromise excision & hosted gates:** Post-compromise security actor excision (`ket_excise_actor`) remains fully intact across settled history, and independent asynchronous hosted proposal verification gates (`ket-server` + `ket verifier` / `ket.verifier/v1`) continue to run asynchronously on remote verifier workers.
   - **Unified signed change-set landing (`#391`):** On repositories with an active signed `FormatActivationRecord` (`minWriteProtocolVersion = 2`; default writes remain gated on `ket-patch-v1:` until `#387` rollout gates pass), MCP (`ket_land` / `ket_resolve`) and filesystem lens (`ket land` in both standalone and per-user service modes) verify all members together atomically through the exact same pre-publication checks, reject the entire change set if any single member is denied or fails verification, preserve independent member patch identities without introducing false causal dependencies, and return `changeSetId`, `memberPatchIds`, `goalId`, `status`, and settled per-member `finality`.

### Deterministic Gate Order & Preexisting Conflict Policy (`#487`)

Across `ket check` (default frontier-reconciled and `--local`), `ket land` (standalone, active daemon, per-user service, `v1` patches, and `v2` signed change sets), and MCP (`ket_check` / `ket_land`), Ket enforces a single deterministic gate order independent of environment:

1. **Authority, capability policy & information-flow preflight (`E_PERMISSION_DENIED`, exit `6`):** Validates actor identity, certificate scope/revocation, module/track capability policy, and information-flow rules before graph application or verification.
2. **Structural & algebraic dry-run (`E_CONFLICT`, exit `4`):** Applies candidate operations via `apply_patch_set` / `solve_component` to detect structural conflicts (`DuplicateName`, `DanglingReference`, `ConcurrentRename`, `ConcurrentMove`, `DeleteVsModify`, `MissingNode`), superpositions, and causal conflicts. Any conflict stops execution immediately before language verification (`verify.run`) or `ket:env-contracts` runs.
3. **Candidate verification (`E_VERIFICATION_FAILED`, exit `3`, or `E_MISSING_DEPENDENCY`, exit `8`):** Runs dependency/derived resource checks, language typechecking and affected inline witnesses (`verify.run`), affected project test suites and landing probes, and Loop-1 static witnesses (`ket:secret-scanner`, `ket:env-contracts`, and resource witnesses).

**Preexisting unrelated conflicts remain fail-closed:** Ket preserves its correctness gates rather than downgrading preexisting base violations to warnings or waiving them on unrelated edits. Structural conflicts detected in the applied candidate (including preexisting `DuplicateName` collisions inside a touched module) continue to block with `E_CONFLICT` (exit `4`) before verification, and preexisting Loop-1 static witness violations in untouched files (such as undeclared `env::var` / `process.env` reads flagged by `ket:env-contracts`) continue to block with `E_VERIFICATION_FAILED` (exit `3`) after `verify.run`. Non-self-contained partial slices of external repositories (such as the 400-file `rs0`/`ts0` benchmark slices) are therefore expected to fail verification cleanly with exit `3` after running `verify.run`, while self-consistent verification benchmarks use pinned self-contained fixtures (`rust_verify`, `ts_verify`).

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

## 4. Pre-Publication Behavioral Probes, Stateful Model Checking & Property-Based Probes

When `probes` or structured `behavioralProbes` are configured in `.ket/config.json` (and opted into via `KET_TRUST_PROJECT_RUNNERS=1`), Ket executes them **before publication** in isolated per-probe workspaces (permitting parallel execution across independent probes and suites) outside `.ket/lock`:

```txt
Candidate reconciled ──► Isolated verification outside .ket/lock
                         (typecheck, witnesses, suites, & behavioral probes in parallel)
                                    │
                       ┌────────────┴────────────┐
                       │ All required checks     │ Any failure, timeout,
                       │ and probes pass         │ cancellation, or missing runner
                       ▼                         ▼
           Revalidate candidate +           Publication BLOCKED
           live authority under             - Authoritative Frontier unchanged
           .ket/lock (zero TOCTOU)          - Other readers never see candidate
                       │                    - Local lens edits preserved on disk
                       ▼                    - CounterexampleTrace reported & saved
               Settled immediately            in .ket/recovery/blocked-landings.json
                                              for `ket witness pin-counterexample`
```

### Declarative Model-Checking & Property-Based Runners (`tests.behavioralProbes`)

`.ket/config.json` supports structured `behavioralProbes` profiles for both finite state-machine model checkers and property-based / stateful fuzzing suites:

- **Finite state-machine model checkers:** `quint`, `tla` (Quint / TLC state-transition exploration)
- **Property-based & stateful fuzzing suites:** `fast-check`, `hypothesis`, `proptest`, `kani`
- **Custom structured adapters:** `json` (structured `{ "passed": false, "counterexample": { ... } }` output) and `command` (auto-detecting counterexample parser)

Each profile supports explicit `id`, `kind`, `command`, `timeoutMs`, `seed`, `maxExamples`, `maxSteps`, `targetPaths`, `specFiles`, `runAsBackgroundProbe` (default `true`, meaning the probe runs before every local landing; set `false` to restrict it to `requireOnIntegrateTracks` promotion gates), `requireOnIntegrateTracks` (e.g. `["staging", "prod"]`), and `allowCache` (default `false`).

- **Identical Pre-Publication Finality & Track Promotion Gates:** Standalone `ket land`, foreground MCP `ket_land`, and daemon service mode all enforce the exact same pre-publication checks and settle immediately upon commit (`FinalityState::Settled`). Probes with `runAsBackgroundProbe: false` and `requireOnIntegrateTracks: ["staging", "prod"]` run synchronously during `ket_integrate` / `ket integrate` (and direct landings targeting those tracks), blocking promotion with the structured counterexample trace whenever an invariant is violated.
- **OS sandbox & cache discipline:** Every behavioral probe executes inside Ket's OS-level sandbox (`crates/ket-lang/src/sandbox.rs`) with scrubbed host environment variables and safe `KET_PROBE_*` configuration variables. Unseeded probes and probes with `allowCache: false` **never** read or write `.ket/cache/`; seeded probes may opt into bounded-TTL `SeededBounded` caching only when `allowCache: true`, an explicit `seed` is set, `--fresh` / `fresh` is not requested, and execution is sandboxed without `EffectNet`.
- **Shortest counterexample traces (`CounterexampleTrace`):** When a structured behavioral probe fails, Ket parses the minimal/shrunk failing input and state-transition steps (Quint `[State N]`, TLA+ `State N:`, `hypothesis` `Falsifying example:`, `proptest` `minimal failing input:`, `fast-check` `Counterexample:` + `Shrunk N time(s)`, `kani` concrete playback, or structured JSON), blocks publication before the Frontier advances, returns the `CounterexampleTrace` directly in the landing/check diagnostics, and records a redacted recovery entry in `.ket/recovery/blocked-landings.json` (outside authoritative consensus) so `ket status`, `ket witness list`, and `ket witness pin-counterexample` can inspect and pin it.
- **Fail-closed on tool errors, timeouts, and cancellation:** If a probe executable is missing, untrusted, times out, or is cancelled, Ket **blocks publication** and reports the exact reason rather than advancing the Frontier or creating a `Tentative` record.
- **Safe legacy tentative resolution on upgrade:** Workspaces upgraded from older Ket releases that still contain `FinalityState::Tentative` records in `.ket/state.json` resolve them synchronously on open (settling if no probes are configured or trusted probes pass, rolling back with Theorem 11 guarantees if trusted probes fail, or blocking new landings with an actionable diagnostic if untrusted/missing until resolved).

### Closed-Loop Counterexample Pinning (Layer 3/4 → Layer 1)

Once a model checker or property-based probe catches a bug and captures a `CounterexampleTrace` (either from a blocked local landing or a legacy rolled-back record), any authorized actor can pin that minimal reproduction as a permanent, millisecond Layer-1 regression `Witness` (Python, TypeScript, or Rust):

- **CLI:** `ket witness pin-counterexample <patch-id-or-witness-id> [--target-node <node-or-symbol>] [--language py|ts|rs] [--code <override>]` (and `ket witness list` to inspect registered witnesses and captured counterexamples).
- **Daemon RPC / MCP:** `ket_pin_counterexample` verifies the synthesized regression witness against the current Frontier (and confirms red-to-green detection against the reconstructed failing candidate), signs a witness-registration patch with ML-DSA-87, and indexes it in `WitnessIndex` so every future `ket_check` and `ket_land` catches that exact regression synchronously in milliseconds.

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
