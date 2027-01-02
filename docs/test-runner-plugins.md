# Independent Test Runner Plugins (`ket.test-runner/v1`)

Ket decouples test framework integration from core verification and language adapters using signed, independently versioned test runner plugins. Teams can add new test frameworks, run multiple frameworks for one language (for example, `pytest` and Python `unittest`, or `jest` and `vitest`), or use one polyglot framework across multiple languages without rebuilding Ket, editing a language adapter, or rewriting tests as inline probes.

## Trust Boundary and Responsibilities

Ket retains full control over security, selection, scheduling, execution, caching, and landing decisions:

| Responsibility | Owner |
| --- | --- |
| Signature verification, `SHA-512` pinning, `ket.plugins` review contract | Ket host |
| Explicit runner execution opt-in (`KET_TRUST_PROJECT_RUNNERS=1`) | Ket host |
| Affected-test selection, transitive dependency cone, safe widening | Ket host |
| OS sandbox (`bwrap` / Seatbelt / AppContainer), scrubbed env, network deny, timeouts, cancellation | Ket host |
| Process / warm worker / compiled artifact execution & isolation scoping | Ket host |
| Deterministic evidence caching, invalidation, red-to-green gating, landing decisions | Ket host |
| Test discovery (stable IDs, source locations, semantic bindings) | Test runner plugin |
| Translating selected IDs into validated invocation plans | Test runner plugin |
| Normalizing framework output/reports into structured case/suite outcomes | Test runner plugin |

Untrusted project code always executes inside Ket's existing OS sandbox boundary. Standalone probes (`tests.probes` and `tests.behavioralProbes`) remain available independently.

## Versioned Plugin Contract (`ket.test-runner/v1`)

Test runner plugins are packaged as signed `ket.plugin/v2` packages declaring capability `"test_runner"`. They communicate with Ket over sandboxed line-delimited JSON-RPC 2.0 on stdio:

1. **`plugin/capabilities`**: Negotiates `testRunner` metadata:
   - `contractVersion`: must equal `"ket.test-runner/v1"` (incompatible versions fail closed with an actionable diagnostic).
   - `framework`, `pluginVersion`, `languages` (e.g. `["py"]` or `["*"]`), `granularities` (`["case", "file", "suite"]`).
   - Optional capabilities: `supportsBatching`, `supportsPersistentWorker`, `supportsCompiledArtifacts`, `supportsPerCaseReport`, `supportsRedToGreen`, `supportsCaseIsolation`, and an optional conformance `fixture`.
2. **`test_runner/discover`**: Receives only authorized, non-secret, non-opaque files and semantic symbols from the graph. Returns stable suite and case IDs, relative source locations, selectors, and semantic node bindings (`exact`, `inferred`, or `uncertain`). Ket rejects unauthorized node references, duplicate IDs, and path traversals.
3. **`test_runner/plan`**: Receives Ket's selected targets, requested granularity, configured command argv, report directory, batching toggle, and execution mode. Returns validated `batches` (`program`, `args`, optional `cwd`, optional `reportPath`, `expectedSuiteIds`, `expectedCaseIds`, `caseIsolated`, `widened`, `useWarmWorker`). Ket validates executable identity against the configured command and enforces workspace/report directory containment. Unsupported narrower selectors safely widen (`case` -> `file` -> `suite`) or fail closed with an actionable error.
4. **`test_runner/parse_results`**: Receives process exit status, timeout/cancellation state, stdout/stderr, and report file contents. Returns normalized per-suite and per-case outcomes (`passed`, `failed`, `error`, `timed_out`, `skipped`). Missing suites/cases in a batch, malformed reports, exit-code mismatches, and zero executed tests always fail closed and never count as passes.
5. **`test_runner/warm_run`** (optional, negotiated via `supportsPersistentWorker: true`): Runs inside a dedicated sandboxed persistent worker process strictly scoped by `(pluginId, pluginVersion, sha512, config/command fingerprint, toolchain/dependency environment fingerprint, SandboxPolicy, WorkerIsolationScope, runRole)`. On POSIX, both the first-party `pytest` warm worker and the sample `unittest` warm worker pre-import the runtime/framework once in a pristine parent process that never executes test code and `fork` a fresh isolated child process per request (`PR_SET_PDEATHSIG` + signal/EOF child cleanup on timeout or cancellation), ensuring `builtins`, baseline modules, fixtures, threads, and environment mutations never leak across sequential requests. Non-POSIX platforms or non-standard/wrapper `pytest` invocations safely fall back to one-shot execution preserving exact command semantics. Whenever `isolationGuaranteed` is `false` (for example, workspace file side effects), a timeout/cancellation occurs, a crash happens, or toolchain/dependency manifests or environment variables change in the same process, Ket discards or invalidates the worker immediately.

## First-Party Runners and Sample External Plugin

Ket ships first-party `ket.test-runner/v1` plugins for:

- `pytest` (Python, JUnit XML per-case reporting, batching, optional sandboxed warm worker, `redToGreen`)
- `jest` (TS/JS, JSON per-case reporting, batching, `redToGreen`)
- `vitest` (TS/JS, JSON per-case reporting, batching, `redToGreen`)
- `cargo` (Rust, validated compiled test binary reuse via `cargo test --no-run --message-format=json` + batched binary execution, `redToGreen`)
- `blood` compatibility bridge (see [Blood compatibility and migration](#blood-compatibility-and-migration))

Ket also ships a real independent external framework plugin for Python stdlib `unittest` at `plugins/test-runners/unittest/ket_runner_unittest.py`. It works without rebuilding Ket or editing `ket-lang-python`.

## Conformance Suite

Validate any external test runner plugin under Ket's OS sandbox before publishing or installing it:

```sh
ket plugin test plugins/test-runners/unittest/ket_runner_unittest.py
```

To test against an external fixture file instead of the plugin's embedded `testRunner.fixture`:

```sh
ket plugin test ./my_runner.py --fixture ./conformance-fixture.json
```

The conformance suite verifies capability negotiation, deterministic discovery, authorized binding validation, invocation plan containment, sandboxed passing/failing execution, fail-closed malformed report handling, batching equivalence, warm worker reuse/isolation, and `redToGreen` base-vs-candidate separation.

## Installation and Publishing

Publish a signed package entry with capability `"test_runner"` in your plugin source's `index.json` (signed with the publisher's ML-DSA-87 or LMS key over `Package::payload()`):

```json
{
  "id": "unittest",
  "version": "1.0.0",
  "protocol": "ket.plugin/v2",
  "semanticSchema": 1,
  "storageVersion": 1,
  "capabilities": ["test_runner"],
  "extensions": [],
  "mediaTypes": [],
  "signatures": [],
  "platforms": {
    "any": {
      "file": "ket_runner_unittest.py",
      "sha512": "<128-lowercase-hex-sha512>"
    }
  }
}
```

Install, review, and commit the plugin pin in your workspace:

```sh
ket plugin source add team /path/to/releases --public-key "$PUBLISHER_PUBLIC_KEY_B64"
ket plugin install unittest@1.0.0
ket diff ket.plugins
ket land -m "Pin unittest test runner plugin"
ket plugin verify
```

Upgrading a plugin (`ket plugin install unittest@1.1.0` + `ket land`) updates `ket.plugins` and automatically invalidates cached verification evidence because plugin ID, version, contract version, and artifact `SHA-512` are included in cache keys.

## Configuration

### Preserving Existing `tests.runners`

Existing `.ket/config.json` runner arrays continue working unchanged:

```json
{
  "tests": {
    "runners": {
      "pytest": ["python3", "-m", "pytest"],
      "cargo": ["cargo", "test", "--offline"]
    },
    "redToGreen": true
  }
}
```

### Independent Plugins, Mixed Frameworks, and Overlap Selection

Configure external or first-party runner plugins under `tests.runnerPlugins`:

```json
{
  "tests": {
    "runners": {
      "pytest": ["python3", "-m", "pytest"]
    },
    "runnerPlugins": {
      "unittest": {
        "command": ["python3"],
        "include": ["ut_*.py", "tests/unit/"],
        "granularity": "case",
        "batching": true,
        "warmWorkers": true
      }
    },
    "redToGreen": true,
    "overlapPolicy": "error",
    "suiteOwners": {
      "tests/shared_case.py": "unittest"
    }
  }
}
```

- **Overlapping discovery**: When multiple enabled runners claim the same file without `include`/`exclude` disambiguation or `suiteOwners`, Ket fails closed with an actionable diagnostic by default (`overlapPolicy: "error"`). Set `include`/`exclude`, `suiteOwners`, or `overlapPolicy: "run_all"` to declare intent explicitly.
- **Explicit opt-in**: Set `KET_TRUST_PROJECT_RUNNERS=1` only after reviewing `.ket/config.json`, `ket.plugins`, and the project.
- **Cargo compiled artifact reuse**: Enabled by default (`reuseCargoArtifacts: true`) for compatible `cargo test` commands. Ket builds test targets once (`cargo test --no-run --message-format=json`) inside the OS sandbox, verifies each compiled binary's `SHA-512` digest, and executes selected tests directly in batched invocations. Any change to source files, `Cargo.toml`, `Cargo.lock`, dependencies, toolchain, target, features, build flags, or sandbox policy forces a clean rebuild.

## Blood Compatibility and Migration

Existing Blood repositories continue running synchronous `test "label"` and `prop "label"` cases through Ket's query-v2 `Overlay` compatibility bridge (`blood-compat`), alongside independent `blood-property` and `blood-model` behavioral probes. See [blood.md](blood.md).

To migrate a Blood repository to an independent signed test runner plugin:

1. Publish and verify a signed `ket.test-runner/v1` plugin for Blood with capability `"test_runner"`.
2. Pin it in `ket.plugins` (`ket plugin install blood-runner@1.0.0`) and declare it under `tests.runnerPlugins.blood` in `.ket/config.json`.
3. When `tests.runnerPlugins.blood` is configured, Ket automatically disables the legacy language-provided Blood discovery path so cases are never executed twice.

## Timing Breakdowns

Pass `-v` / `--verbose` (or `--json -v`) to `ket check` to inspect separate test runner phase timings and reuse telemetry under `diagnostics.timings.runnerBreakdown`:

- `selection`, `runnerStartup`, `discovery`, `compilation`, `testExecution`, `resultProcessing` — each reported explicitly as `{"status": "measured", "durationMs": ...}` or `{"status": "unavailable", "reason": "..."}`.
- Reuse and execution counters: `invocations`, `batchedInvocations`, `workerSpawns`, `workerReuses`, `workerDiscards`, `artifactBuilds`, `artifactReuses`, `evidenceHits`, `evidenceMisses`, `widenedSelections`.
- All diagnostic fields pass through Ket's redaction registry so secrets and sensitive tokens are never emitted.

## Focused Reproducible Benchmark

Run the focused benchmark harness against your local build:

```sh
cargo build --locked -p ket-cli -p ket-daemon -p ket-lang-python -p ket-lang-rust -p ket-lang-ts
python3 benchmarks/test-runners/bench_test_runners.py --samples 7 --cargo-samples 5
```

Reference measurements recorded in [`benchmarks/test-runners/reference-report.json`](../benchmarks/test-runners/reference-report.json):

- **Environment**: `Linux-7.0.0-56-generic-x86_64-with-glibc2.43`, 16 CPUs, Python `3.14.4`, `rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`, debug `ket` binary (`CARGO_PROFILE_DEV_DEBUG=0`, Linux `bubblewrap` OS sandbox active).
- **Sample size**: `n = 7` for Python/`unittest` scenarios, `n = 5` for Cargo scenarios (`n = 1` for single cold daemon build).
- **Process accounting**: Every `unittest_plugin_*_warm_worker` run executes inside a fresh forked child process spawned from 1 persistent pre-imported parent worker (`1` persistent worker spawned + `1` isolated child fork per batched run, verifying all expected cases passed), compared against `N` full cold interpreter startups in separate mode and `1` full cold startup in batched one-shot mode.

| Scenario | Mode | Selected Tests | Samples | Invocations / Run | Cold Procs / Run | Isolated Forks / Run | Median (ms) | p95 (ms) | Notes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `unittest_plugin_1_tests_separate` | Separate one-shot | 1 | 7 | 1 | 1 | 0 | 29.79 | 30.37 | Direct `unittest` plugin, 1/1 case verified |
| `unittest_plugin_1_tests_batched` | Batched | 1 | 7 | 1 | 1 | 0 | 30.65 | 31.84 | 1 test batch, 1/1 case verified |
| `unittest_plugin_1_tests_warm_worker` | Fork-isolated warm worker | 1 | 7 | 1 | 0 | 1 | 3.14 | 3.40 | 1 persistent worker + 1 fork/run, 7 reuses (9.5x faster) |
| `unittest_plugin_8_tests_separate` | Separate one-shot | 8 | 7 | 8 | 8 | 0 | 247.98 | 254.16 | 8 cold launches, 8/8 cases verified |
| `unittest_plugin_8_tests_batched` | Batched | 8 | 7 | 1 | 1 | 0 | 31.36 | 32.62 | 1 cold launch, 8/8 cases verified (7.9x faster) |
| `unittest_plugin_8_tests_warm_worker` | Fork-isolated warm worker | 8 | 7 | 1 | 0 | 1 | 3.79 | 4.14 | 1 persistent worker + 1 fork/run, 8/8 cases verified (65.4x vs separate, 8.3x vs batched) |
| `cli_python_1_tests_separate_miss` | CLI `ket check` separate | 1 | 7 | 1 | 1 | 0 | 173.48 | 187.16 | End-to-end sandboxed check |
| `cli_python_8_tests_separate_miss` | CLI `ket check` separate | 8 | 7 | 8 | 8 | 0 | 404.36 | 405.97 | 8 sandboxed runs |
| `cli_python_8_tests_batched_miss` | CLI `ket check` batched | 8 | 7 | 1 | 1 | 0 | 180.26 | 181.62 | 1 sandboxed run (2.2x faster) |
| `cli_python_8_tests_cache_hit` | CLI `ket check` cache hit | 8 | 7 | 0 | 0 | 0 | 119.88 | 122.90 | 8 evidence hits, 0 runs |
| `cli_python_8_tests_check_then_land_check` | `check` -> `land` (`check`) | 8 | 7 | 1 | 1 | 0 | 178.52 | 190.47 | Populates deterministic cache |
| `cli_python_8_tests_check_then_land_land` | `check` -> `land` (`land`) | 8 | 7 | 0 | 0 | 0 | 141.07 | 144.60 | Reuses 9 checks (median); includes signing/commit |
| `cargo_6_tests_separate_no_artifact_reuse` | Separate `cargo test` | 6 | 5 | 6 | 6 | 0 | 568.02 | 579.44 | 6 Cargo invocations |
| `cargo_6_tests_batched_artifact_reuse` | Compiled artifact + batch | 6 | 5 | 1 | 1 | 0 | 462.39 | 467.31 | 1 build + 1 batched binary launch |
| `cargo_1_test_batched_artifact_reuse` | Compiled artifact + batch | 1 | 5 | 1 | 1 | 0 | 461.33 | 477.86 | 1 build + 1 binary launch |
| `cargo_6_tests_service_cold_build` | Service cold build | 6 | 1 | 1 | 1 | 0 | 474.91 | 474.91 | 1 build + 1 batched binary launch |
| `cargo_6_tests_service_cache_hit` | Service cache hit | 6 | 5 | 0 | 0 | 0 | 198.92 | 199.77 | 0 invocations |

## CI Example: Running Affected Tests Against a Known Base

This CI example verifies pinned plugins offline, runs only affected tests against the workspace's known base Frontier, and prints which tests ran, why they were selected, and the phase timing breakdown:

```yaml
name: Ket Affected Tests
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  affected-tests:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1

      - name: Verify pinned signed plugins offline
        run: |
          ket plugin verify --offline

      - name: Run affected tests against the base Frontier and inspect what ran
        env:
          KET_TRUST_PROJECT_RUNNERS: "1"
        run: |
          set -euo pipefail
          ket --json --explain -v check . > check-report.json
          python3 - <<'PY'
          import json
          report = json.load(open("check-report.json", encoding="utf-8"))
          print("ok:", report["ok"])
          print("baseFrontier:", report.get("candidate", {}).get("baseFrontier"))
          print("witnessResults:")
          for w in report.get("verification", {}).get("witnessResults", []):
              print(f"  - {w['witnessId']}: passed={w['passed']}")
          rb = report.get("diagnostics", {}).get("timings", {}).get("runnerBreakdown", {})
          print("runnerBreakdown:", json.dumps(rb, indent=2))
          if not report["ok"]:
              raise SystemExit(1)
          PY
```

To force a full re-execution ignoring cached deterministic evidence, pass `--fresh` to `ket check`.
