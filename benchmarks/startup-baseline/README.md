# CLI startup, workspace open and process lifetime baseline (#397)

[Issue 397](https://github.com/salaryman-inc/ket/issues/397) · [Sampling contract (#377)](../resources/README.md)

The archived runs recorded wait duration for the daemon startup lock but always marked that lock as uncontended. Their contention counts may understate contention. New runs check whether the startup lock is already held.

| Report | Code | Coverage |
|---|---|---|
| [PRE-CHANGE-c57dd8f.md](PRE-CHANGE-c57dd8f.md) | `c57dd8f`, before standalone-default execution (#399) | small, rs0, ts0 (24 pairs each), full Kibana `watch --once` |
| [STANDALONE-4683ade.md](STANDALONE-4683ade.md) | `4683ade` + this suite, after #399, before single-owner execution (#400/#449) | small, rs0, ts0 (24 pairs each), full Kibana `watch --once` |
| [BASELINE.md](BASELINE.md) | `c278d44` after #400/#449 | small (24 pairs); rs0 `status`, `sync`, `lens spawn`, `watch --once` |

All three were taken on the same shared Linux host. Timing is observational, and host load varied between runs. Each report's **Coverage & Gaps** section says what could not be compared.

This suite measures what each CLI command costs before it does any real work. It covers `status`, `check`, `land`, `sync`, `lens spawn` and `watch --once`, each in four service states:

| State | Meaning |
|---|---|
| `absent` | No daemon running and no daemon descriptor present. |
| `cold` | Managed daemon just started (`--workspace-unload-secs 0`) and has served no requests yet. |
| `warm` | As `cold`, after a `ket_search` request and, on the Rust and Kibana fixtures, a `ket_read` of the probe symbol. |
| `dormant` | Daemon started with `--workspace-unload-secs 2 --pressure-idle-secs 1`. The run waits until the daemon's metrics report `dormant` residency, so the workspace has to wake on demand. |

Each run records:

- wall time;
- initialization time, from process start until command work begins (`cli.startup`, `cli.discovery`, `workspace.load`);
- command work time (`cli.command_work`);
- a phase breakdown covering startup, discovery, workspace load, lock wait, graph hydration, signing, verification and persistence;
- simultaneous peak memory of the CLI, daemon and language-worker process tree;
- surviving daemons and workers after the CLI exits;
- deterministic counters: workspace opens (CLI and daemon), graph hydrations, daemon spawns and wakes, worker spawns, lock acquisitions and contentions, and sign, verify and persist operations.

Each run also records the exit code and the first `ket error` line of any command that exits non-zero. Non-zero exits appear in the Status column, so a fast failure cannot pass as a fast command.

## Headline findings (observational; deterministic counters are the reliable comparison)

- Since #400/#449, daemon-backed `land`, `sync`, `lens spawn` and `watch --once` open no workspace in the CLI, and a dormant daemon is woken exactly once (`BASELINE.md`).
- With no daemon running, every measured command on `main` finishes with no surviving daemon or worker. On `c57dd8f`, `land`, `sync`, `lens spawn` and `watch --once` spawned a daemon and left it running. On the small fixture, absent-state `land` peak tree memory fell from 90 MiB to 44 MiB.
- Full Kibana `watch --once` is faster: 59–73 s on `main` vs 88–150 s pre-change. CLI peak memory rose from 872 MiB to 1,056 MiB. The absent-state process tree peaked at 1,055 MiB vs 1,468 MiB, only because no daemon is spawned. In daemon-backed states the tree peak rose from about 1,470 MiB to about 1,655 MiB.
- On the small fixture, verification costs about 54 ms per `check`/`land` vs about 33 ms pre-change, and `land` persistence about 25 ms vs about 1 ms.
- Regressions and gaps: rs0 `sync` (#486), verification coverage on self-consistent Rust/TS fixtures (#487), CLI/daemon lock contention (#453) and full-Kibana `status` (#454).
- `#487` preserved Ket's fail-closed correctness gates (deterministic gate order: authority/policy → structural dry-run → `verify.run` + `ket:env-contracts`), fixed an ext4 `clone_workspace_isolated` fallback bug in `run.py`, confirmed clean `rs0`/`ts0` now reach `verify.run` (exiting `3` due to missing external dependencies and undeclared env keys in partial slices), and added pinned self-consistent `rust_verify` and `ts_verify` fixtures so `verify.run` is measured cleanly (`exit 0`) in both `check` and `land`.

The reports are observational baselines only. They do not propose new limits. Limits need a reviewed v1 contract change (see `../resources/README.md`).

## Tracing

Set `KET_PROFILE_STARTUP_FILE=<path>` to append one JSON record per phase to `<path>`. Each record carries `pid`, `phase`, `start_ms`, `end_ms`, `dur_ms` and `detail`. The daemon inherits the variable when it is started with it, so CLI and daemon spans land in the same file and are told apart by `pid`. `KET_PROFILE_STARTUP=1` still writes the same records to stderr, prefixed with `KET_PROFILE`. When neither variable is set, no records are written and the detail strings are never formatted (`ket_core::startup_profile_guard` returns `None`).

## PR checks (deterministic, no timings)

- `cargo test -p ket-cli --test startup_lifecycle_counters` checks exact counts of startup, discovery, command-work and workspace-open spans for all six commands with no daemon present. It also checks the exact number of hydrations and sign/verify/persist operations, that no daemon is spawned or left running, that warm daemons are reused without waking, that dormant daemons wake exactly once, and that tracing writes nothing when disabled. It needs the debug `ket-lang-rust` worker (`cargo build -p ket-lang-rust`), which CI already builds.
- `python3 -B -m unittest discover -s benchmarks/startup-baseline` checks the #377 sampling rules (median, nearest-rank p95, the N >= 100 floor and the `insufficient`/`observational` labels). It also checks that trace aggregation separates initialization from work, and that each committed Markdown report re-renders byte-for-byte from its JSON bundle.

## Manual or nightly runs

The harness copies every fixture into a disposable temporary directory, uses an isolated `KET_HOME`, and stops every daemon it starts. Release builds only accept language workers whose SHA-512 digests were pinned at compile time:

```sh
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(sha512sum "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli

# Built-in 8-file fixture, all 24 command/state pairs
python3 -B benchmarks/startup-baseline/run.py small out/small.json --runs 5 --tmp-dir /var/tmp/ket-397

# Built-in pinned self-consistent 32-file Rust (Cargo) and TypeScript (strict tsc) verification fixtures
python3 -B benchmarks/startup-baseline/run.py rust_verify out/rust_verify.json --commands check,land --runs 1 --tmp-dir /var/tmp/ket-397
python3 -B benchmarks/startup-baseline/run.py ts_verify out/ts_verify.json --commands check,land --runs 1 --tmp-dir /var/tmp/ket-397

# Pinned 400-file slices of the locked #377 sources (rs0..rs2 from rust-lang/rust, ts0..ts2 from elastic/kibana)
python3 -B benchmarks/startup-baseline/run.py rs0 out/rs0.json --source-dir <rust-lang/rust checkout> --runs 1
python3 -B benchmarks/startup-baseline/run.py ts0 out/ts0.json --source-dir <elastic/kibana checkout> --runs 1

# Full pinned trees (digest-checked against v1.json); scope with --commands/--states
python3 -B benchmarks/startup-baseline/run.py kibana out/kibana.json --source-dir <elastic/kibana checkout> \
  --commands watch_once --runs 1

# Merge bundles and render the report
python3 -B benchmarks/startup-baseline/report.py out/small.json out/rs0.json out/kibana.json \
  --merge-out benchmarks/startup-baseline/baseline.json --markdown-out benchmarks/startup-baseline/BASELINE.md
```

Use `--baseline-kind pre-change` with `--unmodified-binary <path>` to reproduce the pre-change bundle. On the small fixture this also compares the uninstrumented binary against the traced binary with tracing off and on. Source checkouts must match the revisions and tree digests locked in `benchmarks/resources/v1.json`; `run.py` refuses anything else. Use `--init-taskset 0-3` on many-core Linux hosts if `ket init` hits worker address-space limits.

## Reading the results

Latency follows #377. Fewer than 100 samples is labelled `insufficient` and reports no p95. Off the M4 Max 64 GiB reference host, latency is `observational` only. Memory is the highest simultaneous resident size seen across the CLI, daemon and worker tree. Every report ends with a **Coverage & Gaps** section listing the command/state pairs it did not measure and why.
