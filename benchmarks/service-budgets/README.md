# Separately Versioned Per-User Service Resource Budgets (`#423`)

[Proposed contract (`service-v1.json`)](service-v1.json) · [Local observational report (`BASELINE.md`)](BASELINE.md) · [Locked `#377` v1 contract](../resources/v1.json) · [Issue 423](https://github.com/salaryman-inc/ket/issues/423)

This suite extends Ket's locked v1 resource contract (`#377`, `benchmarks/resources/v1.json`) with a **separately versioned** measurement contract for the optional per-user service (`ket-daemon`).

- **Locked `#377` v1 is preserved untouched.** `benchmarks/service-budgets/report.py` and `test_service_budgets.py` verify that `benchmarks/resources/v1.json` remains bit-for-bit identical (`SHA-256 26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0`).
- **Service targets remain `proposed` (unfrozen).** No proposed thresholds are frozen here, no production defaults are changed, and `#412` (global eviction enforcement, worker pooling, and event-driven idle loop refactoring) is intentionally not implemented in this PR. Freezing any service threshold requires equivalent evidence across 8/16/32+ GiB and reference hardware plus explicit review.

## Proposed service targets under evaluation

### 1. Quiet idle per-user service (`quiet_idle`)

Measured with zero active subscriptions, zero active jobs, zero resident workspaces, and `N` lazily registered cold repositories:

| Metric | Proposed target | Proposed ceiling | Accounting rule |
|---|---:|---:|---|
| `service_idle_resident_mib` | `32 MiB` | `64 MiB` | Simultaneous process tree (main + any children); shared pages attributed once via Linux PSS (`smaps_rollup`), with RSS upper bound reported separately |
| `service_idle_cold_processes` | `0` | `0` | Zero dedicated processes for cold registered repositories |
| `service_idle_loaded_graphs` | `0` | `0` | Zero loaded semantic graphs for cold registered repositories |
| `service_idle_workers` | `0` | `0` | Zero surviving idle language/resource worker processes |
| `service_idle_cpu_percent` | `< 0.1%` | `0.1%` | Sustained user+sys CPU across the entire service process tree (% of one core) |
| `service_idle_wakeups_per_sec` | observational | — | Voluntary + nonvoluntary context switches/s across the process tree (validated alongside `#412`) |
| `service_idle_disk_write_bytes` | `0 B` | `0 B` | Verified via `/proc/<pid>/io` `write_bytes` AND `state_dir`/`.ket/` filesystem snapshot diff |
| `service_idle_unsolicited_network` | `0` | `0` | Zero non-loopback sockets or unsolicited outbound connections |
| `service_idle_repo_polls` | `0` | `0` | Zero periodic cold repository opens or filesystem polls |

### 2. Host-tier aggregate budgets (`aggregate_service`, separate from per-workspace & incremental sessions)

| Host RAM tier | Aggregate cache | Normal resident target | Aggregate ingestion ceiling |
|---|---:|---:|---:|
| `8` to `<16 GiB` (`budget_8gib`) | `128 MiB` | `512 MiB` | `1.5 GiB` (`1536 MiB`) |
| `16` to `<32 GiB` (`standard_16gib`) | `512 MiB` | `1024 MiB` | `3 GiB` (`3072 MiB`) |
| `32+ GiB` (`workstation_32plus_gib`) | `1024 MiB` | `2048 MiB` | `6 GiB` (`6144 MiB`) |

Per-workspace limits (`active_small`, `active_large`, `active_million`, `idle15`) and incremental connected-session memory (`additional_agent`: `16 MiB` target / `32 MiB` ceiling) remain strictly in separate namespaces referencing locked `#377` v1 and are never merged into aggregate service series.

### 3. Operating regime separation & instrumentation protocol

Every measurement bundle MUST record and validate:

1. **`quiet_idle` vs `configured_subscriptions` vs `active_jobs`**: Active subscriptions (`resources/subscribe`) and active verification/churn jobs are always reported in separate sections so they cannot contaminate quiet-idle accounting.
2. **Warmup & observation window**: Quiet idle runs after an explicit warmup period (`warmup_secs`) over a zero-IPC observation window (`observation_window_secs`) where process-tree counters (`/proc/<pid>/stat`, `status`, `smaps_rollup`, `io`, `/proc/net/*`) and filesystem snapshots are sampled strictly at window endpoints `t0` and `t1`.
3. **Host baseline & instrumentation overhead**: Every bundle records OS, CPU, core count, effective RAM (including cgroup caps), pre-run load average, noisy/shared-host status, per-snapshot overhead (`proc_snapshot_ms`), and an empirical 1 Hz control-polling comparison so harness cost is transparent.
4. **Standalone comparisons**: Discovery (`service_discovery_ms`), cold wake (`service_cold_wake_ms`), warm cache reuse (`service_warm_cache_reuse_ms`), synchronous verification latency (`service_verification_latency_ms`), multi-repository churn (`service_multi_repo_churn_ms`), and foreground responsiveness (`service_foreground_responsiveness_ms`) are paired against standalone (`KET_SERVICE_MODE=embedded`) runs on identical disposable repositories.
5. **Sampling conventions (`#377`)**: Latency uses median and nearest-rank p95 (`ceil(0.95 * N)`) with `N >= 100` required; fewer than 100 samples is marked `insufficient` and non-reference hardware is marked `observational`.

## Cheap deterministic PR CI checks (no wall-clock thresholds)

```sh
# 1. Locked #377 v1 integrity + service-v1 contract, regression fixtures, and report re-render
python3 -B -m unittest discover -s benchmarks/resources
python3 -B -m unittest discover -s benchmarks/service-budgets

# 2. Deterministic controllable-clock Rust tests (no-polling, zero disk writes, worker retirement, subscription separation, LRU cap)
cargo build --locked -p ket-lang-rust
cargo test --locked -p ket-daemon --test service_idle_and_worker_retirement
```

## Manual or nightly isolated measurement run

All runs use strictly isolated temporary directories (`KET_HOME`, `KET_SERVICE_STATE_DIR`, `HOME`, `XDG_CONFIG_HOME`) and stop `ket-daemon` cleanly on exit without touching `~/.ket` or native OS service managers:

```sh
# Build pinned release binaries (ket + ket-daemon + language workers)
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust \
  -p ket-lang-hcl -p ket-lang-container -p ket-lang-kubernetes
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust hcl container kubernetes; do
    printf '%s=%s ' "$name" "$(sha512sum "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli -p ket-daemon

# Run isolated local measurement (increase --idle-window-secs to 60..300 and --samples to 100 on dedicated idle hosts)
python3 -B benchmarks/service-budgets/run.py target/service-budgets.json \
  --markdown-out target/service-budgets.md \
  --ket-bin target/release/ket \
  --daemon-bin target/release/ket-daemon \
  --warmup-secs 15 \
  --idle-window-secs 60 \
  --samples 100 \
  --verification-samples 20 \
  --foreground-samples 100

# Validate and re-render any bundle or regression fixture
python3 -B benchmarks/service-budgets/report.py benchmarks/service-budgets/fixtures/passing_proposed_16gib.json
```

### Measurement limits

The local runner requires Linux procfs. The report accepts external bundles on other systems. Socket snapshots can miss short-lived connections, and repository open counts cannot detect every filesystem poll. A zero from either proxy is inconclusive. Validate those limits with continuous network and filesystem tracing before freezing them. Context switches approximate wakeups.

The synthetic runner creates repositories before monitoring churn. Supply a separate `service_aggregate_ingestion_peak_mib` series from simultaneous process-tree sampling during actual imports to evaluate ingestion ceilings. Keep the series absent when no imports were measured.
