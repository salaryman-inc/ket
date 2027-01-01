# Ket Service Resource Budgets v1 · proposed (extends locked #377 v1)

> **Status:** `proposed` — limits are **not frozen** and production defaults are unchanged. Validate across 8/16/32+ GiB and reference hardware and complete explicit review before freezing.
> **Locked #377 v1 contract:** `../resources/v1.json` (verified unchanged SHA-256 `26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0`).

Local isolated measurement at 4fa679f · Linux-7.0.0-56-generic-x86_64-with-glibc2.43 · 6 synthetic Rust+Python repos (8 Rust modules each) · N=15 discovery/warm, N=100 foreground, N=5 verification. Observational only; proposed limits unfrozen.

## Host baseline, warmup, observation window & instrumentation overhead

| Field | Observed value |
|---|---|
| OS | Linux-7.0.0-56-generic-x86_64-with-glibc2.43 |
| CPU | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (16 cores) |
| Effective RAM | 58.67 GiB -> host tier `workstation_32plus_gib` |
| Reference host | no (latencies observational only) |
| Noisy / shared host | yes — Shared developer/worker host; background activity may add latency jitter. |
| Idle load average (1m) | 2.75 |
| Warmup window | 5.0 s |
| Observation window | 15.0 s |
| Quiet-idle sampling mode | window_endpoints_only_zero_ipc |
| IPC calls during quiet window | 0 |
| Snapshot instrumentation overhead | 13.368 ms/sample (Zero IPC or control requests during the 15.0s quiet idle window. Separate 1 Hz `/control/status` polling observed 0.0% CPU and 7.323 wakeups/s.) |

## Proposed host-tier aggregate budgets (not yet frozen)

| Host RAM tier | Aggregate cache | Normal resident target | Aggregate ingestion ceiling | Active tier for this run |
|---|---:|---:|---:|---|
| 8 to <16 GiB (`budget_8gib`) | 128 MiB | 512 MiB | 1.5 GiB (1536 MiB) | not tested on this host |
| 16 to <32 GiB (`standard_16gib`) | 512 MiB | 1024 MiB | 3 GiB (3072 MiB) | not tested on this host |
| 32+ GiB (`workstation_32plus_gib`) | 1024 MiB | 2048 MiB | 6 GiB (6144 MiB) | **matched** |

## Regime 1: Quiet idle per-user service

Cold registered repositories: **6** · Resident repositories: **0** · Active subscriptions: **0** · Active jobs: **0** · Memory accounting: `pss_mib` (RSS upper bound: 15.805 MiB)

| Metric | Unit | N | Observed max | Proposed target / ceiling | Result |
|---|---|---:|---:|---:|---|
| service_idle_resident_mib | MiB | 2 | 13.319 | 32 / 64 | proposed within target |
| service_idle_cold_processes | processes | 1 | 0 | 0 / 0 | proposed within target |
| service_idle_loaded_graphs | graphs | 1 | 0 | 0 / 0 | proposed within target |
| service_idle_workers | processes | 1 | 0 | 0 / 0 | proposed within target |
| service_idle_cpu_percent | %_of_1_core | 1 | 0 | 0.1 / 0.1 | proposed within target |
| service_idle_wakeups_per_sec | wakeups/s | 1 | 4 | observational / — | observational |
| service_idle_disk_write_bytes | bytes | 1 | 0 | 0 / 0 | proposed within target |
| service_idle_unsolicited_network | events | 1 | 0 | 0 / 0 | endpoint proxy only (inconclusive) |
| service_idle_repo_polls | polls | 1 | 0 | 0 / 0 | endpoint proxy only (inconclusive) |

## Regime separation: Quiet idle vs configured subscriptions vs active jobs

| Regime | Active subs / jobs | Resident repos | CPU (% of 1 core) | Wakeups/s | Deduplicated PSS (MiB) | RSS upper bound (MiB) | Workers | Disk writes (B) | Unsolicited net | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `quiet_idle` | 0 / 0 | 0 | 0 | 4 | 13.319 | 15.805 | 0 | 0 | 0 | 6 cold registered repos, zero IPC during window |
| `configured_subscriptions` | 2 / 0 | 1 | 2 | 136.2 | 23.569 | 26.18 | 0 | 524288 | 0 | Live `ket serve` MCP session with `resources/subscribe` routed through per-user service. |
| `active_jobs` | 0 / 2 | 6 | 38.13 | 2919.2 | 47.008 | 69.535 | 2 | — | — | Multi-repo churn (6 repos x 2 rounds) + concurrent foreground MCP search. |

## Aggregate service metrics (separate from per-workspace & incremental session metrics)

| Workload | Metric | Unit | N | Median or max | p95 or max | Proposed bound | Result |
|---|---|---|---:|---:|---:|---:|---|
| synthetic_6repos_8mods | service_aggregate_cache_mib | MiB | 12 | 0.124 | 0.124 | <= 1024 (workstation_32plus_gib) | proposed within target |
| synthetic_6repos_8mods | service_normal_resident_mib | MiB | 12 | 44.825 | 44.825 | <= 2048 target (workstation_32plus_gib) | proposed within target |
| synthetic_6repos_8mods | service_multi_repo_churn_resident_mib | MiB | 1 | 47.008 | 47.008 | <= 2048 target (workstation_32plus_gib) | proposed within target |
| synthetic_6repos_8mods | service_discovery_ms | ms | 15 | 13.072 | — | unfrozen (review required) | insufficient |
| synthetic_6repos_8mods | service_cold_wake_ms | ms | 6 | 12.627 | — | unfrozen (review required) | insufficient |
| synthetic_6repos_8mods | service_warm_cache_reuse_ms | ms | 15 | 10.913 | — | unfrozen (review required) | insufficient |
| synthetic_6repos_8mods | service_verification_latency_ms | ms | 5 | 13.392 | — | unfrozen (review required) | insufficient |
| synthetic_6repos_8mods | service_multi_repo_churn_ms | ms | 12 | 11.344 | — | unfrozen (review required) | insufficient |
| synthetic_6repos_8mods | service_foreground_responsiveness_ms | ms | 100 | 4.027 | 5.319 | unfrozen (review required) | observational |

## Service vs standalone comparison

| Metric | Workload | Unit | N (svc / std) | Service median | Standalone median | Delta (svc - std) | Speedup (std / svc) | Sampling note |
|---|---|---|---:|---:|---:|---:|---:|---|
| service_cold_wake_ms | synthetic_6repos_8mods | ms | 6 / 6 | 12.627 | 6.636 | +5.992 | 0.53x | insufficient (N<100) |
| service_warm_cache_reuse_ms | synthetic_6repos_8mods | ms | 15 / 15 | 10.913 | 6.732 | +4.181 | 0.62x | insufficient (N<100) |
| service_verification_latency_ms | synthetic_6repos_8mods | ms | 5 / 5 | 13.392 | 82.808 | -69.42 | 6.18x | insufficient (N<100) |
| service_multi_repo_churn_ms | synthetic_6repos_8mods | ms | 12 / 6 | 11.344 | 6.389 | +4.955 | 0.56x | insufficient (N<100) |
| service_foreground_responsiveness_ms | synthetic_6repos_8mods | ms | 100 / 100 | 4.027 | 0.1585 | +3.868 | 0.04x | observational |

## Per-workspace metrics (locked #377 v1 reference — kept separate from aggregate service)

| Workload | Metric | Unit | N | Observed max | Locked v1 target / ceiling | Result |
|---|---|---|---:|---:|---:|---|
| single_synthetic_repo | active_small | MiB | 1 | 22.497 | 64 / 128 (v1 locked) | v1 within budget |

## Incremental session metrics (locked #377 v1 reference — kept separate from multi-repo aggregate)

| Workload | Metric | Unit | N | Observed max | Locked v1 target / ceiling | Result |
|---|---|---|---:|---:|---:|---|
| shared_synthetic_repo_1_to_3_mcp_sessions | additional_agent | MiB | 1 | 6.054 | 16 / 32 (v1 locked) | v1 within budget |

## Coverage, hardware gaps & review gate before freezing limits

- **Unmeasured service metrics:** quiet_idle.service_idle_repo_polls, quiet_idle.service_idle_unsolicited_network, aggregate_service.service_aggregate_ingestion_peak_mib
- **Undersampled latency metrics (`N < 100`):** aggregate_service.synthetic_6repos_8mods.service_discovery_ms, aggregate_service.synthetic_6repos_8mods.service_cold_wake_ms, aggregate_service.synthetic_6repos_8mods.service_warm_cache_reuse_ms, aggregate_service.synthetic_6repos_8mods.service_verification_latency_ms, aggregate_service.synthetic_6repos_8mods.service_multi_repo_churn_ms
- **Proposed ceiling breaches:** none
- **Proposed target misses:** none
- **Locked v1 reference breaches (per-workspace / incremental session):** none

### Remaining hardware gaps & measurement caveats

- Shared/noisy host warning: 1-minute load average was 2.75 across 16 cores before the run; timings are observational only.
- Only local host tier `workstation_32plus_gib` (58.67 GiB effective RAM, Linux x86_64) was measured; physical 8 GiB and 16 GiB laptops remain unmeasured.
- Apple M4 Max 64 GiB macOS arm64 reference host (#377 latency reference) and Windows user-context Scheduled Task host were not measured on this machine.
- Full pinned #377 rust-lang/rust (260,548 nodes) and elastic/kibana (442,527 nodes) corpora were not ingested locally in this synthetic multi-repo run; initialization precedes sampling, so ingestion peak is unmeasured. Churn measures status and search only.
- Quiet idle window was 15.0 s (warmup 5.0 s); multi-minute/multi-hour manual or nightly soak runs on an idle host are required before freezing limits.
- Observed wakeups include `ket-daemon`'s current 250 ms `serve_until_shutdown` idle sweep loop (~4 Hz); eliminating periodic wakeups belongs to #412 and was intentionally not changed here.

### Additional run notes

- Standalone comparison runs used identical disposable repositories with KET_SERVICE_MODE=embedded.
- Per-workspace (`active_small`) and incremental-session (`additional_agent`) metrics are reported separately from aggregate multi-repo service metrics.
- Production defaults and #412 eviction/wakeup internals were not altered for this measurement.

### Review requirement before freezing limits

Do not change `status` from `proposed` to `locked`, alter production defaults, or modify `benchmarks/resources/v1.json` without collecting equivalent measurements across 8 GiB, 16 GiB, and 32+ GiB hosts (plus the M4 Max 64 GiB reference host), reviewing #412 memory enforcement/wakeup elimination changes, and recording explicit review approval.
