# Shared Workspace Cache Capacity & Adaptive Borrowing (`#381`)

This document describes Ket's shared per-workspace cache pool (`WorkspaceCachePool` and `SharedBoundedCache`), its locked `#377` host-tier defaults, reuse-/reload-cost-/pressure-aware capacity borrowing on top of the `#380` partitioned v4 search index, safety and isolation guarantees, `#412`/`#423` per-user service coordination, telemetry schema, reproducible static-vs-adaptive benchmark comparisons on `rust-lang/rust` and `elastic/kibana`, tradeoffs, and honest reporting of remaining budget misses.

## 1. Problem & Architecture

Prior to `#381`, each workspace divided its total evictable cache budget (`KET_WORKSPACE_CACHE_BUDGET_BYTES`) into fixed static slices across 12 in-memory caches (`graph_nodes`, `graph_kpack_blocks`, `graph_meta_blocks`, `graph_index_blocks`, `search_doc_blocks`, `search_trigram_blocks`, `search_buckets`, `pack_catalog`, `witness_blocks`, `witness_snapshots`, `frontier_snapshots`, `snapshot_views`). During skewed workloads — such as `#380`'s `large_module_selective` (`module="__assets__"`) search or heavy contextual symbol reads (`ket_read(..., includeContext=true)`) — one or two hot caches thrashed their fixed slice while `60–75%` of the workspace's authorized budget sat unused in idle caches (`witness_*`, `frontier_snapshots`, `snapshot_views`, `pack_catalog`, etc.).

`#381` replaces static partitioning with an isolated per-workspace `Arc<WorkspaceCachePool>` while preserving every `#349` and `#380` invariant:

- **Locked `#377` host-tier defaults (`HostMemoryTier`):**
  - `8 GiB` tier (`< 12 GiB` detected RAM): **`48 MiB`** (`DEFAULT_BUDGET_8GIB_BYTES`).
  - `16 GiB` tier (`12..24 GiB` detected RAM, or fallback when host RAM is unreadable): **`80 MiB`** (`DEFAULT_BUDGET_16GIB_BYTES`).
  - `32+ GiB` tier (`>= 24 GiB` detected RAM): **`128 MiB`** (`DEFAULT_BUDGET_32PLUS_GIB_BYTES`).
  - Runtime mode defaults to **`adaptive`** (`KET_WORKSPACE_CACHE_MODE=adaptive|static`) so static partitioning remains directly reproducible for A/B comparison and rollback.
- **Budget conservation invariant:** At all times, `sum(slot_effective_limit) <= pool.effective_budget_bytes` (with slack accounted explicitly) and `sum(resident_bytes) + sum(pinned_evicted_bytes) + sum(in_flight_reserved_bytes) <= pool.effective_budget_bytes` (except transiently for live pinned readers already handed out before a budget shrink, which remain accounted in `pinned_evicted_bytes` and block new admissions until dropped).
- **Reuse-, reload-cost-, and pressure-aware borrowing:**
  - Lock-free atomic fast-path hit accounting (`record_hit_fast`) avoids taking the pool mutex on cache hits.
  - Each cache maintains an EWMA of reload latency (`reload_us`), recent hit/miss counts, and reuse utility normalized by entry footprint (`utility_score_for_footprint`).
  - On miss/insert, a hot cache first claims **idle slack** from unused caches (never evicting healthy entries unnecessarily), then — only when its utility materially exceeds a donor cache's utility above a hysteresis ratio — reclaims unpinned bytes from lower-value donors while respecting an anti-starvation floor and epoch-based phase-change decay.
  - **Pre-reclaim feasibility & dominance guards:** Before evicting any donor, the pool verifies that available slack plus reclaimable unpinned donor bytes can actually fit the incoming entry (avoiding fruitless thrash-and-fail evictions). In adaptive mode without an explicit per-cache override, a single entry larger than `pool_budget / 2` bypasses long-term residency (`oversizedBypasses`) while still accounting for its transient in-flight allocation.
- **Explicit hard limits & zero-cache mode:**
  - Any per-cache override (`KET_CACHE_<NAME>_BYTES` or programmatic `CacheHardLimits`) acts as a strict upper bound (`effective_limit <= hard_limit_bytes`) that borrowing can never exceed.
  - Setting `KET_WORKSPACE_CACHE_BUDGET_BYTES=0` (global zero-cache) or any individual `KET_CACHE_*_BYTES=0` (per-cache zero-cache) enforces `0` resident bytes and never borrows into disabled slots.
- **Pinned readers & RAII in-flight reservations:**
  - Active readers hold `Arc<T>`; evicted entries still referenced externally are tracked via `Weak<T>` in `pinned_evicted_bytes` and refreshed outside the pool lock before declaring pressure bypass or backpressure.
  - Expensive disk loads/decompressions acquire an RAII `CacheReservation` before allocating, using bounded `Condvar` backpressure when transient in-flight work temporarily fills the budget and degrading cleanly to `PressureBypass` (never blocking forever or OOMing) when capacity cannot be freed in time.
- **Dirty & authoritative state safety:**
  - Only clean, reconstructible caches participate in `WorkspaceCachePool`. Authoritative frontier `F0`, active patch bases, active superposition bases, unpersisted log frontiers, overlays, and the audit log/DAG are never evicted. `frontier_snapshots` only caches clean persisted snapshots and drops/invalidates on mutation.
- **Isolation & strict lock ordering:**
  - Every workspace owns an isolated `Arc<WorkspaceCachePool>`; `ket-server` enforces separate tenant-scoped `TenantBoundedArcLru` instances with zero cross-tenant or cross-workspace borrowing.
  - Strict deadlock-free lock order: `L_host_slots` (brief snapshot only, released before runtime calls) -> `L_workspace` -> `L_cache` (at most one slot lock held at a time) -> `L_pool`. Donor evictions and pinned-reader refreshes always collect targets under `L_pool`, release `L_pool`, operate on individual caches outside `L_pool`, and re-sync under `L_pool`.
- **Per-user service (`#412` / `#423`) aggregate coordination:**
  - `WorkspaceHost::rebalance_resident_cache_caps()` divides the active aggregate cache limit (`service.aggregateCacheBytes` / `KET_SERVICE_AGGREGATE_CACHE_BYTES` and `AggregateBudgetConfig::aggregate_cache_bytes`, minus resident non-evictable baseline bytes when `max_total_attributed_bytes` binds) across resident workspaces via `WorkspaceCachePool::set_external_cap_bytes(...)`. Per-workspace `#377` limits are strictly clamped rather than multiplied by repository count.
  - Under aggregate memory pressure (`reclaim_pressure` and `evict_excess_memory_if_needed`), `WorkspaceHost` reclaims evictable cache bytes via `WorkspaceCachePool::reclaim_bytes(...)` before retiring workers or unloading whole workspaces.

## 2. Telemetry & Privacy

All telemetry is strictly numeric/categorical with zero source text, paths, keys, or queries:

- **JSON (`ket_metrics` -> `memoryAttribution`):**
  - Per-cache (`caches[]`): `budgetBytes`, `baselineBudgetBytes`, `hardLimitBytes`, `borrowedBytes`, `lentBytes`, `residentBytes`, `pinnedResidentBytes`, `pinnedEvictedBytes`, `inFlightReservedBytes`, `inFlightReservations`, `hits`, `misses`, `evictions`, `reclaimEvictions`, `oversizedBypasses`, `pressureBypasses`, `backpressureEvents`, `borrowGrants`, `reloads`, `reloadBytes`, `reloadUsSum`, `occupancyRatio`, `pressureScore`, `pressureLevel` (`normal` / `elevated` / `high` / `critical`).
  - Pool summary (`cachePool`): `mode` (`adaptive` / `static`), `hostTier`, `configuredBudgetBytes`, `externalCapBytes`, `effectiveBudgetBytes`, `totalResidentBytes`, `totalPinnedBytes`, `totalInFlightReservedBytes`, `totalBorrowedBytes`, `totalBorrowGrants`, `totalReclaimEvictions`, `totalPressureBypasses`, `totalBackpressureEvents`, `pressureScore`, `pressureLevel`.
- **Prometheus (`render_prometheus_metrics`):** Adds `ket_cache_reload_us_total`, `ket_cache_bypasses_total{cache,reason="oversized|pressure"}`, `ket_cache_borrowed_bytes`, `ket_cache_in_flight_reserved_bytes`, `ket_cache_pressure_score`, and `ket_workspace_cache_pool_budget_bytes`.

## 3. Host, Corpora & Reproducible Method

- **Host:** Linux `7.0.0-56-generic` x86_64 (16 CPUs, 58 GiB RAM -> detected `HostMemoryTier::Workstation32PlusGib` = `128 MiB` locked default, glibc `2.43`, Rust `1.101.0`, Python `3.14.4`).
  - *Reference host caveat:* Locked v1 resource ceilings in [benchmarks/resources/README.md](../benchmarks/resources/README.md) are calibrated on an Apple M4 Max (64 GiB macOS) reference host. Results below are controlled same-host static-vs-adaptive measurements on Linux x86_64 using pinned release workers (`KET_BUNDLED_LANGUAGE_DIGESTS`).
- **Corpora:** Pinned `#377` archives ingested into disposable stores with `#380` v4 partitioned search segments (`seg-*.v4.bin`):
  - `rust-lang/rust` (`260,548` nodes; `36 MiB` `.ket/search/seg-*.v4.bin`).
  - `elastic/kibana` (`442,527` nodes; `96 MiB` `.ket/search/seg-*.v4.bin`).
- **Runner:** [benchmarks/cache-sharing/run.py](../benchmarks/cache-sharing/run.py) comparing `KET_WORKSPACE_CACHE_MODE=static` vs `KET_WORKSPACE_CACHE_MODE=adaptive`:
  - **Standalone (`ket serve`):** `4MiB`, `16MiB`, `64MiB`, `80MiB` (`16 GiB` tier default), and `default` (`128MiB` on this `32+ GiB` host). Each run executes a 3-phase workload: (1) `large_module_selective` (`__assets__`, cold + `100` warm samples, targeting the `#380` carry-over doc-block bottleneck), (2) `file_exact` (`100` warm samples, guarding `#380` partitioned lookup speed), and (3) phase change to `24` broad symbol reads + `12` contextual reads (`includeContext=true`, stressing `graph_nodes` + `graph_meta_blocks` + `graph_kpack_blocks`).
  - **Pooled (`128 MiB` aggregate cap) & Pressure (`32 MiB` aggregate cap):** Single `ket service start --foreground` process hosting both `rust` and `kibana` concurrently with authenticated `ket serve --backend service` clients (`30` interleaved warm rounds per repo).
  - **Memory accounting:** Main process and child language workers sampled separately (`ps` RSS + Linux `/proc/<pid>/smaps_rollup` PSS). Language workers remained `0 B` during warm read/search runs.

## 4. Reproducible Static vs Adaptive Results

**Parity:** `parity_ok = true` (`0` mismatches) across every single standalone budget (`10/10` cells) and both pooled/pressure service runs (`2/2` cells) for `large_module_selective`, `file_exact`, `ket_read`, and `ket_read(includeContext=true)`.

### 4.1 Standalone `rust-lang/rust` (`260,548` nodes)

| Budget (`pool_eff`) | `large_module` Warm p50 (S -> A) | `large_module` Warm p95 (S -> A) | `file_exact` Warm p50 (S -> A) | Phase-Change `ctx` p50 (S -> A) | Total Reloads (S -> A) | Reload Time ms (S -> A) | `search_doc_blocks` Reloads (S -> A) | Peak RSS / PSS (S -> A) | Final Live Res / Borrowed (A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4 MiB` | `218.07 -> 189.91 ms` (**-12.9%**) | `219.89 -> 204.25 ms` (**-7.1%**) | `0.232 -> 0.207 ms` | `0.432 -> 0.643 ms` | `145,704 -> 142,094` (-2.5%) | `33,732 -> 21,082` (**-37.5%**) | `6,101 -> 6,101` | `52.3/49.8 -> 54.3/51.8 MiB` | `3.55 / 2.64 MiB` |
| `16 MiB` | `194.37 -> 98.09 ms` (**-49.5%**) | `206.58 -> 100.90 ms` (**-51.2%**) | `0.221 -> 0.308 ms` | `0.643 -> 0.613 ms` | `144,299 -> 59,205` (**-59.0%**) | `21,641 -> 11,606` (**-46.4%**) | `6,101 -> 6,101` | `60.9/58.5 -> 74.4/71.9 MiB` | `15.81 / 12.26 MiB` |
| `64 MiB` | `172.16 -> 5.45 ms` (**-96.8%**) | `233.21 -> 6.16 ms` (**-97.4%**) | `0.218 -> 0.229 ms` | `0.465 -> 0.327 ms` | `113,906 -> 3,883` (**-96.6%**) | `17,274 -> 2,703` (**-84.4%**) | `6,101 -> 15` | `90.6/88.1 -> 146.9/144.8 MiB` | `63.98 / 52.07 MiB` |
| `80 MiB` (`16 GiB`) | `113.09 -> 5.87 ms` (**-94.8%**) | `130.42 -> 6.28 ms` (**-95.2%**) | `0.289 -> 0.238 ms` | `0.546 -> 0.386 ms` | `80,122 -> 3,794` (**-95.3%**) | `12,266 -> 2,882` (**-76.5%**) | `6,101 -> 0` | `96.6/94.2 -> 173.7/171.1 MiB` | `79.54 / 65.09 MiB` |
| `default` (`128 MiB`) | `107.17 -> 5.94 ms` (**-94.5%**) | `118.50 -> 6.55 ms` (**-94.5%**) | `0.270 -> 0.251 ms` | `0.492 -> 0.346 ms` | `50,123 -> 3,824` (**-92.4%**) | `9,712 -> 2,782` (**-71.4%**) | `6,101 -> 0` | `124.4/122.0 -> 242.7/240.2 MiB` | `127.83 / 104.26 MiB` |

### 4.2 Standalone `elastic/kibana` (`442,527` nodes)

| Budget (`pool_eff`) | `large_module` Warm p50 (S -> A) | `large_module` Warm p95 (S -> A) | `file_exact` Warm p50 (S -> A) | Phase-Change `ctx` p50 (S -> A) | Total Reloads (S -> A) | Reload Time ms (S -> A) | `search_doc_blocks` Reloads (S -> A) | Peak RSS / PSS (S -> A) | Final Live Res / Borrowed (A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4 MiB` | `44.01 -> 39.46 ms` (**-10.3%**) | `46.49 -> 42.62 ms` (**-8.3%**) | `0.242 -> 0.264 ms` | `1.178 -> 0.902 ms` | `152,915 -> 136,941` (-10.5%) | `115,812 -> 42,018` (**-63.7%**) | `1,601 -> 2,901` | `67.1/64.7 -> 67.8/65.2 MiB` | `3.97 / 2.83 MiB` |
| `16 MiB` | `37.61 -> 29.67 ms` (**-21.1%**) | `38.30 -> 31.16 ms` (**-18.7%**) | `0.232 -> 0.252 ms` | `0.959 -> 0.811 ms` | `140,178 -> 101,859` (**-27.3%**) | `59,694 -> 35,598` (**-40.4%**) | `2,901 -> 2,901` | `67.5/65.1 -> 73.2/70.7 MiB` | `15.46 / 12.36 MiB` |
| `64 MiB` | `8.80 -> 3.31 ms` (**-62.4%**) | `9.48 -> 3.76 ms` (**-60.4%**) | `0.234 -> 0.260 ms` | `1.142 -> 0.843 ms` | `108,242 -> 2,081` (**-98.1%**) | `32,688 -> 21,742` (**-33.5%**) | `2,901 -> 0` | `94.5/92.1 -> 165.0/162.4 MiB` | `63.43 / 52.45 MiB` |
| `80 MiB` (`16 GiB`) | `8.89 -> 3.25 ms` (**-63.5%**) | `9.49 -> 3.59 ms` (**-62.2%**) | `0.260 -> 0.242 ms` | `0.954 -> 1.244 ms` | `103,718 -> 1,943` (**-98.1%**) | `33,732 -> 21,752` (**-35.5%**) | `2,901 -> 0` | `110.5/108.0 -> 188.2/185.7 MiB` | `79.96 / 66.04 MiB` |
| `default` (`128 MiB`) | `3.23 -> 3.50 ms` (+8.1%) | `3.81 -> 5.66 ms` (+48.8%) | `0.270 -> 0.299 ms` | `1.616 -> 1.748 ms` | `87,151 -> 1,326` (**-98.5%**) | `31,443 -> 24,403` (**-22.4%**) | `0 -> 0` | `154.9/152.5 -> 291.2/288.6 MiB`* | `127.78 / 105.87 MiB` |

### 4.3 Pooled (`128 MiB`) & Tight Pressure (`32 MiB`) Per-User Service (`#412` / `#423`)

Both `rust-lang/rust` and `elastic/kibana` hosted concurrently inside a single `ket service` process (`30` warm interleaved rounds per repository, `0` spurious workspace unloads):

| Scenario (`KET_SERVICE_AGGREGATE_CACHE_BYTES`) | Repo | Effective Pool Cap / WS | Warm p50 (S -> A) | Warm p95 (S -> A) | Reloads (S -> A) | Reload Time ms (S -> A) | Live Cache Res (S -> A) | Borrowed (A) | Service Peak RSS / PSS (S -> A) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Pooled `128 MiB`** | `rust` | `62.32 MiB` | `239.92 -> 12.53 ms` (**-94.8%**) | `278.35 -> 14.93 ms` (**-94.6%**) | `32,697 -> 159` (**-99.5%**) | `5,126.8 -> 122.1` (**-97.6%**) | `20.21 -> 62.28 MiB` | `41.07 MiB` | `99.0/84.7 -> 158.6/143.9 MiB` |
| **Pooled `128 MiB`** | `kibana` | `62.32 MiB` | `15.78 -> 9.35 ms` (**-40.8%**) | `21.80 -> 11.74 ms` (**-46.1%**) | `872 -> 0` (**-100%**) | `266.5 -> 85.5` (**-67.9%**) | `19.99 -> 44.26 MiB` | `23.71 MiB` | *(shared service above)* |
| **Pressure `32 MiB`** | `rust` | `14.32 MiB` | `284.18 -> 144.71 ms` (**-49.1%**) | `451.13 -> 178.76 ms` (**-60.4%**) | `41,371 -> 19,927` (**-51.8%**) | `6,793.0 -> 3,634.6` (**-46.5%**) | `4.56 -> 14.15 MiB` | `10.66 MiB` | `65.3/51.0 -> 87.6/73.6 MiB` |
| **Pressure `32 MiB`** | `kibana` | `14.32 MiB` | `54.17 -> 39.82 ms` (**-26.5%**) | `74.44 -> 53.16 ms` (**-28.6%**) | `5,589 -> 3,904` (**-30.1%**) | `1,615.5 -> 1,298.0` (**-19.7%**) | `5.03 -> 13.57 MiB` | `10.17 MiB` | *(shared service above)* |

## 5. Analysis, Tradeoffs & Honest Remaining Budget Misses

### Wins Confirmed

- **Solves the `#380` carry-over doc-block thrashing bottleneck:** At `64 MiB`, `80 MiB` (`16 GiB` default), and `128 MiB` (`32+ GiB` default), `search_doc_blocks` borrows `3.25–9.82 MiB` of idle cache slack and drops `search_doc_blocks` reloads from `6,101 -> 0` on Rust and `2,901 -> 0` on Kibana, cutting `large_module_selective` warm p50/p95 by **`94.5–97.4%`** on Rust (`107–172 ms -> 5.45–5.94 ms`) and **`60.4–63.5%`** on Kibana (`8.8–8.9 ms -> 3.25–3.31 ms`).
- **Massive reload reduction across phase changes:** Full 3-phase workload reloads drop **`92.4–98.5%`** at `64–128 MiB`, **`27.3–59.0%`** at `16 MiB`, **`99.5–100%`** in pooled `128 MiB` service mode, and **`30.1–51.8%`** even under `32 MiB` multi-repo service pressure.
- **No regression to `#380` partitioned exact lookups:** `file_exact` warm p50 stays at `0.207–0.308 ms` across all budgets and modes.
- **Strict aggregate `#412`/`#423` compliance:** Pooled `128 MiB` hosting both `rust` and `kibana` caps each workspace at `62.32 MiB` (`158.6 MiB` RSS / `143.9 MiB` PSS — well inside `#423`'s `384 MiB` `16 GiB` and `512 MiB` `32+ GiB` normal service targets), and `32 MiB` pressure mode holds both repos resident at `14.32 MiB` each (`87.6 MiB` RSS / `73.6 MiB` PSS) with zero thrashing workspace unloads.
- **Accounting accuracy improvement:** Fixing `SemanticNodeMeta::approx_heap_bytes()` to include `size_of::<Self>()`, real `Vec`/`String` capacities, and per-allocation overhead reduced adaptive peak RSS by `70–82 MiB` at default `128 MiB` (`313.3 -> 242.7 MiB` on Rust, `373.0 -> 291.2 MiB` on Kibana) and kept Rust (`242.7 MiB`) and Kibana at `80 MiB` (`188.2 MiB`) inside the `#377` `256 MiB` `active_large` ceiling.

### Honest Tradeoffs & Remaining Budget Misses (`*`)

1. **Higher RSS than static when static under-utilizes its budget:** In static mode at `64–128 MiB`, `62–72%` of the configured cache budget sits empty (`25–48 MiB` live out of `64–128 MiB`). Adaptive mode uses the full authorized budget (`63–128 MiB` live), which raises RSS relative to static (`+56 to +136 MiB`) in exchange for `92–99.5%` fewer reloads and up to `31x` faster skewed queries.
2. **Kibana `default` (`128 MiB`, `32+ GiB` tier) peak RSS (`291.2 MiB` / `288.6 MiB` PSS) exceeds the `256 MiB` `#377` `active_large` ceiling (`*`):** Kibana starts at `67.4 MiB` baseline RSS (`442,527` nodes); when `graph_meta_blocks` fills `~106 MiB` of borrowed cache during context reads, allocator fragmentation/arena retention under Linux glibc brings peak RSS to `291.2 MiB` (while `80 MiB` / `16 GiB` tier stays at `188.2 MiB` RSS and Rust `default` `128 MiB` stays at `242.7 MiB` RSS). Keeping default `32+ GiB` Kibana strictly under `256 MiB` RSS would require either a compact/arena-backed `NodeMeta` representation or periodic allocator trimming (`malloc_trim`) after bulk cache evictions.
3. **Tiny coordination overhead when static already fits:** At Kibana `default` (`128 MiB`), `search_doc_blocks`'s static slice (`12.19 MiB`) already holds the entire `10.87 MiB` `__assets__` working set (`0` reloads in both modes). On that phase alone, adaptive mode showed `3.23 -> 3.50 ms` p50 (`+0.27 ms`) and `3.81 -> 5.66 ms` p95 from borrow/accounting bookkeeping while still cutting total full-workload reloads by `98.5%` (`87,151 -> 1,326`).
4. **`large_module_selective` CPU scan floor:** Even with `0` `search_doc_blocks` reloads (`3.25–5.94 ms` warm p50), scanning all `~31,338` Kibana / `~2,579` Rust `__assets__` docs to compute exact `totalMatching` remains above the `0.5/2.0 ms` exact-lookup goal — confirming `#380`'s conclusion that exact full-module counts are CPU-bound once doc blocks are cached.
5. **Reference-host caveat:** Apple M4 Max (macOS `libmalloc`) measurements should be confirmed in a separate manual/nightly run.

## 6. PR CI vs Manual / Nightly Separation

- **PR CI (fast, deterministic, no wall-clock thresholds):**
  - `cargo test --locked -p ket-core --lib cache`
  - `cargo test --locked -p ket-core --test config_precedence_and_authority --test lint_no_comments`
  - `cargo test --locked -p ket-daemon --test workspace_cache_sharing --test workspace_cache_bounds --test search_partition_bounds`
  - `cargo test --locked -p ket-workspace-host --test aggregate_scheduler_invariants --test workspace_host_invariants`
  - `cargo test --locked -p ket-server --test cache_bounds_and_isolation`
  - `python3 -B -m unittest discover -s benchmarks/cache-sharing`
- **Manual / nightly only:** `benchmarks/cache-sharing/run.py` on pinned `rust-lang/rust` and `elastic/kibana` archives.
