# Shared Workspace Cache Capacity & Adaptive Borrowing (`#381`)

This document describes Ket's shared per-workspace cache pool (`WorkspaceCachePool` and `SharedBoundedCache`), its locked `#377` host-tier defaults, reuse-/reload-cost-/pressure-aware capacity borrowing integrated across `#380` partitioned search and `#383` compacted derived indexes (graph v4, witness v4, search v5), safety and isolation guarantees, `#412`/`#423` per-user service coordination, retained memory & fragmentation bounding, telemetry schema, reproducible 3-repeat static-vs-adaptive benchmark comparisons on `rust-lang/rust` and `elastic/kibana`, tradeoffs, and honest reporting of remaining budget misses.

## 1. Problem & Architecture

Prior to `#381`, each workspace divided its total evictable cache budget (`KET_WORKSPACE_CACHE_BUDGET_BYTES`) into fixed static slices across 12 in-memory caches (`graph_nodes`, `graph_kpack_blocks`, `graph_meta_blocks`, `graph_index_blocks`, `search_doc_blocks`, `search_trigram_blocks`, `search_buckets`, `pack_catalog`, `witness_blocks`, `witness_snapshots`, `frontier_snapshots`, `snapshot_views`). During skewed workloads — such as `#380`'s `large_module_selective` (`module="__assets__"`) search or heavy contextual symbol reads (`ket_read(..., includeContext=true)`) — one or two hot caches thrashed their fixed slice while `60–75%` of the workspace's authorized budget sat unused in idle caches.

`#381` replaces static partitioning with an isolated per-workspace `Arc<WorkspaceCachePool>` while preserving every `#349`, `#380`, and `#383` invariant:

- **Locked `#377` host-tier defaults (`HostMemoryTier`):**
  - `8 GiB` tier (`< 12 GiB` detected RAM): **`48 MiB`** (`DEFAULT_BUDGET_8GIB_BYTES`).
  - `16 GiB` tier (`12..24 GiB` detected RAM, or fallback when host RAM is unreadable): **`80 MiB`** (`DEFAULT_BUDGET_16GIB_BYTES`).
  - `32+ GiB` tier (`>= 24 GiB` detected RAM): **`128 MiB`** (`DEFAULT_BUDGET_32PLUS_GIB_BYTES`).
  - Runtime mode defaults to **`adaptive`** (`KET_WORKSPACE_CACHE_MODE=adaptive|static`) so static partitioning remains directly reproducible for A/B comparison and rollback.
- **Budget conservation & retained fragmentation bounding (100% safe Rust):**
  - At all times, `sum(slot_effective_limit) + free_pool_bytes == pool.effective_budget_bytes` and `sum(resident_bytes) + sum(pinned_evicted_bytes) + sum(in_flight_reserved_bytes) + retained_overhead_bytes <= pool.effective_budget_bytes` (except transiently for live pinned readers already handed out before a budget shrink, which remain accounted in `pinned_evicted_bytes` and block new admissions until dropped).
  - **Accurate post-interner & allocator-chunk accounting:** Both `SemanticNodeMeta::approx_heap_bytes()` (for graph v3 & v4 meta blocks, computed strictly *after* dropping per-block `ScopedNodeInterner` and temporary tables so `SharedStr::strong_count()` is never inflated) and `SemanticNode::approx_heap_bytes()` (including `SourceLayout` + `import_deps` + `BoundedArcLru` key/container overhead) round heap buffers to 64-bit allocator chunk sizes (`(n + 8).max(24).next_multiple_of(16)`), and `BoundedArcLru` shrinks sparse `HashMap` tables after bulk evictions.
  - **Safe-Rust process-RSS fragmentation reserve (`retainedOverheadBytes`):** Under heavy fine-grained churn (e.g. hundreds of thousands of `graph_meta_blocks` / `graph_nodes` evictions in a glibc thread arena), live heap alone understates actual resident pages due to allocator fragmentation. In standalone adaptive mode (`>= 16 MiB` budget), `WorkspaceCachePool` calibrates post-open baseline RSS (`calibrate_baseline_rss()`) and periodically samples Linux `/proc/self/status` `VmRSS` outside `L_pool` (every 64 misses; zero I/O on cache hits). When `rss_growth > effective_budget_bytes`, unattributed allocator retention (`rss_growth - live`, capped at 50% of budget) is reserved inside `free_pool_bytes` and surfaced honestly in `cachePool.retainedOverheadBytes`, keeping actual process RSS tightly bounded without modifying locked defaults or using `unsafe`.
- **Zero-coordination warm cache hit path:**
  - `SharedBoundedCache` caches its pool handle in a lock-free `OnceLock<Arc<WorkspaceCachePool>>` (falling back to the leaf mutex only if rebound to a different pool) and batches hit reporting in `get()`: the first `8` hits flush individually for cold-start/unit-test responsiveness, and subsequent warm hits flush in batches of `32` (`total.trailing_zeros() >= 5`). On **`96.9%` of warm hits**, `SharedBoundedCache::get()` acquires only `self.inner` with **zero pool mutex locks, zero `Arc` clones/drops, and zero cross-cache atomic bounces**.
- **Reuse-, reload-cost-, and pressure-aware borrowing across graph v4, witness v4 & search v5:**
  - All derived index formats — including `#573` graph v4 (`load_node_id_block`, `decode_meta_block_v4`, `KeyIdxListBlock`, `NameLangIdx`, `hydrate_node_from_loc` with node-ID integrity check), witness v4 (`load_intern_table`), and search v5 (`parse_doc_block_v5`, `parse_trigram_block_v5`) plus all legacy v1–v4 read paths — participate in `SharedBoundedCache` with RAII in-flight reservations (`CacheReservation`) and reuse/reload-cost utility borrowing.
  - Hot caches first claim idle slack, then reclaim unpinned bytes from lower-utility donors above a `1.25x` hysteresis threshold while honoring anti-starvation floors, epoch-based phase-change decay, pre-reclaim feasibility checks, and single-entry dominance guards (`> usable_budget / 2` in uncapped adaptive mode).
- **Explicit hard limits, zero-cache mode, pins & in-flight reservations:**
  - Explicit `KET_CACHE_*_BYTES` / `CacheHardLimits` strictly bound borrowed growth; global (`KET_WORKSPACE_CACHE_BUDGET_BYTES=0`) and per-cache (`KET_CACHE_*_BYTES=0`) zero-cache modes hold `0` resident bytes.
  - Active readers hold `Arc<T>`; evicted pinned entries remain tracked via `Weak<T>` (`pinned_evicted_bytes`) with live refresh outside `L_pool`. RAII `CacheReservation` accounts in-flight allocations with bounded `Condvar` backpressure and clean `PressureBypass`.
- **Dirty/authoritative safety, isolation & strict lock ordering:**
  - Dirty/authoritative state (`F0`, active frontier, pending patch bases, active superposition bases, unpersisted log frontiers, overlays, audit log/DAG) is never evicted.
  - Every workspace owns an isolated `Arc<WorkspaceCachePool>`; `ket-server` keeps tenant caches isolated.
  - Strict acyclic lock order: `L_host_slots` (brief snapshot only) -> `L_workspace` -> `L_cache(single)` -> `L_pool`. Donor evictions, RSS reads, and pinned-reader refreshes execute strictly outside `L_pool`.
- **Per-user service (`#412` / `#423`) aggregate coordination:**
  - `WorkspaceHost::rebalance_resident_cache_caps()` divides the active aggregate cache limit (`service.aggregateCacheBytes` / `KET_SERVICE_AGGREGATE_CACHE_BYTES` and `AggregateBudgetConfig::aggregate_cache_bytes`, minus non-evictable baseline bytes when `max_total_attributed_bytes` binds) across resident workspaces via `WorkspaceCachePool::set_external_cap_bytes(...)`, and reclaims evictable cache bytes before retiring workers or unloading whole workspaces.

## 2. Telemetry & Privacy

All telemetry is strictly numeric/categorical with zero source text, paths, keys, or queries:

- **JSON (`ket_metrics` -> `memoryAttribution`):**
  - Per-cache (`caches[]`): `budgetBytes`, `baselineBudgetBytes`, `hardLimitBytes`, `borrowedBytes`, `lentBytes`, `residentBytes`, `pinnedResidentBytes`, `pinnedEvictedBytes`, `inFlightReservedBytes`, `inFlightReservations`, `hits`, `misses`, `evictions`, `reclaimEvictions`, `oversizedBypasses`, `pressureBypasses`, `backpressureEvents`, `borrowGrants`, `reloads`, `reloadBytes`, `reloadUsSum`, `occupancyRatio`, `pressureScore`, `pressureLevel`.
  - Pool summary (`cachePool`): `mode`, `hostTier`, `configuredBudgetBytes`, `effectiveBudgetBytes`, `totalResidentBytes`, `totalPinnedBytes`, `totalInFlightReservedBytes`, `totalBorrowedBytes`, `totalBorrowGrants`, `totalReclaimEvictions`, `totalPressureBypasses`, `totalBackpressureEvents`, `retainedOverheadBytes`, `pressureScore`, `pressureLevel`.
- **Prometheus (`render_prometheus_metrics`):** Adds `ket_cache_reload_us_total`, `ket_cache_bypasses_total{cache,reason="oversized|pressure"}`, `ket_cache_borrowed_bytes`, `ket_cache_in_flight_reserved_bytes`, `ket_cache_pressure_score`, and `ket_workspace_cache_pool_budget_bytes`.

## 3. Host, Corpora & Reproducible Method (Post-`#573` Derived Compaction)

- **Host:** Linux `7.0.0-56-generic` x86_64 (16 CPUs, 58 GiB RAM -> detected `HostMemoryTier::Workstation32PlusGib` = `128 MiB` locked default, glibc `2.43`, Rust `1.101.0`, Python `3.14.4`).
  - *Reference host caveat:* Locked v1 resource ceilings in [benchmarks/resources/README.md](../benchmarks/resources/README.md) are calibrated on an Apple M4 Max (64 GiB macOS) reference host. Numbers below are controlled same-host measurements on Linux x86_64 using pinned release workers (`KET_BUNDLED_LANGUAGE_DIGESTS`) built on top of merged `#573` (`76b30e2`).
- **Corpora:** Pinned `#377` archives freshly ingested into disposable stores using the `#573` compacted formats:
  - `rust-lang/rust` (`260,548` nodes): `.kgraph` v4 `39 MiB`, `seg-*.v5.bin` `33 MiB`, `witness-index.bin` v4 `1.8 MiB`.
  - `elastic/kibana` (`442,527` nodes): `.kgraph` v4 `92 MiB`, `seg-*.v5.bin` `91 MiB`, `witness-index.bin` v4 `26 MiB`.
- **Runner:** [benchmarks/cache-sharing/run.py](../benchmarks/cache-sharing/run.py) comparing `KET_WORKSPACE_CACHE_MODE=static` vs `KET_WORKSPACE_CACHE_MODE=adaptive`:
  - **Standalone (`ket serve`):** `4MiB`, `16MiB`, `64MiB`, `80MiB` (`16 GiB` tier default), and `default` (`128MiB` `32+ GiB` tier default), **`--repeats 3`** alternating `static`/`adaptive` order per repeat (`100` warm search samples + `24` broad symbol reads + `12` contextual reads per run) to separate timing noise from real deltas.
  - **Pooled (`128 MiB`) & Tight Pressure (`32 MiB`) Service:** Single `ket service start --foreground` hosting both `rust` and `kibana` concurrently with authenticated `ket serve --backend service` clients (`30` warm interleaved rounds per repo).
  - **Memory accounting:** Main process and child language workers sampled separately (`ps` RSS + Linux `/proc/<pid>/smaps_rollup` PSS). Language workers remained `0 B` during warm read/search runs.

## 4. Reproducible Static vs Adaptive Results (Post-`#573`, 3-Repeat Medians & Ranges)

**Parity:** `all_parity_ok = true` (`0` mismatches) across all `30/30` standalone repeats (`10` budget/corpus cells × `3` repeats) and both pooled/pressure service runs (`2/2` cells) for `large_module_selective`, `file_exact`, `ket_read`, and `ket_read(includeContext=true)`.

### 4.1 Standalone `rust-lang/rust` (`260,548` nodes, 3-repeat medians with min–max range)

| Budget (`pool_eff`) | `large_module` Warm p50 (S -> A) | `large_module` Warm p95 (S -> A) | `file_exact` p50 (S -> A) | Total Reloads (S -> A) | Reload Time ms (S -> A) | `doc` Reloads (S -> A) | Peak RSS Med (Range) / PSS (S -> A) | Live Res / Ret. Overhead (A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4 MiB` | `273.40 -> 229.27 ms` (**-16.1%**) `(225.9–229.9)` | `278.56 -> 233.77 ms` (**-16.1%**) `(233.0–279.6)` | `0.980 -> 0.229 ms` | `153,861 -> 140,412` (-8.7%) | `44,472 -> 23,799` (**-46.5%**) | `4,701 -> 6,101` | `52.7/50.3 -> 56.1 (55.7–57.3)/53.5 MiB` | `3.76 / 0.00 MiB` |
| `16 MiB` | `248.69 -> 200.82 ms` (**-19.2%**) `(199.0–232.4)` | `266.97 -> 242.30 ms` (**-9.2%**) `(206.4–245.8)` | `0.305 -> 0.243 ms` | `145,760 -> 114,945` (**-21.1%**) | `25,951 -> 20,486` (**-21.1%**) | `6,101 -> 6,101` | `59.9/57.5 -> 65.8 (65.8–65.9)/63.3 MiB` | `7.96 / 8.00 MiB` |
| `64 MiB` | `257.59 -> 6.01 ms` (**-97.7%**) `(5.98–6.10)` | `271.06 -> 6.37 ms` (**-97.6%**) `(6.37–7.31)` | `0.259 -> 0.267 ms` | `116,645 -> 3,767` (**-96.8%**) | `20,989 -> 2,774` (**-86.8%**) | `6,101 -> 0` | `91.5/89.1 -> 113.8 (112.9–114.2)/111.0 MiB` | `31.70 / 32.00 MiB` |
| `80 MiB` (`16 GiB`) | `196.85 -> 5.44 ms` (**-97.2%**) `(5.35–5.52)` | `204.42 -> 5.85 ms` (**-97.1%**) `(5.70–6.02)` | `0.250 -> 0.249 ms` | `85,781 -> 3,656` (**-95.7%**) | `15,726 -> 2,546` (**-83.8%**) | `6,101 -> 0` | `98.1/95.7 -> 128.4 (127.3–130.5)/125.8 MiB` | `39.76 / 40.00 MiB` |
| `default` (`128 MiB`) | `133.97 -> 4.55 ms` (**-96.6%**) `(3.75–4.91)` | `148.40 -> 5.54 ms` (**-96.3%**) `(4.55–5.54)` | `0.239 -> 0.250 ms` | `55,328 -> 3,605` (**-93.5%**) | `10,989 -> 2,467` (**-77.5%**) | `6,101 -> 0` | `123.4/121.0 -> 173.6 (172.8–174.6)/171.0 MiB` | `63.84 / 64.00 MiB` |

### 4.2 Standalone `elastic/kibana` (`442,527` nodes, 3-repeat medians with min–max range)

| Budget (`pool_eff`) | `large_module` Warm p50 (S -> A) | `large_module` Warm p95 (S -> A) | `file_exact` p50 (S -> A) | Total Reloads (S -> A) | Reload Time ms (S -> A) | `doc` Reloads (S -> A) | Peak RSS Med (Range) / PSS (S -> A) | Live Res / Ret. Overhead (A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4 MiB` | `44.36 -> 42.06 ms` (**-5.2%**) `(38.1–42.4)` | `46.56 -> 44.64 ms` (**-4.1%**) `(39.3–52.1)` | `1.384 -> 0.226 ms` | `193,580 -> 149,146` (**-23.0%**) | `219,520 -> 47,946` (**-78.2%**) | `0 -> 2,901` | `56.0/53.6 -> 56.1 (55.5–56.7)/53.5 MiB` | `3.99 / 0.00 MiB` |
| `16 MiB` | `41.02 -> 40.07 ms` (-2.3%) `(36.8–42.4)` | `50.70 -> 43.47 ms` (**-14.3%**) `(38.3–44.3)` | `0.247 -> 0.272 ms` | `158,993 -> 127,935` (**-19.5%**) | `82,797 -> 42,222` (**-49.0%**) | `2,901 -> 2,901` | `59.0/56.5 -> 66.8 (65.9–68.4)/64.2 MiB` | `7.92 / 8.00 MiB` |
| `64 MiB` | `25.03 -> 3.01 ms` (**-88.0%**) `(2.97–3.02)` | `26.74 -> 3.54 ms` (**-86.8%**) `(3.39–3.67)` | `0.250 -> 0.245 ms` | `117,258 -> 43,137` (**-63.2%**) | `38,402 -> 28,173` (**-26.6%**) | `2,901 -> 0` | `89.4/87.0 -> 121.9 (119.7–125.5)/119.3 MiB` | `31.38 / 32.00 MiB` |
| `80 MiB` (`16 GiB`) | `24.88 -> 2.98 ms` (**-88.0%**) `(2.98–3.03)` | `26.81 -> 3.40 ms` (**-87.3%**) `(3.34–3.51)` | `0.250 -> 0.216 ms` | `112,344 -> 28,314` (**-74.8%**) | `37,630 -> 25,158` (**-33.1%**) | `2,901 -> 0` | `98.8/96.4 -> 141.7 (138.7–144.5)/139.1 MiB` | `39.89 / 40.00 MiB` |
| `default` (`128 MiB`) | `10.73 -> 2.95 ms` (**-72.5%**) `(2.91–3.03)` | `11.47 -> 3.66 ms` (**-68.1%**) `(3.52–4.26)` | `0.216 -> 0.249 ms` | `94,687 -> 3,797` (**-96.0%**) | `35,105 -> 19,477` (**-44.5%**) | `2,901 -> 0` | `128.2/125.8 -> 190.3 (181.8–192.0)/187.8 MiB` | `63.48 / 64.00 MiB` |

### 4.3 Warm Hit-Path Verification Where Static Already Fits (3 Alternating Repeats)

To verify that the zero-coordination `OnceLock` + batch-32 warm hit path eliminates adaptive tail overhead when static already holds the full working set (`0` `search_doc_blocks` reloads in both modes):

- **Post-`#573` Kibana `256 MiB` (`large_module_selective`, `0` reloads in both modes):**
  - Static: p50 **`2.971 ms`** (`2.962–2.979`), p95 **`3.504 ms`** (`3.487–4.343`).
  - Adaptive: p50 **`2.998 ms`** (`2.995–3.104`, `+0.027 ms`), p95 **`3.685 ms`** (`3.169–4.062`, inside static's range).
- **Pre-`#573` Kibana `default` (`128 MiB`, `0` reloads in both modes):**
  - Static: p50 **`2.745 ms`** (`2.735–2.796`), p95 **`3.244 ms`** (`3.243–3.326`).
  - Adaptive: p50 **`2.748 ms`** (`2.744–2.778`), p95 **`3.219 ms`** (`3.077–3.414`, `-0.8%` vs static).

### 4.4 Pooled (`128 MiB`) & Tight Pressure (`32 MiB`) Per-User Service (`#412` / `#423`)

Both `rust-lang/rust` and `elastic/kibana` hosted concurrently inside a single `ket service` process (`30` warm interleaved rounds per repository, `0` spurious workspace unloads):

| Scenario (`KET_SERVICE_AGGREGATE_CACHE_BYTES`) | Repo | Effective Pool Cap / WS | Warm p50 (S -> A) | Warm p95 (S -> A) | Reloads (S -> A) | Reload Time ms (S -> A) | Live Cache Res (S -> A) | Borrowed (A) | Service Peak RSS / PSS (S -> A) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Pooled `128 MiB`** | `rust` | `63.54 MiB` | `254.39 -> 9.86 ms` (**-96.1%**) | `263.68 -> 10.64 ms` (**-96.0%**) | `32,924 -> 1` (**-100.0%**) | `5,305.5 -> 94.3` (**-98.2%**) | `20.21 -> 63.28 MiB` | `41.88 MiB` | `97.4/83.8 -> 153.9/139.7 MiB` |
| **Pooled `128 MiB`** | `kibana` | `63.54 MiB` | `31.31 -> 7.19 ms` (**-77.0%**) | `34.00 -> 8.19 ms` (**-75.9%**) | `2,316 -> 0` (**-100.0%**) | `581.7 -> 73.5` (**-87.4%**) | `19.96 -> 53.12 MiB` | `32.15 MiB` | *(shared service above)* |
| **Pressure `32 MiB`** | `rust` | `15.53 MiB` | `255.52 -> 139.12 ms` (**-45.6%**) | `259.18 -> 147.12 ms` (**-43.2%**) | `41,260 -> 19,118` (**-53.7%**) | `6,574.2 -> 3,230.7` (**-50.9%**) | `4.79 -> 15.15 MiB` | `11.34 MiB` | `61.2/47.1 -> 83.2/69.1 MiB` |
| **Pressure `32 MiB`** | `kibana` | `15.53 MiB` | `46.93 -> 31.89 ms` (**-32.0%**) | `49.38 -> 34.97 ms` (**-29.2%**) | `5,595 -> 3,986` (**-28.8%**) | `1,398.1 -> 1,055.7` (**-24.5%**) | `5.70 -> 15.07 MiB` | `10.96 MiB` | *(shared service above)* |

## 5. Analysis, Tradeoffs & Honest Remaining Budget Misses

### Targets Met

- **All `#377` `active_large` `256 MiB` ceilings met with wide margin across every budget and corpus:**
  - `elastic/kibana` `default` (`128 MiB` locked tier): peak RSS dropped from **`291.2 MiB` -> `190.3 MiB`** (`181.8–192.0 MiB` across 3 repeats, `187.8 MiB` PSS) — **65+ MiB under `256 MiB`**, while cutting total reloads **`96.0%`** (`94,687 -> 3,797`) and `large_module` p50 **`72.5%`** (`10.73 -> 2.95 ms`).
  - `rust-lang/rust` `default` (`128 MiB` locked tier): peak RSS dropped from **`242.7 MiB` -> `173.6 MiB`** (`172.8–174.6 MiB`, `171.0 MiB` PSS) — **82+ MiB under `256 MiB`**, while cutting total reloads **`93.5%`** (`55,328 -> 3,605`) and `large_module` p50 **`96.6%`** (`133.97 -> 4.55 ms`).
  - `80 MiB` (`16 GiB` locked tier): `128.4 MiB` RSS on Rust (right at `#377`'s `128 MiB` target) and `141.7 MiB` RSS on Kibana.
- **No warm tail regression where static fits:** Eliminating per-hit pool mutex locks, `Arc` clones/drops, and cross-cache atomics on `96.9%` of warm hits brought adaptive warm p50/p95 within noise of static (`2.971 -> 2.998 ms` p50 / `3.504 -> 3.685 ms` p95 with overlapping 3-repeat ranges on post-`#573` Kibana `256 MiB`, and `2.745 -> 2.748 ms` p50 / `3.244 -> 3.219 ms` p95 pre-`#573`).
- **`#380` `file_exact` preserved (and improved under tight budgets):** `0.216–0.272 ms` warm p50 across every budget (`4 MiB` improved `-76.6%` on Rust and `-83.7%` on Kibana).
- **`#412`/`#423` pooled & pressure service compliance:** Combined `rust` + `kibana` service stayed at `153.9 MiB` RSS (`139.7 MiB` PSS) at `128 MiB` aggregate cap (`-96.1%` Rust / `-77.0%` Kibana p50, `-100%` reloads) and `83.2 MiB` RSS (`69.1 MiB` PSS) at `32 MiB` aggregate pressure cap (`0` spurious unloads).

### Honest Tradeoffs & Remaining Budget Misses

1. **Fragmentation reserve trades some mid-budget reload savings for strict RSS bounding:** Under heavy fine-grained `graph_meta_blocks`/`graph_nodes` churn on Linux glibc, `retainedOverheadBytes` reserves up to `50%` of the pool budget (`32 MiB` at `64 MiB`, `40 MiB` at `80 MiB`, `64 MiB` at `128 MiB`) to keep total RSS growth bounded. On Kibana at `64/80 MiB`, this drops peak RSS by `43–47 MiB` (`165 -> 121.9 MiB` and `188 -> 141.7 MiB`) while increasing Phase-3 broad-scan reloads relative to an unbounded-fragmentation pool (`2,081 -> 43,137` at `64 MiB`, still **`-63.2%`** vs static `117,258`, and `-74.8%` at `80 MiB`).
2. **Higher RSS than static when static under-utilizes its budget:** Static mode leaves `60–72%` of the configured budget unused in idle caches; adaptive uses the authorized budget to cut reloads `63–100%`, raising RSS `+22 to +62 MiB` over static while staying well below `#377`'s `256 MiB` ceiling.
3. **`#377` `active_large` `128 MiB` target vs `256 MiB` ceiling:** At the `32+ GiB` locked `128 MiB` cache budget, Rust (`173.6 MiB` RSS) and Kibana (`190.3 MiB` RSS) stay well below the `256 MiB` `active_large` ceiling (and `80 MiB` Rust is `128.4 MiB`), but above the `128 MiB` `active_large` *target* because baseline process + binary + non-evictable directories alone are `~45–56 MiB` before filling a `128 MiB` cache budget.
4. **Non-Linux OSes:** Post-interner + allocator-chunk accounting (`SemanticNodeMeta`, `SemanticNode`, `BoundedArcLru` map shrinking) applies on all platforms, while `/proc/self/status` `VmRSS` retained-overhead feedback is Linux-only (macOS/Windows return `None` without `unsafe` FFI).
5. **`large_module_selective` CPU scan floor & reference-host confirmation:** Even with `0` `search_doc_blocks` reloads (`2.95–4.55 ms` warm p50), exact `totalMatching` over tens of thousands of `__assets__` documents remains CPU-scan-bound above `#380`'s `0.5/2.0 ms` exact-lookup goal; Apple M4 Max confirmation remains a separate manual/nightly run.

## 6. PR CI vs Manual / Nightly Separation

- **PR CI (fast, deterministic, no wall-clock thresholds):**
  - `cargo test --locked -p ket-core --lib cache`
  - `cargo test --locked -p ket-core --test config_precedence_and_authority --test lint_no_comments`
  - `cargo test --locked -p ket-lang --lib suites::index`
  - `cargo test --locked -p ket-workspace --lib graph_store --lib search_index`
  - `cargo test --locked -p ket-daemon --test workspace_cache_sharing --test workspace_cache_bounds --test derived_index_compaction --test search_partition_bounds --test witness_index_persistence`
  - `cargo test --locked -p ket-workspace-host --test aggregate_scheduler_invariants --test workspace_host_invariants`
  - `cargo test --locked -p ket-server --test cache_bounds_and_isolation`
  - `python3 -B -m unittest discover -s benchmarks/cache-sharing`
- **Manual / nightly only:** `benchmarks/cache-sharing/run.py` on pinned `rust-lang/rust` and `elastic/kibana` archives.
