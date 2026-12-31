# Workspace Cache Bounds & Concurrent Memory Benchmark (`#349`)

This document specifies Ket's baseline-vs-evictable memory attribution model, configurable cache byte budgets, behavior under memory pressure and concurrent reads, host-coordination boundaries, and reproducible before/after benchmark measurements across `rust-lang/rust`, `elastic/kibana`, and concurrent multi-workspace hot/cold churn.

## 1. Baseline vs Evictable Memory Attribution

Ket separates **baseline non-evictable workspace state** from **bounded, evictable caches** in `WorkspaceMemoryReport` (`ket-core::cache`), exposed via:

- MCP tool `ket_metrics` (`memoryAttribution` object)
- Authenticated daemon HTTP endpoint `GET /api/metrics` (JSON default; Prometheus text via `?format=prometheus` or `Accept: text/plain`)
- Hosted multi-tenant `ket-server` endpoint `GET /v1/metrics` (`caches` in JSON and `ket_server_cache_*` Prometheus series)

All telemetry is strictly structural and numeric (cache names, byte totals, entry counts, hits/misses, evictions, reloads, over-budget counters). Cache keys, source bodies, symbol names, file paths, and query terms are **never** emitted or logged.

### Baseline Memory (Non-Evictable Working Metadata)

| Component | Description |
| --- | --- |
| `graphBackingDirectoryBytes` | Compact v3 `.kgraph` block/index directory metadata (offsets & lengths only; never node source bodies). |
| `graphOverlayBytes` | Authoritative in-memory Merkle overlay entries for unpersisted/mutated nodes at the active frontier. |
| `searchDirectoryBytes` | Compact v3 search block directory & trigram index header metadata. |
| `witnessDirectoryBytes` | Compact v3 witness block directory metadata. |
| `auditLogAndDagBytes` | Authoritative signed audit log entries and causal DAG metadata. |
| `workspaceStateBytes` | Core workspace config, access policy, track/proposal metadata, and pending state. |

> **Bounded status, history & explore metadata-streaming invariant:** `ket_status`, `ket://status`, and daemon `Snapshot::status_json` default to bounded summary metadata above 256 nodes (`summaryOnly: true`, O(1)/index-only counts without calling `visit_all_node_metas()` or expanding all `testWitnesses`), inline nodes/witnesses only on small workspaces (`<= 256` nodes) for backwards compatibility, bound history-scaled sections (`finality`, `counterexamples`, `pendingPatches`, `quarantinedPatches`, `activeSuperpositions`, `activeCausalConflicts`, `registeredWitnesses`, and `secretAudit` with ML-DSA lifecycle signatures omitted) to counts plus recent-10 slices unless `includeDetails: true` or `section` pagination is requested, and paginate nodes in `O(limit)` via module indexes (`limit`/`cursor`/`includeNodes`). Unpaginated `ket_explore` similarly keeps small-workspace inline compatibility (`<= 256` nodes) and defaults to an `O(limit)` 100-node page (`defaultPaged: true`, `nextCursor`) on larger workspaces without forcing full metadata scans or `.kpack` source-body materialization.

### Evictable Caches & Configurable Byte Budgets

Every measured in-memory evictable cache uses `BoundedArcLru<K, T>` (or `TenantBoundedArcLru<T>` in `ket-server`) and supports runtime and environment configuration.

| Cache Name | Default Budget | Environment Variable | Scope |
| --- | ---: | --- | --- |
| `graph_nodes` | 8 MiB | `KET_CACHE_GRAPH_NODE_BYTES` | Decoded `SemanticNode` bodies (sized via `SemanticNode::approx_heap_bytes()`) |
| `graph_kpack_blocks` | 4 MiB | `KET_CACHE_GRAPH_KPACK_BLOCK_BYTES` | Decompressed `.kpack` payload blocks |
| `graph_meta_blocks` | 8 MiB | `KET_CACHE_GRAPH_META_BLOCK_BYTES` | Decoded `SemanticNodeMeta` blocks |
| `graph_index_blocks` | 8 MiB | `KET_CACHE_GRAPH_INDEX_BYTES` | Secondary module/file/name/rev index blocks & module/file lists |
| `search_doc_blocks` | 8 MiB | `KET_CACHE_SEARCH_DOC_BLOCK_BYTES` | Decoded v3 search document blocks |
| `search_trigram_blocks` | 8 MiB | `KET_CACHE_SEARCH_TRIGRAM_BLOCK_BYTES` | Decoded v3 search trigram posting blocks |
| `search_buckets` | 8 MiB | `KET_CACHE_SEARCH_BUCKET_BYTES` | Lazily loaded module/file filter buckets (`LoadedModules`/`LoadedFiles`) |
| `witness_blocks` | 8 MiB | `KET_CACHE_WITNESS_BLOCK_BYTES` | Decoded v3 witness index blocks |
| `witness_snapshots` | 4 MiB | `KET_CACHE_WITNESS_SNAPSHOT_BYTES` | Derived historical witness snapshots |
| `frontier_snapshots` | 8 MiB | `KET_CACHE_FRONTIER_SNAPSHOT_BYTES` | Historical frontier graphs (evictable; transparently replayed via `ensure_frontier_snapshot` on `ket_diff`) |
| `snapshot_views` | 4 MiB | `KET_CACHE_SNAPSHOT_VIEW_BYTES` | Cached daemon `status`/`ui_state` JSON views |
| `pack_catalog` | 8 MiB | `KET_CACHE_PACK_CATALOG_BYTES` | Loaded `.kpack` object pack index catalogs |
| **Total in-memory workspace budget** | **80 MiB (83.89 MB)** | `KET_WORKSPACE_CACHE_BUDGET_BYTES` / `--cache-budget-bytes` | Proportionally scales all 12 in-memory workspace caches; per-cache env vars override individual slices |
| `verification_cache` | 64 MiB | `KET_CACHE_VERIFICATION_BYTES` | Local on-disk verification result cache |
| `verified_certs` | Bounded entry map | *(internal)* | Verified actor certificates (invalidated on authority/policy changes) |
| `hosted_repo_tips` (`ket-server`) | 64 MiB total / 16 MiB per tenant | `KET_SERVER_TIP_CACHE_BYTES`, `KET_SERVER_TIP_CACHE_PER_TENANT_BYTES` | Multi-tenant repository tip cache isolated by `<org>/<repo>` namespace |

Byte size flags and environment variables accept raw integers or suffixes (`B`, `K`/`KiB`/`KB`, `M`/`MiB`/`MB`, `G`/`GiB`/`GB`), e.g.:

```sh
ket serve /path/to/repo --profile full --cache-budget-bytes 16MiB
KET_WORKSPACE_CACHE_BUDGET_BYTES=16MiB KET_CACHE_SEARCH_BUCKET_BYTES=4MiB ket daemon start
```

## 2. Behavior Under Pressure, Shared Entries & Safety Guarantees

1. **Unpinned-first LRU eviction (`O(log C)`):** Under byte pressure, `BoundedArcLru` evicts least-recently-used entries with `Arc::strong_count == 1` first so active readers keep shared `Arc<T>` handles alive without data races or clones.
2. **Pinned-reader accounting (`Weak<T>`):** If all candidates are currently pinned by concurrent readers (`Arc::strong_count > 1`) or if a single entry exceeds the cache's byte budget, the cache either evicts the key from the resident map while retaining a `Weak<T>` reference (`pinnedEvictions` / `pinnedEvictedBytes`) or bypasses residency (`oversizedBypasses`). While any external caller still holds the `Arc`, its bytes remain counted in `effectiveLiveBytes` and `isOverBudget` / `overBudgetEvents` report the temporary over-budget condition until callers drop the `Arc`.
3. **Zero-budget pass-through:** Setting a cache budget to `0` keeps lookups working via direct backing reads while reporting zero resident bytes and incrementing `oversizedBypasses`.
4. **Reload accounting:** A bounded hash ring (`1,024` recently evicted keys per cache) distinguishes cold misses from post-eviction reloads (`reloads`, `reloadBytes`, `reloadUsSum`).
5. **Never evict authoritative or unsaved state:**
   - Genesis (`F0`), the active current frontier, any frontier referenced by pending patches (`base_frontier`) or active superposition variants, and **all** frontiers whenever the workspace has unpersisted log entries are strictly pinned and never evicted.
   - Evicted intermediate historical frontiers reload transparently from genesis + signed audit log on `ket_diff`.
6. **Invalidation & tenant isolation:**
   - `commit_with_decisions`, `revoke_cert`, and authority/policy changes automatically invalidate `verified_certs` and stale snapshot/view caches.
   - `ket-server` `TenantBoundedArcLru` enforces both aggregate and per-tenant caps so a noisy tenant cannot evict another tenant's working set past its fair cap or observe another tenant's keys; policy/revocation updates invalidate only the affected tenant.

## 3. Limits Requiring Host Coordination

Per-workspace cache budgets bound **in-process live cache allocations** inside a single `ket` process, but cannot enforce system-wide limits on their own. The following boundaries require host or orchestrator coordination:

| Resource / Limit | Enforced by Ket Cache Budgets? | Host Coordination Required |
| --- | :---: | --- |
| Per-workspace live evictable cache bytes | Yes | Optional dynamic allocation of per-workspace `KET_WORKSPACE_CACHE_BUDGET_BYTES` slices across active workspaces. |
| Per-tenant cap inside a single `ket-server` | Yes | Global aggregate cap across multiple `ket-server` replicas requires orchestrator/cluster sizing. |
| Aggregate RSS across concurrent `ket serve` processes | No | Each workspace process enforces only its own budget; enforce aggregate caps via cgroups/containers, admission control, or dividing a host memory pool across `N` active workspaces. |
| Allocator retained pages (RSS vs live heap) | No | System `malloc` (especially macOS libmalloc magazines) retains freed pages after transient decompression spikes (e.g., `LoadedFiles` ~36 MB on Kibana or large search bursts) until OS memory pressure reclaims them. Peak/idle RSS therefore stays higher than live attributed heap bytes. |
| OS filesystem page cache (`.kpack` / `.kgraph` / v3 files) | No | Controlled by the OS kernel / cgroup memory controller (`memory.high` / `memory.max`). |
| Out-of-process language worker RSS (`ket-lang-*`) | No | Spawned on demand for semantic parsing/edits; measured separately from main `ket` RSS and bounded only by host process/cgroup limits (hibernation/teardown is tracked separately in `#351`). |

## 4. Reference Benchmark Results (Before vs After)

### Hardware, Repositories & Method

- **Machine:** Apple M4 Max, 64 GiB unified memory, macOS 27.3.1, warm filesystem cache.
- **Builds:** Pinned release language workers (`ket-lang-python`, `ket-lang-ts`, `ket-lang-svelte`, `ket-lang-rust`) embedded via `KET_BUNDLED_LANGUAGE_DIGESTS` into `target/release/ket`.
- **Repositories (disposable APFS clones; originals untouched):**
  - `rust`: `rust-lang/rust@4b4d4d6630cb999974c5479934ccf4a291f4831f`
  - `kibana`: `elastic/kibana@ad7284e42fe7346053520a8269a0c30cc9cfdb9b`
  - `rs0`, `ts0`: 400-file Rust and TypeScript cold-tier samples
- **Units:** All memory figures in decimal MB (`bytes / 1e6`) matching `/usr/bin/time -l` and `ps` reporting; latencies in milliseconds (`ms`). Main `ket` process and child language workers are sampled separately.
- **Runner:** `benchmarks/cache-memory/run.py` (manual / nightly only; kept off PR CI).

### 4.1 Single-Workspace Idle & Warm-Search Protocol

Protocol: launch `ket serve <ws> --profile full`, wait 3 s (`before`), run 101 searches (`query="get"`, `limit=5`), run plain `ket_read(includeContext=false)`, run contextual `ket_read(includeContext=true)`, wait 15 s (`idle15s`). Language worker RSS was **`0.00 MB`** across all reopened search/read runs (no worker spawned).

#### `rust-lang/rust@4b4d4d66`

| Variant / Budget | Before (MB) | After 101q (MB) | Plain Read (MB) | Context Read (MB) | Idle 15s RSS (MB) | Peak RSS / Footprint (MB) | Live Baseline / Cache (MB) | Warm Search p50 / p95 (ms) | Plain / Context Read (ms) | Evictions / Bypasses |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Historical `c0bcead` ref | 1,190.3 | 1,391.2 | 1,422.3 | 1,475.9 | 1,475.9 | — | — | — | — | — |
| **BEFORE (`c0ed391`)** | 16.09 | 20.50 | 33.72 | 35.29 | 35.39 | 35.82 / 24.64 | *(unattributed)* | 0.301 / 0.457 | 0.690 / 4.963 | — |
| **AFTER (`4MiB`)** | 15.99 | 20.73 | 33.14 | 34.23 | 34.47 | 34.83 / 23.50 | 1.13 / 1.19 | 0.309 / 0.441 | 1.051 / 6.323 | 4 / 10 |
| **AFTER (`16MiB`)** | 15.94 | 20.23 | 33.54 | 34.62 | 34.88 | 35.24 / 23.90 | 1.13 / 2.33 | 0.268 / 0.334 | 0.494 / 4.782 | 1 / 1 |
| **AFTER (`64MiB`)** | 15.93 | 20.22 | 33.49 | 34.96 | 35.21 | 35.59 / 24.27 | 1.13 / 8.25 | 0.255 / 0.308 | 0.461 / 4.557 | 0 / 0 |
| **AFTER (`default`, 80 MiB)** | 15.89 | 20.59 | 33.72 | 35.16 | 35.42 | 35.82 / 24.49 | 1.13 / 8.25 | 0.275 / 0.345 | 0.491 / 4.784 | 0 / 0 |

#### `elastic/kibana@ad7284e4`

| Variant / Budget | Before (MB) | After 101q (MB) | Plain Read (MB) | Context Read (MB) | Idle 15s RSS (MB) | Peak RSS / Footprint (MB) | Live Baseline / Cache (MB) | Warm Search p50 / p95 (ms) | Plain / Context Read (ms) | Evictions / Bypasses |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Historical `c0bcead` ref | 3,177.7 | 3,445.4 | 3,503.2 | 3,495.5 | 3,495.5 | — | — | — | — | — |
| **BEFORE (`c0ed391`)** | 24.56 | 29.52 | 65.80 | 68.96 | 69.06 | 69.48 / 58.26 | *(unattributed)* | 0.299 / 0.419 | 0.623 / 66.783 | — |
| **AFTER (`4MiB`)** | 25.07 | 28.77 | 64.18 | 65.63 | 65.88 | 66.21 / 54.82 | 3.25 / 1.30 | 0.286 / 0.354 | 0.908 / 69.223 | 15 / 7 |
| **AFTER (`16MiB`)** | 24.95 | 28.77 | 64.50 | 67.65 | 67.91 | 68.29 / 56.92 | 3.25 / 3.67 | 0.275 / 0.341 | 0.520 / 64.965 | 4 / 1 |
| **AFTER (`64MiB`)** | 24.97 | 28.84 | 64.55 | 67.88 | 68.16 | 68.53 / 57.16 | 3.25 / 4.65 | 0.247 / 0.304 | 0.485 / 61.960 | 0 / 1 |
| **AFTER (`default`, 80 MiB)** | 25.31 | 29.82 | 66.14 | 69.27 | 69.55 | 69.93 / 58.56 | 3.25 / 4.65 | 0.287 / 0.432 | 0.661 / 67.052 | 0 / 1 |

Warm search median stays well under the **< 1 ms** goal (`0.247–0.309 ms` p50; `0.304–0.441 ms` p95) at every tested budget.

### 4.2 Concurrent 4-Workspace Hot/Cold Churn (6 Rounds)

Four simultaneous `ket serve` workspaces (`rust-hot`, `kibana-hot`, `rs0-cold`, `ts0-cold`) execute 6 concurrent rounds of varied queries (24 query terms + file-filtered searches), plain and contextual reads, and cold-tier `ket_status` calls. Workers remained `0.00 MB`.

#### Aggregate RSS Trajectory & Plateau (MB)

| Variant / Budget | Before | Round 1 | Round 2 | Round 3 | Round 4 | Round 5 | Round 6 | Idle 5s | Delta vs BEFORE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE (`c0ed391`)** | 68.24 | 593.04 | 615.71 | 648.89 | 650.15 | 634.73 | 653.39 | **653.39** | baseline |
| **AFTER (`4MiB`)** | 69.01 | 257.85 | 306.87 | 339.77 | 340.03 | 327.55 | 337.44 | **337.44** | **-48.4%** |
| **AFTER (`16MiB`)** | 69.35 | 312.84 | 383.58 | 418.14 | 425.13 | 425.25 | 417.17 | **417.17** | **-36.1%** |
| **AFTER (`64MiB`)** | 69.60 | 434.44 | 498.81 | 538.12 | 555.06 | 540.11 | 564.90 | **564.90** | **-13.5%** |
| **AFTER (`default`, 80 MiB)** | 69.22 | 485.80 | 551.14 | 596.77 | 616.61 | 612.63 | 622.44 | **622.44** | **-4.7%** |

Aggregate memory reaches a clear **plateau by rounds 3–4** across every tested budget (`339.8 → 340.0 → 327.6 → 337.4 MB` at `4MiB`; `418.1 → 425.1 → 425.2 → 417.2 MB` at `16MiB`).

#### Per-Workspace Memory, Latency Percentiles & Reload Cost

| Budget | Workspace | Idle RSS (MB) | Peak RSS / Footprint (MB) | Live Base / Cache (MB) | Search p50 / p95 (ms) | Plain Read p50 / p95 (ms) | Context Read p50 / p95 (ms) | Hit Rate | Reloads / Reload Data / Reload Time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** | `rust-hot` | 231.62 | 231.70 / 137.56 | *(n/a)* | 214.8 / 656.0 | 0.95 / 1.81 | 85.9 / 178.4 | — | — |
| **BEFORE** | `kibana-hot` | 258.54 | 258.93 / 151.00 | *(n/a)* | 1,773.2 / 3,450.6 | 1.35 / 1.58 | 326.1 / 609.7 | — | — |
| **BEFORE** | `rs0-cold` | 71.97 | 72.32 / 59.64 | *(n/a)* | 0.87 / 13.27 | 0.34 / 0.53 | 0.40 / 0.81 | — | — |
| **BEFORE** | `ts0-cold` | 91.26 | 91.34 / 76.69 | *(n/a)* | 1.27 / 13.86 | 0.32 / 0.47 | 0.35 / 0.58 | — | — |
| **`4MiB`** | `rust-hot` | 99.78 | 104.87 / 84.31 | 1.13 / 2.20 | 442.7 / 3,081.6 | 2.04 / 3.04 | 122.7 / 255.4 | 54.3% | 60,170 / 103.7 GB / 58.1 s |
| **`4MiB`** | `kibana-hot` | 148.44 | 149.26 / 110.30 | 3.25 / 2.26 | 4,274.7 / 12,801.5 | 3.53 / 4.01 | 378.5 / 723.7 | 49.7% | 422,047 / 458.4 GB / 286.7 s |
| **`4MiB`** | `rs0-cold` | 41.42 | 41.68 / 25.76 | 0.07 / 1.80 | 16.2 / 74.7 | 0.67 / 1.86 | 0.60 / 1.30 | 75.1% | 2,750 / 0.95 GB / 0.66 s |
| **`4MiB`** | `ts0-cold` | 47.81 | 47.89 / 34.96 | 0.08 / 1.80 | 33.1 / 71.8 | 0.62 / 1.08 | 0.44 / 1.10 | 54.7% | 1,649 / 0.98 GB / 0.59 s |
| **`16MiB`** | `rust-hot` | 132.51 | 145.51 / 104.94 | 1.13 / 8.32 | 267.1 / 1,418.0 | 0.90 / 1.87 | 111.3 / 229.3 | 67.9% | 70,360 / 34.5 GB / 21.7 s |
| **`16MiB`** | `kibana-hot` | 177.75 | 180.45 / 133.92 | 3.25 / 8.52 | 2,717.0 / 5,740.8 | 3.16 / 7.59 | 362.3 / 729.3 | 61.6% | 377,035 / 239.8 GB / 146.2 s |
| **`16MiB`** | `rs0-cold` | 49.68 | 49.95 / 31.82 | 0.07 / 6.29 | 9.40 / 18.12 | 0.43 / 1.21 | 0.41 / 1.24 | 89.7% | 1,050 / 0.16 GB / 0.15 s |
| **`16MiB`** | `ts0-cold` | 57.23 | 59.75 / 43.98 | 0.08 / 5.80 | 13.44 / 21.75 | 0.41 / 1.31 | 0.37 / 1.88 | 70.1% | 1,555 / 0.23 GB / 0.19 s |
| **`64MiB`** | `rust-hot` | 188.69 | 191.09 / 113.03 | 1.13 / 35.50 | 223.4 / 718.6 | 0.89 / 1.86 | 95.9 / 195.2 | 72.5% | 51,944 / 17.4 GB / 13.9 s |
| **`64MiB`** | `kibana-hot` | 238.80 | 238.88 / 143.31 | 3.25 / 33.04 | 1,887.7 / 3,754.6 | 1.42 / 1.72 | 347.8 / 659.6 | 68.2% | 292,880 / 91.0 GB / 75.6 s |
| **`64MiB`** | `rs0-cold` | 63.90 | 64.21 / 44.40 | 0.07 / 14.67 | 4.03 / 11.89 | 0.37 / 0.50 | 0.39 / 0.68 | 94.3% | 125 / 0.11 GB / 0.08 s |
| **`64MiB`** | `ts0-cold` | 73.52 | 73.60 / 50.77 | 0.08 / 16.16 | 5.36 / 14.96 | 0.34 / 0.46 | 0.38 / 0.59 | 86.1% | 153 / 0.13 GB / 0.09 s |
| **`default`** | `rust-hot` | 209.80 | 214.66 / 123.73 | 1.13 / 42.23 | 218.8 / 682.9 | 0.96 / 1.89 | 87.5 / 187.7 | 73.4% | 44,951 / 17.0 GB / 13.5 s |
| **`default`** | `kibana-hot` | 275.09 | 275.17 / 163.38 | 3.25 / 39.65 | 1,852.0 / 3,647.0 | 1.38 / 1.68 | 343.6 / 677.0 | 68.9% | 267,092 / 89.6 GB / 75.2 s |
| **`default`** | `rs0-cold` | 65.42 | 65.73 / 41.57 | 0.07 / 15.32 | 4.21 / 13.18 | 0.34 / 0.73 | 0.43 / 0.83 | 94.3% | 123 / 0.10 GB / 0.08 s |
| **`default`** | `ts0-cold` | 72.14 | 74.65 / 56.66 | 0.08 / 17.64 | 5.26 / 14.86 | 0.37 / 0.60 | 0.43 / 0.63 | 86.1% | 151 / 0.13 GB / 0.09 s |

**Key findings from the budget sweep:**
- **Metadata-streaming win on cold workspaces:** Avoiding full node materialization in `ket_status` lowered cold workspace RSS even at the default budget (`rs0-cold`: `71.97 → 65.42 MB`, `ts0-cold`: `91.26 → 72.14 MB`).
- **Clear memory-vs-reload trade-off:** Lowering the budget from `default` (`80 MiB`) to `16 MiB` cuts aggregate 4-workspace RSS by **36.1%** (`653.4 → 417.2 MB`) while keeping `rust-hot` plain read p50 at `0.90 ms` and `rust-hot` broad-query search p50 near baseline (`267 ms` vs `215 ms`), whereas `4 MiB` cuts aggregate RSS by **48.4%** (`337.4 MB`) at the cost of heavy `.kpack` and metadata block thrashing on Kibana (`422k` reloads / `286.7 s` cumulative reload time).
- **`LoadedFiles` oversized bypass on Kibana:** Kibana's file filter bucket (~36 MB decoded) exceeds the `8 MiB` `search_buckets` slice at `default` and therefore bypasses permanent retention instead of pinning ~36 MB forever. Workloads dominated by file-filtered queries on Kibana-scale repos can explicitly tune `KET_CACHE_SEARCH_BUCKET_BYTES=48MiB`.

### 4.3 Edits, History (`ket_diff`), Projection (`ket checkout`) & Worker RSS

Measured on a self-contained packed 44-module (2,200-function) Rust workspace across 5 signed `ket land` revisions (`F0..F5`), historical `ket_diff` queries (`F0..F5`, `F2..F5`, `F3..F5`, repeat `F2..F5`), semantic `ket_edit` (spawning `ket-lang-rust`), and `ket checkout F5` projection:

| Budget | Main RSS Before → After (MB) | `ket-lang-rust` Worker RSS (MB) | Live Baseline / Cache (MB) | `frontier_snapshots` Resident (MB) | Warm `ket land` (ms) | `ket_diff` (`F0, F2, F3, F2-2nd`) (ms) | `ket checkout` Projection (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`4MiB`** | 17.69 → 41.16 | 3.90 | 2.19 / 0.34 | 0.00 (6 bypasses) | 523–666 | 10.45 / 2.70 / 2.62 / 2.32 | 183.9 |
| **`default` (80 MiB)** | 18.20 → 42.71 | 3.88 | 2.19 / 5.78 | 4.27 (1 hit, 2 misses) | 494–574 | 18.20 / 9.35 / 5.59 / 2.19 | 205.0 |

## 5. Deterministic PR CI Verification

Expensive multi-gigabyte repository benchmarks stay manual/nightly via `benchmarks/cache-memory/run.py`. Deterministic correctness and invariant tests run in PR CI:

- `cargo test --locked -p ket-core cache::` — `BoundedArcLru` and `TenantBoundedArcLru` unit tests (unpinned-first eviction, pinned-reader `Weak` tracking, over-budget reporting, tenant caps, env parsing).
- `cargo test --locked -p ket-daemon --test workspace_cache_bounds` — baseline-vs-cache attribution, zero-source-content telemetry check, small-budget deterministic eviction with pinned `Arc` readers, 16-worker concurrent reads under tight budgets, authoritative/unsaved frontier pinning with transparent `ket_diff` replay, and invalidation after land and rights/revocation changes.
- `cargo test --locked -p ket-server --test cache_bounds_and_isolation` — multi-tenant tip cache global/per-tenant caps, cross-tenant eviction isolation, and policy/revocation invalidation.

## 6. Limitations

1. **RSS includes allocator retention:** `ps` RSS and `/usr/bin/time -l` peak footprint reflect OS allocator page retention after transient decompression bursts, so RSS drops less steeply than live attributed cache bytes (`totalCacheEffectiveLiveBytes`).
2. **Heap sizing is approximate:** `SemanticNode::approx_heap_bytes()` and block cost estimators account for struct fields, strings, vectors, and spans without a custom global allocator wrapper; allocator internal fragmentation (~10–20%) is not included in live cache bytes.
3. **Single-machine reference measurements:** Absolute RSS and latency numbers are specific to Apple M4 Max / macOS libmalloc with warm filesystem cache; Linux `glibc`/`jemalloc` RSS retention characteristics will differ.
4. **Edit/land measurements use a synthetic packed Rust workspace:** `rust-lang/rust` and `elastic/kibana` clones are not standalone compilable projects in this sandbox without upstream build toolchains, so edit + verification + projection release measurements ran on a self-contained 44-module packed Rust workspace.
5. **Out-of-scope optimizations:** String interning (`#348`), idle worker/workspace hibernation (`#351`), and lens environment isolation are intentionally excluded from this change.
