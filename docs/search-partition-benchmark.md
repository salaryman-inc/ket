# Partitioned File & Module Search Index Benchmark (`#380`)

This document describes Ket's partitioned v4 file and module search index (`KETSSEG4`), its telemetry and cache-budget behavior, coordination with `#383` index compaction, reproducible before/after benchmark measurements on `rust-lang/rust` and `elastic/kibana`, tradeoffs, and honest reporting of remaining budget misses.

## 1. Problem & On-Disk v4 Format (`KETSSEG4`)

In v3 (`KETSSEG3`), `ket_search` stored all file postings in a single monolithic `files_section` and all module postings in a single monolithic `modules_section`. On `elastic/kibana` (`442,527` nodes, `143,330` files, `89,369` modules), decoded `LoadedFiles` (`17.6 MiB` cached / ~`36 MB` transient allocation) and `LoadedModules` (`21.4 MiB`) exceeded the default `8 MiB` `search_buckets` budget and even a `16 MiB` budget, causing every filtered lookup to bypass `search_buckets`, re-decompress and re-decode the entire file/module map from disk (`10.2–11.3 ms` warm median, `101/101` oversized bypasses, `78–86 MiB` peak RSS).

v4 (`KETSSEG4`, `seg-<hash>.v4.bin` referenced atomically via `index.v1.bin`) replaces those monolithic sections with a compact in-header directory and independently SHA-256-verified, zstd-compressed sorted blocks:

- **Compact in-header directory:** `FileBlockDesc` (`first_file_idx`, `file_count`, `first_path`, `last_path`, `SectionDesc`) and `ModuleBlockDesc` (`first_module_idx`, `module_count`, `first_slash`, `last_slash`, `has_any_acl_nodes`, `SectionDesc`) stored in a contiguous `CompactStrArena`. Binary search (`partition_point`) selects only the block(s) overlapping an exact file, directory prefix, exact module, module prefix, or ACL check.
- **Bounded block size:** Target `32 KiB` encoded payload (`BUCKET_BLOCK_TARGET_BYTES`) and at most `512` entries per block (`BUCKET_BLOCK_MAX_ENTRIES`). Every block is cached independently under `search_buckets` (`BoundedArcLru<SearchBucketKey, Arc<SearchBucketEntry>>`).
- **Isolated oversized posting lists (`OVERFLOW_POSTING_THRESHOLD_BYTES = 4 KiB`):** Any non-contiguous posting list whose delta-varint encoding exceeds `4 KiB` is written to its own independently SHA-256-verified overflow section (`ModuleOverflow(id)` / `FileOverflow(id)`). A single giant posting list can be loaded (or bypassed under a tight budget) without pulling in or evicting unrelated entries or sibling blocks.
- **Coordination with `#383` index compaction:**
  - UTF-8 char-boundary front-coding for sorted file paths and slash-normalized module names inside each block.
  - 3-way module raw-name encoding (`SameAsSlash`, `DunderFromSlash`, `Explicit`) to avoid duplicating canonical `a__b` / `a/b` strings.
  - 3-way posting encoding: `InlineRange` (`0` extra payload bytes for contiguous doc ID runs such as `__assets__`), `InlineVarint` (delta-varint inside the block), and `ExternalOverflow` (dedicated overflow section).
- **Backward compatibility & fail-closed self-healing:** Existing v3 (`seg-*.v3.bin`) workspaces continue to open and serve read-only without rewriting files on open; new segment builds and derived-index repairs emit v4 (`seg-*.v4.bin`). Any corrupted v4 block or overflow section fails its per-section SHA-256 or structural validation and triggers clean derived-index rebuild on the next open/audit without touching authoritative graph state.
- **Telemetry (`searchIndexTelemetry` in `ket_metrics`):** Strictly numeric `u64` counters (`fileBlocksRead`, `fileBlockHits`, `fileDiskBytesRead`, `fileDecodedBytesRead`, `moduleBlocksRead`, `moduleBlockHits`, `moduleDiskBytesRead`, `moduleDecodedBytesRead`, `overflowPostingsRead`, `overflowPostingHits`, `overflowDiskBytesRead`, `overflowDecodedBytesRead`, `docBlocksRead`, `docDiskBytesRead`, `trigramBlocksRead`, `trigramDiskBytesRead`, `bucketReloads`, `bucketOversizedBypasses`). No paths, symbols, queries, or source text are ever emitted.

## 2. Host, Corpora & Reproducible Method

- **Host (comparative before/after Linux run):** Linux `7.0.0-56-generic` x86_64 (`AMD Ryzen 7 8845HS`, 16 CPUs, 58 GiB RAM, glibc `2.43`, Rust `1.101.0`, Python `3.14.4`).
  - *Reference host caveat:* The locked v1 resource budgets in [benchmarks/resources/README.md](../benchmarks/resources/README.md) are calibrated on an Apple M4 Max (64 GiB macOS) reference host. Numbers below are controlled same-host before/after evidence on Linux x86_64; absolute timings on M4 Max should be confirmed separately in a manual/nightly run on that host.
- **Binaries:** Release builds with pinned standalone language workers (`KET_BUNDLED_LANGUAGE_DIGESTS`):
  - **Before:** unmodified `origin/main` (`9c75f30`, v3 `KETSSEG3`).
  - **After:** branch `t3/380-partition-file-and-module-search` (v4 `KETSSEG4`).
- **Corpora (pinned archives from `benchmarks/resources/v1.json`, identical `.ket/` graph state across before/after; only `.ket/search/` rebuilt as v3 vs v4):**
  - `rust-lang/rust` (`260,548` docs, `38,420` modules, `64,608` files): v4 partitions into `151` module blocks (`524.9 KB` compressed / `839.6 KB` decoded), `152` file blocks (`701.7 KB` compressed / `1.32 MB` decoded), `0` overflow sections (`__assets__` encodes as `InlineRange`).
  - `elastic/kibana` (`442,527` docs, `89,369` modules, `143,330` files): v4 partitions into `628` module blocks (`1.20 MB` compressed / `2.16 MB` decoded), `534` file blocks (`1.66 MB` compressed / `3.36 MB` decoded), `0` overflow sections.
- **Runner:** [benchmarks/search-partition/run.py](../benchmarks/search-partition/run.py) (`--budgets default,8MiB,16MiB,32MiB --samples 100`). Every probe starts a fresh `ket serve` process, measures cold lookup latency, runs `100` warm queries, verifies exact result parity (`totalMatching`, `count`, `filtered`, `symbols`, `nodeIds`) between before and after (`0` parity failures across all probes), and records nearest-rank `p95`, peak RSS, `search_buckets`, `searchIndexTelemetry`, and `.ket/search/` disk bytes.

## 3. On-Disk & Directory Size Summary (`#383` Coordination)

| Corpus | v3 `.ket/search/` | v4 `.ket/search/` | Disk Delta | v3 `searchDirectoryBytes` | v4 `searchDirectoryBytes` | Directory Delta | Reopen (v3 -> v4) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rust-lang/rust` | `39.06 MB` | `37.09 MB` | **-1.97 MB (-5.0%)** | `94.1 KB` | `148.7 KB` | `+54.6 KB` | `120.7 ms -> 121.2 ms` |
| `elastic/kibana` | `103.95 MB` | `100.09 MB` | **-3.86 MB (-3.7%)** | `218.9 KB` | `545.4 KB` | `+326.4 KB` | `340.5 ms -> 339.1 ms` |

## 4. Before vs After Results Across `default`, `8 MiB`, `16 MiB`, `32 MiB`

`default` uses Ket's default `80 MiB` total workspace cache budget (`8 MiB` `search_buckets`). The `8 MiB`, `16 MiB`, and `32 MiB` rows vary `KET_CACHE_SEARCH_BUCKET_BYTES`.

### 4.1 `elastic/kibana` (`442,527` nodes)

| Budget | Probe | Before Cold | After Cold | Before Warm p50 / p95 | After Warm p50 / p95 | Before Res / Bypasses / RSS | After Res / Bypasses / RSS | Cold Bucket Read (After) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `default` | `unfiltered` | `1.126 ms` | `0.988 ms` | `0.273 / 0.351 ms` | `0.263 / 0.316 ms` | `0 KiB / 0 / 41.2 MiB` | `0 KiB / 0 / 41.3 MiB` | `0` blocks (`0 B`) |
| `default` | `file_exact` | `24.609 ms` | **`1.696 ms`** | `10.220 / 10.765 ms` | **`0.222 / 0.311 ms`** | `0 KiB / 101 / 78.2 MiB` | **`32.1 KiB / 0 / 42.9 MiB`** | `1/534` file blk (`3.2 KB` disk / `7.5 KB` dec) |
| `default` | `module_exact` | `36.182 ms` | **`1.938 ms`** | `11.275 / 11.947 ms` | **`0.224 / 0.270 ms`** | `0 KiB / 101 / 85.5 MiB` | **`33.2 KiB / 0 / 42.4 MiB`** | `1/628` mod blk (`3.9 KB` disk / `6.7 KB` dec) |
| `8 MiB` | `unfiltered` | `0.631 ms` | `1.153 ms` | `0.272 / 0.348 ms` | `0.267 / 0.328 ms` | `0 KiB / 0 / 40.3 MiB` | `0 KiB / 0 / 41.3 MiB` | `0` blocks (`0 B`) |
| `8 MiB` | `file_exact` | `26.730 ms` | **`2.549 ms`** | `10.266 / 10.823 ms` | **`0.229 / 0.275 ms`** | `0 KiB / 101 / 78.3 MiB` | **`32.1 KiB / 0 / 43.4 MiB`** | `1/534` file blk (`3.2 KB` disk / `7.5 KB` dec) |
| `8 MiB` | `module_exact` | `30.752 ms` | **`2.037 ms`** | `11.181 / 11.656 ms` | **`0.224 / 0.280 ms`** | `0 KiB / 101 / 84.8 MiB` | **`33.2 KiB / 0 / 43.7 MiB`** | `1/628` mod blk (`3.9 KB` disk / `6.7 KB` dec) |
| `16 MiB` | `unfiltered` | `1.052 ms` | `0.704 ms` | `0.279 / 0.312 ms` | `0.275 / 0.375 ms` | `0 KiB / 0 / 42.2 MiB` | `0 KiB / 0 / 42.5 MiB` | `0` blocks (`0 B`) |
| `16 MiB` | `file_exact` | `26.939 ms` | **`2.220 ms`** | `10.205 / 10.773 ms` | **`0.234 / 0.283 ms`** | `0 KiB / 101 / 78.4 MiB` | **`32.1 KiB / 0 / 43.6 MiB`** | `1/534` file blk (`3.2 KB` disk / `7.5 KB` dec) |
| `16 MiB` | `module_exact` | `31.128 ms` | **`2.045 ms`** | `11.291 / 12.263 ms` | **`0.218 / 0.265 ms`** | `0 KiB / 101 / 85.6 MiB` | **`33.2 KiB / 0 / 43.0 MiB`** | `1/628` mod blk (`3.9 KB` disk / `6.7 KB` dec) |
| `32 MiB` | `unfiltered` | `1.103 ms` | `1.161 ms` | `0.246 / 0.324 ms` | `0.272 / 0.344 ms` | `0 KiB / 0 / 42.1 MiB` | `0 KiB / 0 / 41.2 MiB` | `0` blocks (`0 B`) |
| `32 MiB` | `file_exact` | `25.362 ms` | **`1.724 ms`** | `0.227 / 0.281 ms` | **`0.219 / 0.235 ms`** | `17,625.3 KiB / 0 / 59.9 MiB` | **`32.1 KiB / 0 / 37.5 MiB`** | `1/534` file blk (`3.2 KB` disk / `7.5 KB` dec) |
| `32 MiB` | `module_exact` | `29.324 ms` | **`2.534 ms`** | `0.272 / 0.377 ms` | **`0.224 / 0.296 ms`** | `21,384.2 KiB / 0 / 65.2 MiB` | **`33.2 KiB / 0 / 43.4 MiB`** | `1/628` mod blk (`3.9 KB` disk / `6.7 KB` dec) |

Additional default-budget Kibana probes (`80 MiB` total / `8 MiB` `search_buckets`):

| Probe | Query (`limit=5`, `totalMatching`) | Before Cold | After Cold | Before Warm p50 / p95 | After Warm p50 / p95 | Before Bypasses / RSS | After Bypasses / RSS | After Cold Reads |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `file_prefix` | `get`, `file=".../browser-internal/src/"` (`28`) | `28.059 ms` | **`3.257 ms`** | `10.617 / 10.835 ms` | **`0.347 / 0.472 ms`** | `101 / 77.9 MiB` | **`0 / 45.0 MiB`** | `1` file blk, `2` doc blks |
| `file_miss` | `get`, `file=".../does_not_exist_380.ts"` (`0`) | `24.865 ms` | **`0.599 ms`** | `24.563 / 25.879 ms` | **`0.163 / 0.272 ms`** | `101 / 77.4 MiB` | **`0 / 42.0 MiB`** | `1` file blk, `0` doc blks |
| `large_module_selective` | `button_links`, `module="__assets__"` (`3`) | `70.969 ms` | `42.937 ms` | `19.257 / 26.029 ms` | `8.186 / 8.460 ms`* | `101 / 111.7 MiB` | **`0 / 70.4 MiB`** | `1` mod blk (`3.5 KB`), `29` doc blks, `10` tri blks |
| `large_module_broad` | `get`, `module="__assets__"` (`31,338`) | `37.365 ms` | `9.820 ms` | `17.018 / 17.879 ms` | `5.913 / 6.597 ms`* | `101 / 93.5 MiB` | **`0 / 52.7 MiB`** | `1` mod blk (`3.5 KB`), `27` doc blks |

### 4.2 `rust-lang/rust` (`260,548` nodes)

| Budget | Probe | Before Cold | After Cold | Before Warm p50 / p95 | After Warm p50 / p95 | Before Res / Bypasses / RSS | After Res / Bypasses / RSS | Cold Bucket Read (After) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `default` | `unfiltered` | `0.692 ms` | `1.367 ms` | `0.279 / 0.362 ms` | `0.293 / 0.405 ms` | `0 KiB / 0 / 40.3 MiB` | `0 KiB / 0 / 40.1 MiB` | `0` blocks (`0 B`) |
| `default` | `file_exact` | `9.936 ms` | **`2.232 ms`** | `0.236 / 0.300 ms` | **`0.227 / 0.280 ms`** | `5,355.3 KiB / 0 / 46.3 MiB` | **`32.1 KiB / 0 / 35.3 MiB`** | `1/152` file blk (`5.5 KB` disk / `8.8 KB` dec) |
| `default` | `module_exact` | `10.541 ms` | **`2.129 ms`** | `0.238 / 0.378 ms` | **`0.250 / 0.289 ms`** | `5,681.0 KiB / 0 / 46.0 MiB` | **`33.2 KiB / 0 / 40.6 MiB`** | `1/151` mod blk (`3.2 KB` disk / `4.7 KB` dec) |
| `8 MiB` | `unfiltered` | `0.695 ms` | `1.127 ms` | `0.273 / 0.311 ms` | `0.278 / 0.348 ms` | `0 KiB / 0 / 38.5 MiB` | `0 KiB / 0 / 39.5 MiB` | `0` blocks (`0 B`) |
| `8 MiB` | `file_exact` | `10.972 ms` | **`2.026 ms`** | `0.218 / 0.307 ms` | **`0.225 / 0.275 ms`** | `5,355.3 KiB / 0 / 46.4 MiB` | **`32.1 KiB / 0 / 39.3 MiB`** | `1/152` file blk (`5.5 KB` disk / `8.8 KB` dec) |
| `8 MiB` | `module_exact` | `10.558 ms` | **`1.990 ms`** | `0.248 / 0.317 ms` | **`0.246 / 0.355 ms`** | `5,681.0 KiB / 0 / 46.0 MiB` | **`33.2 KiB / 0 / 36.5 MiB`** | `1/151` mod blk (`3.2 KB` disk / `4.7 KB` dec) |
| `16 MiB` | `unfiltered` | `1.182 ms` | `1.195 ms` | `0.276 / 0.379 ms` | `0.270 / 0.349 ms` | `0 KiB / 0 / 34.2 MiB` | `0 KiB / 0 / 39.2 MiB` | `0` blocks (`0 B`) |
| `16 MiB` | `file_exact` | `11.057 ms` | **`2.120 ms`** | `0.233 / 0.273 ms` | **`0.225 / 0.297 ms`** | `5,355.3 KiB / 0 / 45.7 MiB` | **`32.1 KiB / 0 / 40.5 MiB`** | `1/152` file blk (`5.5 KB` disk / `8.8 KB` dec) |
| `16 MiB` | `module_exact` | `11.100 ms` | **`2.841 ms`** | `0.250 / 0.331 ms` | **`0.239 / 0.311 ms`** | `5,681.0 KiB / 0 / 49.0 MiB` | **`33.2 KiB / 0 / 40.2 MiB`** | `1/151` mod blk (`3.2 KB` disk / `4.7 KB` dec) |
| `32 MiB` | `unfiltered` | `0.802 ms` | `0.690 ms` | `0.249 / 0.347 ms` | `0.275 / 0.350 ms` | `0 KiB / 0 / 38.3 MiB` | `0 KiB / 0 / 39.3 MiB` | `0` blocks (`0 B`) |
| `32 MiB` | `file_exact` | `10.326 ms` | **`2.151 ms`** | `0.234 / 0.281 ms` | **`0.236 / 0.340 ms`** | `5,355.3 KiB / 0 / 45.6 MiB` | **`32.1 KiB / 0 / 40.7 MiB`** | `1/152` file blk (`5.5 KB` disk / `8.8 KB` dec) |
| `32 MiB` | `module_exact` | `10.262 ms` | **`2.297 ms`** | `0.243 / 0.330 ms` | **`0.238 / 0.324 ms`** | `5,681.0 KiB / 0 / 46.2 MiB` | **`33.2 KiB / 0 / 40.5 MiB`** | `1/151` mod blk (`3.2 KB` disk / `4.7 KB` dec) |

Additional default-budget Rust probes (`80 MiB` total / `8 MiB` `search_buckets`):

| Probe | Query (`limit=5`, `totalMatching`) | Before Cold | After Cold | Before Warm p50 / p95 | After Warm p50 / p95 | Before Bypasses / RSS | After Bypasses / RSS | After Cold Reads |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `file_prefix` | `get`, `file="compiler/rustc_abi/src/"` (`40`) | `15.479 ms` | **`7.211 ms`** | `0.417 / 0.520 ms` | **`0.417 / 0.548 ms`** | `0 / 48.4 MiB` | **`0 / 38.1 MiB`** | `1` file blk, `1` doc blk |
| `file_miss` | `get`, `file=".../does_not_exist_380.rs"` (`0`) | `8.437 ms` | **`0.649 ms`** | `0.211 / 0.273 ms` | **`0.209 / 0.262 ms`** | `0 / 44.5 MiB` | **`0 / 38.2 MiB`** | `1` file blk, `0` doc blks |
| `large_module_selective` | `rustdoc`, `module="__assets__"` (`1,106`) | `92.139 ms` | `84.941 ms` | `45.629 / 48.118 ms` | `45.669 / 47.728 ms`* | `0 / 85.3 MiB` | **`0 / 79.6 MiB`** | `1` mod blk (`3.2 KB`), `61` doc blks, `5` tri blks |
| `large_module_broad` | `get`, `module="__assets__"` (`2,579`) | `32.478 ms` | `24.130 ms` | `20.162 / 20.851 ms` | `20.607 / 21.918 ms`* | `0 / 56.8 MiB` | **`0 / 51.4 MiB`** | `1` mod blk (`3.2 KB`), `128` doc blks |

## 5. Target Assessment, Honest Budget Misses & Tradeoffs

### Targets Met

- **Warm filtered `<= 0.5 ms` p50 and `<= 2.0 ms` p95** for exact file, directory prefix, file miss, and exact module lookups across **both** `rust-lang/rust` and `elastic/kibana` and across **all** tested budgets (`default`, `8 MiB`, `16 MiB`, `32 MiB`):
  - Kibana `file_exact`: `0.219–0.234 ms` p50 / `0.235–0.311 ms` p95 (**46x faster** than v3 at default `8 MiB`).
  - Kibana `module_exact`: `0.218–0.224 ms` p50 / `0.265–0.296 ms` p95 (**50x faster** than v3 at default `8 MiB`).
  - Kibana `file_prefix` / `file_miss`: `0.347 / 0.472 ms` and `0.163 / 0.272 ms`.
  - Rust `file_exact` / `module_exact` / `file_prefix` / `file_miss`: `0.209–0.417 ms` p50 / `0.262–0.548 ms` p95.
- **No unfiltered regression:** Unfiltered warm p50/p95 stays within noise (`0.263–0.293 ms` p50 / `0.316–0.405 ms` p95) with `0` bucket blocks read and `0 KiB` `search_buckets` residency.
- **Bounded work & cache efficiency:** Exact lookups read **1 block** (`0.16–0.66%` of blocks, `3.2–5.5 KB` compressed disk / `4.7–8.8 KB` decoded), hold `32–33 KiB` in `search_buckets` (down from `5.4–21.4 MiB`), eliminate all `101/101` Kibana oversized bypasses, and cut Kibana peak RSS by `33–43 MiB`.

### Honest Remaining Budget Misses (`*`)

- **`large_module_selective` and `large_module_broad` (`module="__assets__"`) still exceed `0.5 ms` p50 / `2.0 ms` p95** (`5.9–8.2 ms` p50 on Kibana, `20.6–45.7 ms` p50 on Rust), even though v4 cut Kibana warm p50 by `2.4–2.9x` and peak RSS by `~41 MiB`.
  - **Root cause proven by `searchIndexTelemetry`:** Module bucket lookup itself is **0 misses / 100 hits** on `1` cached `33 KiB` block (`3.2–3.5 KB` disk, `0` overflow reads). All remaining latency is in **doc-block scanning** (`27–128` doc blocks per query = `2,700–12,800` doc block reads across 100 warm iterations) because scanning tens of thousands of `__assets__` documents to compute exact `totalMatching` exceeds the `8 MiB` `search_doc_blocks` LRU budget and evicts/reloads doc blocks on every query. Addressing this requires doc-block compaction / inverted posting pruning or bounded/approximate `totalMatching` outside `#380`'s file/module bucket scope.
- **Reference-host confirmation:** Measurements above ran on Linux x86_64; M4 Max (`benchmarks/resources/README.md`) verification remains a separate manual/nightly run.

### Tradeoffs

- **Slightly larger in-memory `searchDirectoryBytes`:** `+54.6 KB` on Rust (`94.1 -> 148.7 KB`) and `+326.4 KB` on Kibana (`218.9 -> 545.4 KB`) to hold sorted block boundary keys and per-block SHA-256 descriptors, traded for `5.4–21.4 MiB` lower `search_buckets` residency, `33–43 MiB` lower Kibana peak RSS, and `1.97–3.86 MB` smaller `.ket/search/` segments on disk.
- **Legacy v3 read compatibility without auto-rewrite:** Existing v3 workspaces remain readable with zero write side effects on open, meaning they keep v3 monolithic behavior until the next index rebuild or edit-driven segment save writes v4.

## 6. PR CI vs Manual / Nightly Separation

- **PR CI (fast, deterministic, no wall-clock thresholds):**
  - `cargo test --locked -p ket-core cache::`
  - `cargo test --locked -p ket-workspace --lib search_index`
  - `cargo test --locked -p ket-daemon --test search_partition_bounds`
  - `python3 -B -m unittest discover -s benchmarks/search-partition`
- **Manual / nightly only:** `benchmarks/search-partition/run.py` on pinned `rust-lang/rust` and `elastic/kibana` archives.
