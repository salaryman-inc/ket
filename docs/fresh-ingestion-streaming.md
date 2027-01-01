# Streaming Fresh Ingestion with Bounded Queues & Backpressure (`#382`)

This document specifies the bounded streaming fresh-ingestion pipeline implemented for `#382`, describes how it coordinates with `#378` (isolated genesis memory release), `#412` (aggregate service scheduling), `#573` (compact v4/v5 derived formats), and `#572` (shared workspace cache pool), and reports reproducible `--release` before/after peak memory, temporary storage, throughput, fresh-to-search latency, parity, tradeoffs, and honest remaining gaps.

## 1. Architecture & Backpressure Model

Before `#382`, fresh ingestion (`ingest_polyglot_repo_with_store`) launched all language adapters and asset scanners concurrently without a shared byte budget, accumulated all extracted `SemanticNode` bodies into a single in-memory `SemanticGraph`, and then ran checkpoint packing (`.kpack` + `.kgraph`), witness indexing, and search indexing in parallel across 3 threads while keeping the full in-memory graph alive. Standalone `ket ingest` also retained the entire `SemanticGraph` just to print summary counters.

`#382` replaces that unbounded fan-out with a single unified streaming pipeline shared identically by standalone in-process initialization (`KetWorkspaceServer::new`, `ket init`, `KET_GENESIS_IN_PROCESS=1`), isolated child genesis (`ket serve`, `ket daemon start`, `ket genesis-worker`), and standalone `ket ingest`:

### Host-Tier Budget Profiles (`crates/ket-core/src/ingest_budget.rs`)

Matches the locked `#377` / `#382` fresh-ingestion ceilings and concurrent import limits:

| Profile (`KET_INGEST_BUDGET_PROFILE`) | Host RAM Tier | Locked Peak Ceiling | Max In-Flight Bytes | Max Workers | Max Concurrent Languages | Oversized File Isolation | Max Parse File Size | Search Spill Buffer | Concurrent Large Imports (`#412`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `8gib` (`Budget8Gib`) | `< 16 GiB` | **1.5 GiB** (1,536 MiB) | 24 MiB | 4 | 1 | 2 MiB | 32 MiB | 32 MiB | 1 |
| `16gib` (`Standard16Gib`) | `16–<32 GiB` | **3.0 GiB** (3,072 MiB) | 48 MiB | 6 | 2 | 4 MiB | 32 MiB | 64 MiB | 1 |
| `32gib` (`Workstation32PlusGib`) | `32+ GiB` | **6.0 GiB** (6,144 MiB) | 96 MiB | 8 | 2 | 4 MiB | 32 MiB | 128 MiB | 2 |

All knobs are overridable via `KET_INGEST_*` environment variables (forwarded explicitly through `genesis_worker::scrubbed_genesis_env`). On Linux child genesis workers, `Budget8Gib` and `Standard16Gib` also set safe default glibc arena/trim thresholds (`MALLOC_ARENA_MAX=4`, `1 MiB` mmap/trim on `8gib`; `MALLOC_ARENA_MAX=8`, `4 MiB` on `16gib`; native defaults on `32gib`) so freed phase heaps are returned promptly between streaming stages without triggering per-block `mmap`/`munmap` page-fault storms.

### Bounded Pipeline Stages

1. **Byte-bounded worker admission (`ByteBudgetGate`):**
   - Language ingestion runs one language worker at a time (`LanguageRegistry::ingest_polyglot_streaming`) and immediately retires each idle worker (`retire_idle_worker()`) before advancing to the next language, preventing simultaneous multi-language AST worker heaps.
   - Staged parsing (`parse_staged_with_budget` in `crates/ket-lang/src/plugin/session.rs`) splits `ByteBudgetGate` into independent input and output budget lanes across `parse_index` and `parse_emit` with bounded `sync_channel(2)` queues, eliminating input-blocks-output deadlocks under tight budgets and waking all waiters immediately on cancellation or early worker failure.
   - `plugin/parse_begin` propagates `maxCachedSourceBytes` and `maxParallelWorkers` to Rust/TS language workers (`plugins/languages/worker.rs`, `rust_lang.rs`, `ts.rs`), capping worker thread pools and disabling source-cache retention for oversized chunks.
   - Unrepresented asset ingestion (`unrepresented_files_streaming`) accounts **every** non-language/fallback file (including `< 64 KiB` files) on `ByteBudgetGate`'s input lane before reading, isolates oversized files (`>= oversized_source_file_bytes` or `> input_max_bytes`) through the exclusive oversized lane, drops input permits before output admission, and streams extracted nodes through a byte-bounded deterministic reorder queue (`SemanticNode::approx_heap_bytes`) where output permits remain held until after the downstream consumer drains each file's nodes (with non-blocking head-of-line admission and abort/cancellation wakeups preventing reorder or join deadlocks even under amplified structured-resource outputs).
   - **Oversized individual files:** Files `>= oversized_source_file_bytes` are isolated into solo chunks (`plan_staged_parse_chunks_with_oversized`) and admitted through `ByteBudgetGate`'s exclusive drain lane (never deadlocking when a single file exceeds `max_inflight_bytes`). Files exceeding `max_parse_file_bytes` (default `32 MiB`) bypass AST parsing explicitly and stream losslessly through `ChunkStore::with_write_batch_budget` as pointer-only FastCDC `BlobRef` assets.
2. **Private compressed staged-body spool & streaming cross-file linking (`crates/ket-lang/src/streaming_ingest.rs`):**
   - Extracted nodes are compacted (`node.compact()`) and written immediately into zstd-compressed 512 KiB blocks inside a private `0o600` file (`.ket/.staging-genesis-<pid>-<seq>/nodes-spool.bin`, inside a `0o700` staging directory with RAII cleanup) and their full bodies/layouts are released from RAM.
   - Only compact `StagedNodeRecord` metadata (`id`, `module`, `name`, `kind`, `language`, `file_path`, `order_rank`, block/offset/len, seed flags including `SEED_JSON_SCHEMA_REF`) remains in RAM.
   - Built-in resource contracts (Markdown link binding via `extract_markdown_link_edges_from_meta` with exact `ket-key-v2:` SHA-512 `MerkleMap` tie-breaking, and bounded structured JSON `$schema` contract resolution with `ChunkStore::store_root()` support for chunk-offloaded `> 1 MiB` JSON assets) and all 5 precompiled built-in polyglot contract linkers (`tauri`, `openapi`, `sql/prisma`, `graphql`, `env`) plus `.ket-derived` sidecars resolve streamingly in wave-parallel passes with exact Merkle-root and binary manifest parity against the legacy in-memory graph. Custom external resource linkers / `blood` / `ResourceRegistry` fall back cleanly to bounded sequential materialization.
3. **Sequential streaming persistence (compact graph v4, search v5, witness v4) & atomic publication (`crates/ket-workspace/src/`):**
   - **Step 1 (`.kpack` + `genesis.pack`):** `build_and_write_object_pack_streaming_from_spool` streams raw spool blocks in bounded worker waves directly into `.ket/objects/packs/.ket-pack-tmp-*`, bypassing redundant JSON re-serialization for unpatched nodes, computing the exact canonical Merkle root and sorted compact headers on the fly without retaining `Vec<PreparedBlock>` in RAM, then atomically renames `.kpack` and **immediately drops `StagedNodeSpool` (deleting `nodes-spool.bin` before companion indexes start)**.
   - **Step 2 (`.kgraph` v4):** `build_and_open_streaming_file_backed_graph` streams `.kpack` with worker cap `budget.max_workers`, writing compact graph v4 sections (`write_kgraph_file`), and opens the lightweight file-backed `SemanticGraph` bound to the `#572` `SharedBoundedCache` / `WorkspaceCachePool`.
   - **Step 3 (Search v5):** `SearchIndexCache::prewarm_from_kpack_streaming_strict` streams `.kpack` nodes in bounded worker waves through 63 monotonic range-partitioned zstd-compressed trigram spill files (`search-tg-part-XX.bin`, zstd level 1 scratch compression, capped by `budget.search_spill_buffer_bytes`), deleting each spill file immediately as its sorted partitions feed wave-parallel v5 doc/trigram block compression into `save_v5_segment_streaming` (`KETSSEG5`, `seg-*.v5.bin`).
   - **Step 4 (Witness v4):** `WitnessIndex::build_from_streaming_nodes` streams `.kpack` nodes and resolves TS/Python witness imports via a single sequential `visit_all_node_metas` pass (`OwnedScopedModuleIndex::build`) without decoding target bodies or calling `graph.nodes.values()`, emitting compact witness v4 (`witness-index.bin`).
   - **Single atomic commit point:** Private staging directory is removed, cancellation is re-checked, and `commit_genesis_manifest_locked` atomically renames `.ket/checkpoints/genesis.json`. Any cancellation, worker failure, or storage/disk-full error aborts before `genesis.json` is written and removes all unpublished artifacts (`.kpack`, `.kgraph`, `genesis.pack`, `witness-index.bin`, `search/*`, `.staging-genesis-*`).
4. **Shared-host coordination (`#412`):**
   - `AggregateBudgetConfig` enforces host-tier `max_concurrent_imports` (`1` on 8/16 GiB, `2` on 32+ GiB) on `WorkClass::ExpensiveImport` without starving `InteractiveRead` operations.
   - `UserServiceHandler` promotes first-access operations targeting unpublished local stores (`!genesis_already_published`) to `WorkClass::ExpensiveImport`, bounding simultaneous fresh imports across repositories in the shared per-user service.

## 2. Reproducible Before/After `--release` Benchmarks

### Measurement Environment, Verification Gates & Commands

- **Host:** Linux `x86_64` (`Linux-7.0.0-56-generic-x86_64-with-glibc2.43`, 16 logical CPUs, `63.7 GiB` free disk before run).
- **Binaries:** Identically built `--release --locked` binaries (`rustc 1.101.0`, `CARGO_INCREMENTAL=0`, pinned bundled language worker SHA-512 digests for `ket-lang-{rust,ts,python,svelte,blood}`):
  - **BEFORE (post-`#572`/`#573` baseline):** `origin/main` commit `d97536f`.
  - **AFTER (integrated `#382`):** PR `#571` commit `9b80e7c` integrated with `d97536f` (a subsequent follow-up commit on `#571` hardened `unrepresented_files_streaming` to enforce full input/output byte backpressure across all file sizes without changing persisted formats or memory ceilings).
- **Runner & Hardened Gates (`benchmarks/fresh-streaming/run.py`, covered by `benchmarks/fresh-streaming/test_run.py`):**
  - 50 ms process-tree RSS/PSS + `.ket` temporary disk polling, `--idle-secs 15`, multi-sample repeats (`--samples 2` on pinned Kibana and Rust; `--samples 3` on synthetic skewed).
  - Fails closed if any repeat (including baseline) emits an empty or mismatched `merkle_root`, `genesis_manifest_sha256`, or `nodes` count.
  - Hard ceiling gates (`within_peak_ceiling`, `within_temp_ceiling_1_0x`, `within_temp_target_0_5x`) are evaluated strictly against **sample maxima** (`*_max`), not medians, and `leftover_temp_bytes` aggregates by `max`.

```bash
# Pinned elastic/kibana (442,527 nodes, 143,341 files, 1,240.15 MiB)
python3 benchmarks/fresh-streaming/run.py \
  --before-bin <before-d97536f>/ket --after-bin <after-head>/ket \
  --corpus custom --fixture-dir /var/tmp/ket-397-archives/kibana \
  --query CoreScopedHistory --hardlink-copy \
  --profiles 8gib 16gib 32gib --samples 2 --idle-secs 15 --timeout-secs 360 \
  --output-json /var/tmp/ket382-bench-kibana.json

# Pinned rust-lang/rust (260,548 nodes, 64,623 files, 224.13 MiB)
python3 benchmarks/fresh-streaming/run.py \
  --before-bin <before-d97536f>/ket --after-bin <after-head>/ket \
  --corpus custom --fixture-dir /var/tmp/ket-397-archives/rust \
  --query callconv --hardlink-copy \
  --profiles 8gib 16gib 32gib --samples 2 --idle-secs 15 --timeout-secs 360 \
  --output-json /var/tmp/ket382-bench-rust.json

# Synthetic skewed polyglot (50,332 nodes, 2,408 files, 14.18 MiB + oversized files & 4 MiB asset)
python3 benchmarks/fresh-streaming/run.py \
  --before-bin <before-d97536f>/ket --after-bin <after-head>/ket \
  --corpus synthetic-skewed --modules 2400 \
  --profiles 8gib 16gib 32gib --samples 3 --idle-secs 15 --timeout-secs 180 \
  --output-json /var/tmp/ket382-bench-skewed.json
```

All post-merge (`d97536f` vs HEAD) JSON reports are preserved at `/var/tmp/ket382-bench-{kibana,rust,skewed}.json`. Earlier reference reports from before the `#572` merge (`76b30e2` vs pre-`d97536f`) and before the Kibana throughput optimization pass (`d97536f` vs `5178a5d`) are preserved separately at `/var/tmp/ket382-bench-pre-d97536f-{kibana,rust,skewed}.json` and `/var/tmp/ket382-bench-5178a5d-{kibana,rust,skewed}.json`.

### Corpus A: Pinned `elastic/kibana` (`143,341` files, `1,240.15 MiB`, `442,527` nodes, 2 samples)

Exact parity verified across every repeat: `nodes = 442,527`, `merkle_root = a86cf85f1b982ae6...` (`merkle_matches_before = true`), `genesis_manifest_sha256 = bda91c8f59761c3c...` (`manifest_sha256_matches_before = true`).

| Workload / Profile | Fresh-to-Search / Elapsed (s, median / max) | Ratio vs Baseline | Throughput (nodes/s) | Peak Tree RSS (MiB, median / max) | Peak Tree PSS (MiB) | Warm Search p50 (ms) | 15 s Idle RSS (MiB) | Final `.ket` (MiB) | Peak Temp / Final `.ket` (median / max) | Leftover Temp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** `ket serve` (`d97536f`) | 20.12 / 20.59 | 1.00× | 22,004 | **5,202.1 / 5,210.6** | 5,175.7 | 4.64 | 180.1 | 843.7 | 0.283× / 0.288× | 0 B |
| **AFTER** `ket serve` (`8gib`, ceiling 1,536) | 58.18 / 58.23 | 2.89× | 7,606 | **1,456.0 / 1,459.1** (-72.0%) | 1,441.6 | 6.03 | 181.0 | 844.0 | 0.576× / 0.576× | 0 B |
| **AFTER** `ket serve` (`16gib`, ceiling 3,072) | 54.27 / 54.60 | 2.70× | 8,154 | **1,594.2 / 1,628.8** (-69.4%) | 1,579.5 | 5.85 | 180.2 | 845.4 | 0.575× / 0.575× | 0 B |
| **AFTER** `ket serve` (`32gib`, ceiling 6,144) | 48.44 / 48.74 | 2.41× | 9,137 | **2,221.4 / 2,305.3** (-57.3%) | 2,207.1 | 5.78 | 180.5 | 845.0 | 0.575× / 0.576× | 0 B |
| **BEFORE** `ket ingest` (`d97536f`) | 12.94 / 12.94 | 1.00× | 34,208 | **2,017.6 / 2,030.9** | 2,015.1 | — | — | — | — | — |
| **AFTER** `ket ingest` (`8gib`) | 19.14 / 19.31 | 1.48× | 23,118 | **917.8 / 961.5** (-54.5%) | 920.1 | — | — | — | — | — |
| **AFTER** `ket ingest` (`16gib`) | 18.12 / 18.18 | 1.40× | 24,425 | **1,168.1 / 1,178.8** (-42.1%) | 1,165.5 | — | — | — | — | — |
| **AFTER** `ket ingest` (`32gib`) | 18.17 / 18.25 | 1.40× | 24,353 | **1,218.4 / 1,230.9** (-39.6%) | 1,215.9 | — | — | — | — | — |

### Corpus B: Pinned `rust-lang/rust` (`64,623` files, `224.13 MiB`, `260,548` nodes, 2 samples)

Exact parity verified across every repeat: `nodes = 260,548`, `merkle_root = eca5ed5e85f92524...` (`merkle_matches_before = true`), `genesis_manifest_sha256 = cd1ed87c0b3672cf...` (`manifest_sha256_matches_before = true`).

| Workload / Profile | Fresh-to-Search / Elapsed (s, median / max) | Ratio vs Baseline | Throughput (nodes/s) | Peak Tree RSS (MiB, median / max) | Peak Tree PSS (MiB) | Warm Search p50 (ms) | 15 s Idle RSS (MiB) | Final `.ket` (MiB) | Peak Temp / Final `.ket` (median / max) | Leftover Temp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** `ket serve` (`d97536f`) | 30.89 / 31.10 | 1.00× | 8,436 | **2,004.2 / 2,021.6** | 1,949.1 | 1.04 | 75.9 | 190.0 | 0.330× / 0.335× | 0 B |
| **AFTER** `ket serve` (`8gib`, ceiling 1,536) | 41.36 / 41.42 | 1.34× | 6,300 | **654.2 / 660.9** (-67.4%) | 632.4 | 1.15 | 74.5 | 190.5 | 0.834× / 0.834× | 0 B |
| **AFTER** `ket serve` (`16gib`, ceiling 3,072) | 40.64 / 40.75 | 1.32× | 6,411 | **678.0 / 678.8** (-66.2%) | 656.1 | 1.14 | 74.6 | 190.5 | 0.834× / 0.834× | 0 B |
| **AFTER** `ket serve` (`32gib`, ceiling 6,144) | 37.58 / 37.76 | 1.22× | 6,933 | **1,002.9 / 1,012.9** (-50.0%) | 980.9 | 1.16 | 74.1 | 190.5 | 0.834× / 0.834× | 0 B |
| **BEFORE** `ket ingest` (`d97536f`) | 28.92 / 29.08 | 1.00× | 9,009 | **1,147.8 / 1,152.0** | 1,140.1 | — | — | — | — | — |
| **AFTER** `ket ingest` (`8gib`) | 28.33 / 28.38 | **0.98×** | 9,197 | **692.9 / 693.5** (-39.6%) | 685.4 | — | — | — | — | — |
| **AFTER** `ket ingest` (`16gib`) | 29.12 / 29.23 | 1.01× | 8,948 | **752.5 / 776.0** (-34.4%) | 745.2 | — | — | — | — | — |
| **AFTER** `ket ingest` (`32gib`) | 28.97 / 29.10 | 1.00× | 8,995 | **783.5 / 783.8** (-31.7%) | 776.1 | — | — | — | — | — |

### Corpus C: Skewed Polyglot (`synthetic-skewed-2400m`: `2,408` files, `14.18 MiB` + 2 oversized source files + 4 MiB binary asset, `50,332` nodes, 3 samples)

Exact parity verified across every repeat: `nodes = 50,332`, `merkle_root = 4ac637f3a0023504...` (`merkle_matches_before = true`), `genesis_manifest_sha256 = b561c5f039283c14...` (`manifest_sha256_matches_before = true`).

| Workload / Profile | Fresh-to-Search / Elapsed (s, median / max) | Ratio vs Baseline | Throughput (nodes/s) | Peak Tree RSS (MiB, median / max) | Peak Tree PSS (MiB) | Warm Search p50 (ms) | 15 s Idle RSS (MiB) | Final `.ket` (MiB) | Peak Temp / Final `.ket` (median / max) | Leftover Temp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** `ket serve` (`d97536f`) | 1.95 / 1.95 | 1.00× | 25,861 | **430.7 / 441.8** | 411.0 | 0.33 | 45.4 | 15.62 | 0.128× / 0.393× | 0 B |
| **AFTER** `ket serve` (`8gib`, ceiling 1,536) | 2.95 / 2.99 | 1.51× | 17,085 | **167.0 / 168.6** (-61.2%) | 152.9 | 0.29 | 49.4 | 15.61 | **0.392× / 0.392×** | 0 B |
| **AFTER** `ket serve` (`16gib`, ceiling 3,072) | 2.47 / 2.49 | 1.27× | 20,410 | **233.5 / 235.9** (-45.8%) | 219.3 | 0.28 | 49.9 | 15.61 | **0.392× / 0.392×** | 0 B |
| **AFTER** `ket serve` (`32gib`, ceiling 6,144) | 2.26 / 2.36 | 1.16× | 22,244 | **383.8 / 383.8** (-10.9%) | 369.6 | 0.32 | 49.7 | 15.61 | 0.380× / 0.590× | 0 B |
| **BEFORE** `ket ingest` (`d97536f`) | 1.67 / 1.70 | 1.00× | 30,132 | **353.6 / 358.9** | 340.3 | — | — | — | — | — |
| **AFTER** `ket ingest` (`8gib`) | 1.68 / 1.69 | 1.01× | 29,928 | **132.8 / 136.1** (-62.5%) | 128.2 | — | — | — | — | — |
| **AFTER** `ket ingest` (`16gib`) | 1.44 / 1.47 | **0.86×** | 34,928 | **180.7 / 181.2** (-48.9%) | 170.8 | — | — | — | — | — |
| **AFTER** `ket ingest` (`32gib`) | 1.49 / 1.56 | **0.89×** | 33,823 | **309.8 / 312.5** (-12.4%) | 307.4 | — | — | — | — | — |

## 3. Tradeoffs & Honest Remaining Misses / Limitations

1. **Fresh-to-search latency vs in-memory baseline on very large TypeScript/asset corpora (`elastic/kibana`):**
   - On `rust-lang/rust`, fresh `ket serve` overhead is only **`1.22×–1.34×`** (`37.6–41.4 s` vs `30.9 s` baseline) while cutting peak tree RSS by **`-50%` to `-67%`** (`2,004 MiB -> 654–1,003 MiB`), and standalone `ket ingest` matches or beats baseline (**`0.98×–1.01×`**) at **`-32%` to `-40%`** peak RSS.
   - On `synthetic-skewed-2400m`, fresh `ket serve` is **`1.16×–1.51×`** at **`-11%` to `-61%`** peak RSS, and standalone `ket ingest` is **`0.86×–1.01×`** (faster on `16gib`/`32gib`).
   - On `elastic/kibana` (442,527 nodes, 1.24 GiB source), targeted optimizations (precompiled built-in polyglot linkers, single-pass `visit_all_node_metas` witness lookup, `SEED_JSON_SCHEMA_REF` fast path, zero-reencode raw-spool `.kpack` passthrough, wave-parallel v5 search encoding, level-1 scratch spill, and tuned glibc arena/trim thresholds) cut fresh `ket serve` from `72.2–79.9 s` (`5178a5d`) down to **`48.4–58.2 s` (`2.41×–2.89×` vs `20.1 s` in-memory baseline)** while slashing peak tree RSS by **`-57%` to `-72%`** (`5,202 MiB -> 1,456 MiB` on `8gib`, strictly under the `1,536 MiB` ceiling on every repeat). The remaining gap (`~28–38 s`) is inherent to running sequential disk-backed phases (`.kpack` -> `.kgraph` -> 63-partition search spill -> witness) instead of holding the full 5.2 GiB graph in RAM across 3 concurrent persistence threads.
2. **Temporary storage target (`0.5×` aspirational target vs `1.0×` hard ceiling):**
   - Every corpus and profile stays strictly within the **`1.0×` hard ceiling** on maxima with **`0 B` leftover temporary files** (`0.575×–0.576×` on `elastic/kibana`, `0.834×` on `rust-lang/rust`, `0.392×` max on `8gib`/`16gib` `synthetic-skewed-2400m`, `0.380×` median / `0.590×` max on `32gib` skewed).
   - `elastic/kibana` and `rust-lang/rust` remain **above the `0.5×` aspirational target** during `.kpack` materialization because compressed `nodes-spool.bin` (input) and `.ket-pack-tmp-*` (atomic `.kpack` output) must coexist on disk until the atomic rename completes and `nodes-spool.bin` is immediately unlinked; total disk overshoot above final `.ket` stays minimal (`0.0–34.1 MiB`, `<= 4.2%`).
3. **15 s idle RSS under `#572` shared cache defaults:**
   - 15 s idle RSS after fresh `ket serve` matches the `d97536f` baseline within `~1–4 MiB` with `0` surviving worker/child descendants (`~180–181 MiB` on `elastic/kibana` vs `180.1 MiB` before; `~74.1–74.6 MiB` on `rust-lang/rust` vs `75.9 MiB` before; `~49.4–49.9 MiB` on `synthetic-skewed-2400m` vs `45.4 MiB` before). On `elastic/kibana`, this exceeds the `#378` `64/128 MiB` idle targets due to the post-`#572` baseline workspace cache & file-backed metadata footprint (unchanged by `#382`).
4. **Custom external resource linkers / `blood` / secret-bearing repos fallback:**
   - Repositories using custom runtime-registered resource linkers, external plugins declaring `supportsResources`, `blood`, or secret/confidential nodes fall back to bounded sequential persistence on the materialized graph (still eliminating 3-thread parallel persistence amplification and enforcing worker retirement and atomic publication).
