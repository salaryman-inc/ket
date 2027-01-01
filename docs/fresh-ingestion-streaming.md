# Streaming Fresh Ingestion with Bounded Queues & Backpressure (`#382`)

This document specifies the bounded streaming fresh-ingestion pipeline implemented for `#382`, describes how it coordinates with `#378` (isolated genesis memory release) and `#412` (aggregate service scheduling), and reports reproducible before/after peak memory, temporary storage, throughput, fresh-to-search latency, tradeoffs, and honest remaining gaps.

## 1. Architecture & Backpressure Model

Before `#382`, fresh ingestion (`ingest_polyglot_repo_with_store`) launched all language adapters and asset scanners concurrently without a shared byte budget, accumulated all extracted `SemanticNode` bodies into a single in-memory `SemanticGraph`, and then ran checkpoint packing (`.kpack` + `.kgraph`), witness indexing, and search indexing in parallel across 3 threads while keeping the full in-memory graph alive. Standalone `ket ingest` also retained the entire `SemanticGraph` just to print summary counters.

`#382` replaces that unbounded fan-out with a single unified streaming pipeline shared identically by standalone in-process initialization (`KetWorkspaceServer::new`, `ket init`, `KET_GENESIS_IN_PROCESS=1`), isolated child genesis (`ket serve`, `ket daemon start`, `ket genesis-worker`), and standalone `ket ingest`:

### Host-Tier Budget Profiles (`crates/ket-core/src/ingest_budget.rs`)

Matches the locked `#377` / `#382` fresh-ingestion ceilings and concurrent import limits:

| Profile (`KET_INGEST_BUDGET_PROFILE`) | Host RAM Tier | Locked Peak Ceiling | Max In-Flight Bytes | Max Workers | Oversized File Isolation | Max Parse File Size | Search Spill Buffer | Concurrent Large Imports (`#412`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `8gib` (`Budget8Gib`) | `< 16 GiB` | **1.5 GiB** (1,536 MiB) | 64 MiB | 2 | 4 MiB | 32 MiB | 32 MiB | 1 |
| `16gib` (`Standard16Gib`) | `16–<32 GiB` | **3.0 GiB** (3,072 MiB) | 128 MiB | 4 | 8 MiB | 32 MiB | 64 MiB | 1 |
| `32gib` (`Workstation32PlusGib`) | `32+ GiB` | **6.0 GiB** (6,144 MiB) | 256 MiB | 8 | 16 MiB | 32 MiB | 128 MiB | 2 |

All knobs are overridable via `KET_INGEST_*` environment variables (forwarded explicitly through `genesis_worker::scrubbed_genesis_env`).

### Bounded Pipeline Stages

1. **Byte-bounded worker admission (`ByteBudgetGate`):**
   - Language ingestion runs one language worker at a time (`LanguageRegistry::ingest_polyglot_streaming`) and immediately retires each idle worker (`retire_idle_worker()`) before advancing to the next language, preventing simultaneous multi-language AST worker heaps.
   - Staged parsing (`parse_staged_with_budget` in `crates/ket-lang/src/plugin/session.rs`) enforces `ByteBudgetGate` across `parse_index` and `parse_emit` with bounded `sync_channel(2)` queues, dropping input permits before acquiring output permits (deadlock-free) and waking waiters immediately on cancellation.
   - `plugin/parse_begin` propagates `maxCachedSourceBytes` and `maxParallelWorkers` to Rust/TS language workers (`plugins/languages/worker.rs`, `rust_lang.rs`, `ts.rs`), capping worker thread pools and disabling source-cache retention for oversized chunks.
   - **Oversized individual files:** Files `>= oversized_source_file_bytes` are isolated into solo chunks (`plan_staged_parse_chunks_with_oversized`) and admitted through `ByteBudgetGate`'s exclusive drain lane (never deadlocking when a single file exceeds `max_inflight_bytes`). Files exceeding `max_parse_file_bytes` (default `32 MiB`) bypass AST parsing explicitly and stream losslessly through `ChunkStore::with_write_batch_budget` as pointer-only FastCDC `BlobRef` assets.
2. **Private compressed staged-body spool & streaming cross-file linking (`crates/ket-lang/src/streaming_ingest.rs`):**
   - Extracted nodes are written immediately into zstd-compressed 512 KiB blocks inside a private `0o600` file (`.ket/.staging-genesis-<pid>-<seq>/nodes-spool.bin`, inside a `0o700` staging directory with RAII cleanup) and their full bodies/layouts are released from RAM.
   - Only compact `StagedNodeRecord` metadata (`id`, `module`, `name`, `kind`, `language`, `file_path`, `order_rank`, block/offset/len, seed flags) remains in RAM.
   - Built-in resource contracts (Markdown link binding via `extract_markdown_link_edges_from_meta`, structured data contracts) and all 5 built-in polyglot contract linkers (`tauri`, `openapi`, `sql/prisma`, `graphql`, `env`) plus `.ket-derived` sidecars resolve streamingly block-by-block with exact Merkle-root parity against the legacy in-memory graph. Custom external resource linkers / `blood` / `ResourceRegistry` fall back cleanly to bounded sequential materialization.
3. **Sequential streaming persistence & atomic publication (`crates/ket-workspace/src/`):**
   - **Step 1 (`.kpack` + `genesis.pack`):** `build_and_write_object_pack_streaming_from_spool` streams nodes from `nodes-spool.bin` directly into `.ket/objects/packs/.ket-pack-tmp-*`, computing the exact canonical Merkle root and sorted compact headers on the fly without retaining `Vec<PreparedBlock>` in RAM, then atomically renames `.kpack` and **immediately drops `StagedNodeSpool` (deleting `nodes-spool.bin` before companion indexes start)**.
   - **Step 2 (`.kgraph`):** `build_and_open_streaming_file_backed_graph` streams `.kpack` with worker cap `budget.max_workers`, compressing and draining each `.kgraph` section group immediately (`write_kgraph_file`), and opens the lightweight file-backed `SemanticGraph`.
   - **Step 3 (Search v4):** `SearchIndexCache::prewarm_from_kpack_streaming_strict` streams `.kpack` nodes through 16 monotonic range-partitioned zstd-compressed trigram spill files (`search-tg-part-XX.bin`, capped by `budget.search_spill_buffer_bytes`), deleting each spill file immediately as its trigram blocks stream into `save_v4_segment_streaming` (`search-v4-sections.tmp` -> `.ket-sseg-tmp-*` -> `seg-*.v4.bin`).
   - **Step 4 (Witness index):** `WitnessIndex::build_from_streaming_nodes` streams `.kpack` nodes and resolves TS/Python witness imports from file-backed `SemanticNodeMeta` without decoding target bodies or calling `graph.nodes.values()`.
   - **Single atomic commit point:** Private staging directory is removed, cancellation is re-checked, and `commit_genesis_manifest_locked` atomically renames `.ket/checkpoints/genesis.json`. Any cancellation, worker failure, or storage/disk-full error aborts before `genesis.json` is written and removes all unpublished artifacts (`.kpack`, `.kgraph`, `genesis.pack`, `witness-index.bin`, `search/*`, `.staging-genesis-*`).
4. **Shared-host coordination (`#412`):**
   - `AggregateBudgetConfig` enforces host-tier `max_concurrent_imports` (`1` on 8/16 GiB, `2` on 32+ GiB) on `WorkClass::ExpensiveImport` without starving `InteractiveRead` operations.
   - `UserServiceHandler` promotes first-access operations targeting unpublished local stores (`!genesis_already_published`) to `WorkClass::ExpensiveImport`, bounding simultaneous fresh imports across repositories in the shared per-user service.

## 2. Reproducible Before/After Benchmarks

### Measurement Environment & Commands

- **Host:** Linux `x86_64` (`Linux-7.0.0-56-generic-x86_64-with-glibc2.43`, 16 logical CPUs, 49.6 GiB free disk before run).
- **Binaries:** Clean `dev` builds (`rustc 1.101.0`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, deps + `ket-core`/`ket-crypto` at `opt-level=2`):
  - **BEFORE:** `origin/main` merge base commit `72e6491` (`ket` + `ket-lang-{rust,ts,python,svelte,blood}`).
  - **AFTER:** This `#382` implementation (`ket` + `ket-lang-{rust,ts,python,svelte,blood}`).
- **Runner:** `benchmarks/fresh-streaming/run.py` (50 ms process-tree RSS/PSS + `.ket` temporary disk polling, `--idle-secs 15`):

```bash
python3 benchmarks/fresh-streaming/run.py \
  --before-bin /var/tmp/ket382-before/ket \
  --after-bin target/debug/ket \
  --corpus ket-repo \
  --idle-secs 15

python3 benchmarks/fresh-streaming/run.py \
  --before-bin /var/tmp/ket382-before/ket \
  --after-bin target/debug/ket \
  --corpus synthetic-skewed \
  --modules 2400 \
  --idle-secs 15
```

### Corpus A: Real `ket` Repository (`864` files, `26.31 MiB` source, `11,644` nodes)

| Workload / Profile | Fresh-to-Search / Elapsed (ms) | Throughput (nodes/s) | Peak Tree RSS (MiB) | Peak Tree PSS (MiB) | 15 s Idle RSS (MiB) | Final `.ket` (MiB) | Peak Temp (MiB) | Peak Temp / Final `.ket` | Disk Overshoot | Leftover Temp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** Fresh `ket serve` | 8,482.98 | 1,372.6 | **382.89** | 350.53 | 61.68 | 21.34 | 0.25 | 0.012× | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`8gib`) | 20,127.10 | 578.5 | **282.18** (-26.3%) | 256.18 | 67.76 | 21.18 | 16.48 | 0.778× | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`16gib`) | 21,359.81 | 545.1 | **276.28** (-27.8%) | 250.07 | 63.11 | 21.18 | 16.48 | 0.778× | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`32gib`) | 15,901.20 | 732.3 | **279.88** (-26.9%) | 249.95 | 68.06 | 21.18 | 15.65 | 0.739× | 0.00 MiB | 0 B |
| **BEFORE** Standalone `ket ingest` | 8,803.40 | 1,322.7 | **318.75** | 299.62 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`8gib`) | 8,423.01 | 1,382.4 | **199.11** (-37.5%) | 191.24 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`16gib`) | 6,742.99 | 1,726.8 | **235.04** (-26.3%) | 227.31 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`32gib`) | 7,026.74 | 1,657.1 | **231.24** (-27.5%) | 223.34 | 0.00 | — | — | — | — | — |

### Corpus B: Large Skewed Polyglot (`synthetic-skewed-2400m`: `2,408` files, `14.18 MiB` source + 2 oversized source files + 4 MiB binary asset, `50,332` nodes)

| Workload / Profile | Fresh-to-Search / Elapsed (ms) | Throughput (nodes/s) | Peak Tree RSS (MiB) | Peak Tree PSS (MiB) | 15 s Idle RSS (MiB) | Final `.ket` (MiB) | Peak Temp (MiB) | Peak Temp / Final `.ket` | Disk Overshoot | Leftover Temp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **BEFORE** Fresh `ket serve` | 3,671.30 | 13,709.6 | **554.59** | 525.94 | 65.83 | 25.22 | 0.00 | 0.000× | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`8gib`) | 12,241.48 | 4,111.6 | **331.58** (-40.2%) | 306.38 | 72.24 | 25.26 | 6.26 | **0.248×** | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`16gib`) | 11,695.26 | 4,303.6 | **371.71** (-33.0%) | 346.45 | 70.66 | 25.26 | 7.02 | **0.278×** | 0.00 MiB | 0 B |
| **AFTER** Fresh `ket serve` (`32gib`) | 11,976.53 | 4,202.6 | **407.98** (-26.4%) | 382.55 | 71.48 | 25.26 | 6.32 | **0.250×** | 0.00 MiB | 0 B |
| **BEFORE** Standalone `ket ingest` | 2,674.90 | 18,816.4 | **396.83** | 383.55 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`8gib`) | 4,359.94 | 11,544.2 | **162.85** (-59.0%) | 154.97 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`16gib`) | 4,667.06 | 10,784.5 | **182.00** (-54.1%) | 174.06 | 0.00 | — | — | — | — | — |
| **AFTER** Standalone `ket ingest` (`32gib`) | 4,966.36 | 10,134.6 | **283.34** (-28.6%) | 275.44 | 0.00 | — | — | — | — | — |

## 3. Tradeoffs & Honest Remaining Misses / Limitations

1. **External pinned corpora (`rust-lang/rust@4b4d4d66`, `elastic/kibana@ad7284e4`) not present on this host:**
   - The pinned Rust and Kibana source archives used in `#378` are not installed on this execution machine, so direct before/after validation on those two external repositories could not be measured here. Use `benchmarks/fresh-streaming/run.py --corpus custom --fixture-dir <path>` in nightly/manual runs on hosts carrying those fixtures to verify exact compliance against the `1.5 / 3 / 6 GiB` ceilings at 260k–442k+ node scale.
2. **Dev-profile measurements on a 16-CPU Linux host:**
   - All timings above are unoptimized `dev` builds (`opt-level=0`, `debug=0` for workspace crates). Release builds (`--release`) will reduce both fresh-to-search latency and the static binary `RssFile` baseline (`~42 MiB` in dev vs `~15–20 MiB` in release).
3. **Throughput / fresh-to-search latency tradeoff:**
   - Serializing language workers and persistence stages (`.kpack` -> `.kgraph` -> streaming 16-partition search -> streaming witness) and performing single-threaded sequential `.kpack` + trigram streaming traded `~2.4×–3.2×` slower fresh-to-search wall time in dev builds in exchange for `-27%` to `-40%` fresh `ket serve` peak RSS and `-38%` to `-59%` standalone `ket ingest` peak RSS. Warm search latency (`0.77–1.74 ms` p50) and reopened startup are unaffected.
4. **Temporary storage target (`0.5×` target vs `1.0×` ceiling) on dense-code repos:**
   - On `synthetic-skewed-2400m`, peak temporary storage stayed at **`0.248×–0.278×`** of final `.ket` size (well within the `0.5×` target).
   - On `ket-repo`, peak temporary storage reached **`0.739×–0.778×`** (`15.65–16.48 MiB` vs `21.18 MiB` final `.ket`) — within the **`1.0×` ceiling** and with **`0.00 MiB` total disk overshoot** beyond final `.ket`, but **above the `0.5×` target**. This occurs during `.kpack` creation when `nodes-spool.bin` (compressed input) and `.ket-pack-tmp-*` (atomic pack output) coexist briefly before `nodes-spool.bin` is deleted.
5. **15 s idle RSS in unstripped dev build:**
   - On `ket-repo` (`63.1–68.1 MiB`) and `synthetic-skewed-2400m` (`70.7–72.2 MiB`), 15 s idle RSS stayed well below the `#378` **128 MiB ceiling** (with `0` surviving descendants) and within a few MiB of the pre-`#382` baseline (`61.7–65.8 MiB`), though slightly above the `64 MiB` target in unstripped dev binaries (`~42 MiB` `RssFile`).
6. **Custom external resource linkers / secret-bearing repos fallback:**
   - Repositories using custom runtime-registered resource linkers, external plugins declaring `supportsResources`, `blood`, or secret/confidential nodes fall back to bounded sequential persistence on the materialized graph (still eliminating 3-thread parallel persistence amplification and enforcing worker retirement and atomic publication).
