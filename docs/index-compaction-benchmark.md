# Derived Index Compaction Study & Benchmark (`#383`)

This document describes Ket's derived index compaction across `.ket/graph/*.kgraph` (v4), `.ket/search/seg-*.v5.bin` (v5), and `.ket/witness-index.bin` (v4), preserving authoritative signed history, canonical node IDs, Merkle roots, verification semantics, and historical checkout without discarding required evidence. It reports component-level byte inventories, before/after measurements on pinned `rust-lang/rust` and `elastic/kibana` corpora, rebuild/reopen/read latency tradeoffs, authoritative vs packed Git gaps, and honest remaining target misses.

## 1. Separation of Authoritative History vs Derived Indexes

Ket strictly separates portable, signed authoritative history from rebuildable derived indexes (enforced by [portability.rs](../crates/ket-workspace/src/workspace/maintenance/portability.rs) and `ket fsck`):

- **Authoritative (never modified or pruned by `#383`):** `.ket/objects/` (`.kpack` object packs, `.kcpack` binary asset chunk packs, loose objects), `.ket/checkpoints/` (signed checkpoint snapshots), `.ket/log.jsonl` / `.ket/log.klog`, `.ket/config.json`, `.ket/keyring.json`, `.ket/log-tip.json`.
- **Derived & independently rebuildable (compacted by `#383`):**
  1. `.ket/graph/<pack_id>.kgraph` — bumped from schema `v3` to `v4`.
  2. `.ket/search/seg-<hash>.v5.bin` (`index.v1.bin` manifest) — bumped from `v4` (`KETSSEG4`, `#380`) to `v5` (`KETSSEG5`).
  3. `.ket/witness-index.bin` — bumped from `v3` to `v4`.

Deleting all three derived locations leaves authoritative bytes untouched; reopening or running `ket fsck --repair` reconstructs identical canonical IDs, Merkle root, search results, witness context, and historical checkouts (`open_human_lens`) from authoritative state.

## 2. Empirical Inventory & Per-Component Format Changes

### 2.1 `.ket/graph/*.kgraph` (v3 -> v4)

Baseline v3 inventory revealed that `merkle_shards` (`52.8%` Rust / `43.8%` Kibana) and `node_meta` (`34.9%` Rust / `39.3%` Kibana) accounted for `83–88%` of `.kgraph` bytes, while secondary inverted blocks repeated full `~80–120 B` `NodeId` strings across `module_blocks`, `file_blocks`, `name_blocks`, and `rev_edge_blocks`.

v4 (`KETGRPH1`, version `4`) introduces:
- **Per-kpack-block SHA-256 instead of per-node 48 B SHA-384:** Stores `comp_sha256: [u8; 32]` once per `.kpack` compressed block in the `.kgraph` header and drops the 48 B `loc.sha384` field from every `NodeLocEntry`, verifying every `.kpack` block on read before decompression (`-12.5 MB` raw on Rust, `-21.2 MB` raw on Kibana).
- **Front-coded `node_id_blocks` (`4,096` IDs/block, zstd level 3) + compact `u32 node_idx` postings:** Secondary blocks (`module_blocks`, `file_blocks`, `name_blocks`, `rev_edge_blocks`) store front-coded keys with delta-varint `u32 node_idx` postings instead of raw `NodeId` strings, resolved lazily via `index_cache` (`GraphIndexCacheKey::NodeIdBlock`). `all_modules` and `all_files` are front-coded at zstd level 3.
- **Compact `merkle_shards` (`-40.80 MB` Rust / `-73.86 MB` Kibana):** Stores only `(node_idx: delta-varint, value_digest: [u8; 64])` per leaf instead of duplicating `key` string + `key_hash` (64 B) + `leaf_hash` (64 B). On shard load, `key` is resolved from `node_id_blocks`, `key_hash` is recomputed and verified (`key_hash[0] == byte_idx`), and `leaf_hash` is recomputed from `(key_hash, value_digest)`.
- **Compact self-contained `node_meta` blocks (`128 KiB` target / `256` entries, zstd level 3):** Front-coded `id`s plus block-local front-coded dictionaries for `modules`, `file_paths`, `langs`, shared `ref_ids` (deduplicating `edges`, `signature_spans`, and `body_refs`, which empirically overlapped `100.0%` with `edges`), `ext_strs`, and deduplicated `ext_lists` (external imports represented `46.3%` of raw `node_meta` bytes on Rust).
- **Evaluated and rejected:** Training shared 64 KiB zstd dictionaries across `.kgraph` secondary blocks saved `< 1.3 MB` because 64 KiB zstd frames already capture local repetition, while adding dictionary management complexity. Structural deduplication delivered `> 60x` larger savings.

### 2.2 `.ket/search/seg-*.v5.bin` (v4 -> v5)

Preserves all `#380` partitioned file/module directory blocks and overflow posting sections (`BucketStorage::Partitioned`), adding:
- **Front-coded `doc_blocks` (zstd level 3):** Block-local front-coded `(module_idx, module_raw)` table, front-coded `node_id` and `name`, packed 1-byte header (`flags & 0x3f` + `module_changed` + `file_changed`), varint `kind_bits` and `scope_idx`.
- **Delta-varint `trigram_blocks` headers (zstd level 1):** Replaces 21-byte fixed `TrigramEntry` structs with delta-varint `trigram`, varint `(doc_count << 1) | is_bitset`, varint `byte_len`, and implicit cumulative offsets.
- **Evaluated and retained:** Delta-varint + zstd level 1 on Kibana's `168.0M` trigram postings already achieves `4.08 bits/posting`, matching Binary Interpolative Coding (`4.07 bits/posting`) and outperforming BP64 (`6.15`), BP16 (`5.18`), and Golomb-Rice (`5.41`) due to cross-trigram LZ77 matches.

### 2.3 `.ket/witness-index.bin` (v3 -> v4)

- **Eliminates duplicate `hot_v2` (`-17.06 MB` Kibana / `-1.05 MB` Rust):** Replaces the monolithic `hot_v2` blob with a shared front-coded `intern_table` (cached lazily under `WitnessBlockKey::InternTable`) plus compact `sources_meta`, reconstructing in-memory `WitnessIndex` losslessly from `intern_table + sources_meta + suite_blocks + suite_target_blocks`.
- **Compact `suite_target_blocks` (`256` suites/block, zstd level 3):** Replaces raw `unbound_idents` strings with delta-varint IDs referencing `intern_table` and front-codes `direct_targets` (`22.27 -> 11.90 MB` on Kibana).
- **Compact `suite_blocks`, `direct_blocks`, `ident_blocks`, and `edit_v4`:** Front-coded keys, 3-way suite description tags omitting `./path` and `:selector` repeats, 1-byte `lang_mask`, and deduplicated front-coded string dictionary in `edit_v4` (`5.66 -> 2.70 MB` on Kibana).

### 2.4 Versioning, Safe Migration, Corruption & Interruption

- **Read-only backward compatibility:** `.kgraph` v3, search `v1`–`v4`, and witness `v2`–`v3` continue to open read-only without rewriting files on open; rebuilds and edits emit `.kgraph` v4, search v5, and witness v4.
- **Fail-closed validation:** Unknown future schema versions, truncated files, header/section SHA-512/SHA-256 mismatches, tampered `.kpack` blocks (caught by v4 per-block SHA-256), and symlinks are rejected cleanly.
- **Interrupted writes:** Atomic temp-file-and-rename publication (`.ket-kgraph-tmp-*`, `.ket-sseg-tmp-*`, `.tmp*`) prevents partial published state; stale temp artifacts are detected by `ket fsck` and pruned by `ket fsck --repair`.

## 3. Host, Corpora & Reproducible Method

- **Host:** Linux `7.0.0-56-generic` x86_64 (`AMD Ryzen 7 8845HS`, 16 CPUs, 58 GiB RAM, glibc `2.43`, Rust `1.101.0`, Python `3.14.4`).
  - *Reference-host caveat:* Locked v1 budgets in [benchmarks/resources/v1.json](../benchmarks/resources/v1.json) are calibrated on an Apple M4 Max (64 GiB macOS) host; timings below are same-host before/after Linux x86_64 measurements, while on-disk byte counts are platform-independent.
- **Binaries:** Pinned release builds (`KET_BUNDLED_LANGUAGE_DIGESTS`):
  - **Before:** `origin/main` (`3213800`, post-`#380` search v4, `.kgraph` v3, witness v3).
  - **After:** branch `t3/383-compact-derived-indexes-and-preserve` (`.kgraph` v4, search v5, witness v4).
- **Corpora:** Disposable workspaces initialized from pinned `rust-lang/rust` (`260,548` nodes) and `elastic/kibana` (`442,527` nodes) archives (`benchmarks/resources/v1.json`), sharing identical authoritative `.ket/objects/` and `.ket/checkpoints/` across before/after.
- **Runner:** [benchmarks/index-compaction/run.py](../benchmarks/index-compaction/run.py) (`--samples 100`), verifying `0` result parity mismatches across all search and contextual read probes.

## 4. Before vs After Component-Level Results

### 4.1 Total, Authoritative & Derived Bytes (Logical and Allocated)

| Corpus | Metric | Before (Logical / Alloc) | After (Logical / Alloc) | Delta | Locked v1 Target / Ceiling | Status |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `rust-lang/rust` (`260,548` nodes) | **Total `.ket/`** | `273.87 / 273.92 MB` | **`199.18 / 199.22 MB`** | **`-74.69 MB (-27.3%)`** | `200 / 225 MB` | **Meets target** |
| `rust-lang/rust` | **Derived total** | `150.13 / 150.15 MB` | **`75.44 / 75.46 MB`** | **`-74.69 MB (-49.8%)`** | — | — |
| `rust-lang/rust` | **Derived B/node** | `576.2 / 576.3 B/node` | **`289.5 / 289.6 B/node`** | **`-286.7 B/node`** | `400 / 600 B/node` | **Meets target** |
| `rust-lang/rust` | `.ket/graph/` (v3 -> v4) | `109.74 MB` | **`39.92 MB`** | `-69.82 MB (-63.6%)` | — | — |
| `rust-lang/rust` | `.ket/search/` (v4 -> v5) | `37.09 MB` | **`33.67 MB`** | `-3.42 MB (-9.2%)` | — | — |
| `rust-lang/rust` | `witness-index.bin` (v3 -> v4) | `3.30 MB` | **`1.85 MB`** | `-1.45 MB (-43.9%)` | — | — |
| `rust-lang/rust` | Authoritative `.ket/` | `123.74 / 123.77 MB` | `123.74 / 123.77 MB` | `0.00 MB (unchanged)` | — | Preserved |
| `elastic/kibana` (`442,527` nodes) | **Total `.ket/`** | `1,059.00 / 1,059.11 MB` | **`884.70 / 884.81 MB`** | **`-174.30 MB (-16.5%)`** | `850 / 950 MB` | **Under ceiling** (`+34.7 MB` over target) |
| `elastic/kibana` | **Derived total** | `390.56 / 390.59 MB` | **`216.27 / 216.29 MB`** | **`-174.29 MB (-44.6%)`** | — | — |
| `elastic/kibana` | **Derived B/node** | `882.6 / 882.6 B/node` | **`488.7 / 488.8 B/node`** | **`-393.9 B/node`** | `400 / 600 B/node` | **Under ceiling** (`+88.7 B/node` over target) |
| `elastic/kibana` | `.ket/graph/` (v3 -> v4) | `234.67 MB` | **`95.54 MB`** | `-139.13 MB (-59.3%)` | — | — |
| `elastic/kibana` | `.ket/search/` (v4 -> v5) | `100.09 MB` | **`94.46 MB`** | `-5.63 MB (-5.6%)` | — | — |
| `elastic/kibana` | `witness-index.bin` (v3 -> v4) | `55.80 MB` | **`26.27 MB`** | `-29.53 MB (-52.9%)` | — | — |
| `elastic/kibana` | Authoritative `.ket/` | `668.44 / 668.52 MB` | `668.44 / 668.52 MB` | `0.00 MB (unchanged)` | — | Preserved |

### 4.2 Sub-Section Breakdown (Compressed Bytes on Disk)

| Component / Section | Rust Before -> After (Delta) | Kibana Before -> After (Delta) |
| --- | ---: | ---: |
| `.kgraph` `merkle_shards` | `57.89 -> 17.10 MB (-40.80)` | `102.89 -> 29.04 MB (-73.86)` |
| `.kgraph` `node_meta` | `38.29 -> 16.44 MB (-21.85)` | `92.30 -> 49.28 MB (-43.02)` |
| `.kgraph` `name_blocks` | `4.40 -> 1.52 MB (-2.88)` | `11.98 -> 3.81 MB (-8.17)` |
| `.kgraph` `file_blocks` + `all_files` | `3.57 -> 1.16 MB (-2.41)` | `8.54 -> 2.55 MB (-5.99)` |
| `.kgraph` `module_blocks` + `all_modules` | `2.97 -> 0.84 MB (-2.13)` | `7.12 -> 1.75 MB (-5.37)` |
| `.kgraph` `rev_edge_blocks` | `2.07 -> 0.96 MB (-1.10)` | `10.21 -> 4.54 MB (-5.67)` |
| `.kgraph` `node_id_blocks` (new shared dictionary) | `0.00 -> 1.70 MB (+1.70)` | `0.00 -> 4.02 MB (+4.02)` |
| `.kgraph` `preamble_and_header` | `0.55 -> 0.21 MB (-0.34)` | `1.63 -> 0.55 MB (-1.09)` |
| `search` `doc_blocks` | `5.59 -> 3.33 MB (-2.27)` | `11.93 -> 7.90 MB (-4.03)` |
| `search` `trigram_blocks` | `30.20 -> 29.06 MB (-1.14)` | `85.08 -> 83.54 MB (-1.54)` |
| `search` `file_blocks` + `module_blocks` + `header` | `1.29 -> 1.28 MB (-0.02)` | `3.08 -> 3.02 MB (-0.06)` |
| `witness` `hot_v2` -> `intern_table` + `sources_meta` | `1.05 -> 0.25 MB (-0.80)` | `17.06 -> 2.53 MB (-14.53)` |
| `witness` `suite_target_blocks` | `0.91 -> 0.56 MB (-0.35)` | `22.27 -> 11.90 MB (-10.37)` |
| `witness` `edit_section` | `0.13 -> 0.10 MB (-0.03)` | `5.66 -> 2.70 MB (-2.96)` |
| `witness` `suite_blocks` + `direct_blocks` + `ident_blocks` + `hdr` | `1.21 -> 0.93 MB (-0.28)` | `10.81 -> 9.13 MB (-1.68)` |

### 4.3 Authoritative Bytes vs Matching Single-Snapshot Packed Git

Measured on disposable single-commit repacked Git repositories (`git init && git config gc.auto 0 && git add -A && git commit --no-gpg-sign && git repack -adq`) built from the exact same pinned archives (alongside the M4 Max reference numbers from `benchmarks/resources/BASELINE.md`):

| Corpus | Ket Authoritative (`objects` + `checkpoints`) | Packed Git `.git` (Same Host / Ref) | Authoritative Gap | Ket Total (After `#383`) |
| --- | ---: | ---: | ---: | ---: |
| `rust-lang/rust` | `123.74 MB` (`94.51` + `29.23`) | `63.46 MB` (`65.7 MB` ref) | `+60.28 MB (1.95x)` | `199.18 MB` |
| `elastic/kibana` | `668.44 MB` (`616.25` + `52.18`) | `556.50 MB` (`560.7 MB` ref) | `+111.94 MB (1.20x)` | `884.70 MB` |

**Why authoritative Ket exceeds packed Git:** Packed Git stores only raw file blobs and trees (`SHA-1`/`SHA-256`) with no AST structure, symbol graph, or post-quantum signatures. Authoritative Ket stores structured `SemanticNode` objects (full signatures, typed dependency edges, spans, external imports, canonical IDs, and content-addressed `.kcpack` asset chunks) plus signed `ML-DSA-87` checkpoint manifests (`29.23 MB` Rust / `52.18 MB` Kibana) and audit logs. `#383` preserves all authoritative data verbatim without discarding evidence or moving required data outside `.ket/`.

### 4.4 Independent Rebuild, Reopen, Peak Memory & Random-Access Reads (`100` Samples)

| Corpus | Measurement | Before | After | Delta |
| --- | --- | ---: | ---: | ---: |
| `rust-lang/rust` | Independent rebuild (graph+search / witness / total) | `7.82s / 1.03s / 8.85s` | **`6.67s / 1.33s / 8.00s`** | **`-9.6%` faster** |
| `rust-lang/rust` | Rebuild peak RSS | `2,452.3 MiB` | **`2,082.7 MiB`** | **`-369.6 MiB (-15.1%)`** |
| `rust-lang/rust` | Reopen latency / steady peak RSS | `128.8 ms / 41.7 MiB` | **`121.9 ms / 43.4 MiB`** | `-6.9 ms / +1.6 MiB` |
| `rust-lang/rust` | In-memory `graphBackingDirectoryBytes` | `808.6 KB` | **`277.0 KB`** | **`-65.7%`** |
| `rust-lang/rust` | `search_unfiltered` (cold / warm p50 / p95) | `0.56 / 0.29 / 0.36 ms` | `0.77 / 0.29 / 0.35 ms` | Parity |
| `rust-lang/rust` | `search_file` (cold / warm p50 / p95) | `1.58 / 0.24 / 0.28 ms` | `2.04 / 0.22 / 0.24 ms` | `-8%` warm p50 |
| `rust-lang/rust` | `search_module` (cold / warm p50 / p95) | `0.44 / 0.24 / 0.27 ms` | `0.40 / 0.25 / 0.31 ms` | Parity |
| `rust-lang/rust` | `read_plain` (cold / warm p50 / p95) | `0.97 / 0.23 / 0.24 ms` | `1.57 / 0.21 / 0.26 ms` | `+0.60 ms` cold / `-9%` warm |
| `rust-lang/rust` | `read_context` (cold / warm p50 / p95) | `6.98 / 0.29 / 0.43 ms` | **`3.62 / 0.23 / 0.27 ms`** | **`1.9x` faster cold** |
| `rust-lang/rust` | `read_asset_context` (cold / warm p50 / p95) | `0.56 / 0.24 / 0.33 ms` | `1.09 / 0.19 / 0.26 ms` | `+0.53 ms` cold / `-21%` warm |
| `elastic/kibana` | Independent rebuild (graph+search / witness / total) | `20.87s / 4.15s / 25.02s` | **`19.11s / 3.67s / 22.77s`** | **`-9.0%` faster** |
| `elastic/kibana` | Rebuild peak RSS | `6,577.9 MiB` | **`5,054.8 MiB`** | **`-1,523.0 MiB (-23.2%)`** |
| `elastic/kibana` | Reopen latency / steady peak RSS | `345.6 ms / 47.6 MiB` | **`341.6 ms / 48.7 MiB`** | `-4.0 ms / +1.2 MiB` |
| `elastic/kibana` | In-memory `graphBackingDirectoryBytes` | `2,695.6 KB` | **`673.0 KB`** | **`-75.0%`** |
| `elastic/kibana` | `search_unfiltered` (cold / warm p50 / p95) | `0.93 / 0.27 / 0.37 ms` | `0.87 / 0.28 / 0.35 ms` | Parity |
| `elastic/kibana` | `search_file` (cold / warm p50 / p95) | `1.43 / 0.23 / 0.29 ms` | `2.56 / 0.23 / 0.29 ms` | `+1.13 ms` cold / parity warm |
| `elastic/kibana` | `search_module` (cold / warm p50 / p95) | `0.34 / 0.19 / 0.26 ms` | `0.32 / 0.24 / 0.26 ms` | Parity |
| `elastic/kibana` | `read_plain` (cold / warm p50 / p95) | `0.47 / 0.23 / 0.29 ms` | `1.41 / 0.22 / 0.28 ms` | `+0.94 ms` cold / parity warm |
| `elastic/kibana` | `read_context` (cold / warm p50 / p95) | `73.37 / 0.27 / 0.42 ms` | **`36.95 / 0.26 / 0.28 ms`** | **`2.0x` faster cold** |
| `elastic/kibana` | `read_asset_context` (cold / warm p50 / p95) | `1.03 / 0.24 / 0.33 ms` | `2.14 / 0.26 / 0.34 ms` | `+1.11 ms` cold / parity warm |

Result parity across all `12` probes (`6` Rust, `6` Kibana): **`0` mismatches**.

## 5. Honest Remaining Misses & Tradeoffs

### Remaining Target Misses (Both Corpora Clear Every Ceiling)

- **`elastic/kibana` derived B/node (`488.7 B/node`) clears the `600 B/node` ceiling by `111.3 B/node`, but exceeds the `400 B/node` target by `88.7 B/node` (`39.2 MB`).**
  - **Root cause:** Full-corpus 3-gram search postings alone occupy `83.54 MB` (`188.8 B/node`, `168.0M` postings at `4.08 bits/posting`, matching Binary Interpolative Coding's entropy bound), and `.kgraph` `merkle_shards` store `64 B` SHA-512 `value_digest` per node (`29.04 MB` = `65.6 B/node`) for zero-`.kpack`-read incremental Merkle updates. Together, those two near-entropy-limit components already consume `254.4 B/node` (`112.58 MB`).
- **`elastic/kibana` initial `.ket/` total (`884.70 MB`) clears the `950 MB` ceiling by `65.30 MB`, but exceeds the `850 MB` target by `34.70 MB`.**
  - **Root cause:** Authoritative `.ket/objects/` (`616.25 MB`) + `.ket/checkpoints/` (`52.18 MB`) = `668.44 MB` is fixed by signed history (`#383` leaves authoritative bytes unchanged), leaving only `181.56 MB` (`410.3 B/node`) for all derived indexes combined to hit `850 MB`.
- **Reference-host confirmation:** Same-host Linux x86_64 timings are reported above; M4 Max (`benchmarks/resources/README.md`) latency confirmation remains a separate manual/nightly run.

### Random-Access & Memory Tradeoffs

- **Cold single-node/single-block decode (`+0.5–1.1 ms` cold, `0 ms` warm):** Larger `128 KiB` `node_meta` blocks and front-coded `doc_blocks` add `0.5–1.1 ms` on a cold cache miss (`read_plain`, `search_file`, `read_asset_context`) while cutting cold contextual `read_context` nearly in half (`73.4 -> 37.0 ms` Kibana, `7.0 -> 3.6 ms` Rust) because the compact witness index + `node_meta` blocks transfer far fewer compressed bytes. Warm p50/p95 remains `0.19–0.35 ms` across every probe.
- **Extra `node_id_blocks` resolution on cold secondary lookups:** Secondary `.kgraph` lookups (`module_blocks`, `file_blocks`, `name_blocks`, `rev_edge_blocks`) and `merkle_shards` resolve `u32 node_idx` through cached `4,096`-ID `node_id_blocks`, trading a small cached block lookup for `-65.7%` to `-75.0%` smaller in-memory `graphBackingDirectoryBytes` and `-59%` to `-64%` smaller `.kgraph` files.

## 6. PR CI vs Manual / Nightly Separation

- **PR CI (fast, deterministic, no wall-clock thresholds):**
  - `cargo test --locked -p ket-core --test lint_no_comments`
  - `cargo test --locked -p ket-lang --lib suites::index`
  - `cargo test --locked -p ket-workspace --lib graph_store`
  - `cargo test --locked -p ket-workspace --lib search_index`
  - `cargo test --locked -p ket-daemon --test derived_index_compaction`
  - `cargo test --locked -p ket-daemon --test file_backed_storage_invariants`
  - `cargo test --locked -p ket-daemon --test compact_storage_invariants`
  - `cargo test --locked -p ket-daemon --test witness_index_persistence`
  - `cargo test --locked -p ket-daemon --test search_partition_bounds`
  - `cargo test --locked -p ket-cli --test portable_recovery`
  - `python3 -B -m unittest discover -s benchmarks/index-compaction`
- **Manual / nightly only:** `benchmarks/index-compaction/run.py` on disposable copies of pinned `rust-lang/rust` and `elastic/kibana` workspaces.
