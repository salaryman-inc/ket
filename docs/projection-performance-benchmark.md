# Targeted Rust & TypeScript Projection Performance Guard

This benchmark guards single-module and cross-file incremental projection latency, byte parity, untouched-module preservation, and lossless restoration for `ket-lang-rust` and `ket-lang-ts` across multiple graph sizes (issue [#334](https://github.com/salaryman-inc/ket/issues/334), building on incremental projection from [#322](https://github.com/salaryman-inc/ket/issues/322)).

Raw release-mode multi-size benchmark data is archived in:

- [`benchmarks/projection/results/sample-release-projection.json`](../benchmarks/projection/results/sample-release-projection.json)

## 1. Pinned Environment & Reproducible Commands

### Measured environment

| Field | Value |
| --- | --- |
| Ket version | `0.2.0` |
| Base commit | `d5db41b4f07a` |
| Build profile | `release` (`debug_assertions = false`, `opt-level = 3`, `lto = "thin"`) |
| Compiler | `rustc 1.101.0 (4fe83d837 2026-12-22) (Homebrew)` |
| Platform | `macos-aarch64` (Apple M4 Max, 64 GiB RAM, 16 CPUs) |
| Pinned workers | `ket-lang-rust` and `ket-lang-ts` verified via `KET_BUNDLED_LANGUAGE_DIGESTS` (`SHA-512`) |
| Reference snapshots | `rust-lang/rust@4b4d4d6630cb999974c5479934ccf4a291f4831f` (`rs0..rs2`, 398–400 files each) and `elastic/kibana@ad7284e42fe7346053520a8269a0c30cc9cfdb9b` (`ts0..ts2`, 400 files each) |
| Synthetic ladder | `40`, `120`, `400` modules per language (`2,276`, `7,207`, `24,475` nodes), `5` samples per case (`15` add/remove trials per tier across small/medium/large files) |

### Building pinned release workers and running nightly / manual benchmarks

```sh
# 1. Build standalone release Rust and TypeScript workers
CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-lang-rust -p ket-lang-ts

# 2. Pin worker SHA-512 digests into the release ket CLI
export KET_BUNDLED_LANGUAGE_DIGESTS="rust=$(shasum -a 512 target/release/ket-lang-rust | awk '{print $1}') ts=$(shasum -a 512 target/release/ket-lang-ts | awk '{print $1}')"
CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli

# 3. Run the reproducible multi-size synthetic benchmark with relative regression checks
target/release/ket bench --suite projection --samples 5 \
  --out target/projection-bench --check-regressions
node benchmarks/projection/verify.mjs target/projection-bench/bench.json \
  --require-release-pinned

# 4. Optional: compare normalized ratios against a saved baseline report
target/release/ket bench --suite projection --samples 5 \
  --baseline benchmarks/projection/results/sample-release-projection.json \
  --out target/projection-bench --check-regressions

# 5. Optional: replay read-only real-world corpora (never modifies input directories)
target/release/ket bench --suite projection \
  --corpus rs=/path/to/rs0,rs=/path/to/rs1,rs=/path/to/rs2,ts=/path/to/ts0,ts=/path/to/ts1,ts=/path/to/ts2 \
  --samples 1 --out target/projection-corpus --check-regressions
```

### Fast deterministic PR CI checks (no expensive runs)

Expensive multi-size and 400-file release runs execute only in `.github/workflows/nightly.yml` (`schedule` / `workflow_dispatch`) or manually. PR CI runs only deterministic correctness and regression-detector unit tests:

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-lang --test projection_guard_invariants
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test bench_projection
node --test benchmarks/projection/suite.test.mjs
```

## 2. Reference 400-File Corpora (`1ba5600` Baseline vs `d5db41b` + Fix)

Replaying the exact 18-addition protocol (3 file-size buckets `[1, len/2, len-2]` across `rs0..rs2` and `ts0..ts2`, read-only) on Apple M4 Max with pinned release workers:

| Language & Corpus | Build | Bind p50 | Patch p50 | Targeted p50 | Targeted p95 / Max | Full p50 | Speedup | Remove Patch p50 | Remove Targeted p50 | Parity / Untouched / Restore |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Rust (`rs0+rs1+rs2`, 9 trials) | `1ba5600` baseline | 135.0 µs | 15.0 µs | **0.271 ms** | — / 1.570 ms | 112.87 ms | 416.5× | — | — | 9/9 exact, 0 untouched |
| Rust (`rs0+rs1+rs2`, 9 trials) | `d5db41b` + fix | 143.0 µs | 18.2 µs | **0.289 ms** | 1.666 / 1.666 ms | 112.05 ms | **387.4×** | 14.1 µs | **0.293 ms** (383.1×) | 0 / 0 / 0 failures |
| TypeScript (`ts0+ts1+ts2`, 9 trials) | `1ba5600` baseline | 126.0 µs | 13.0 µs | **0.175 ms** | — / 2.212 ms | 146.25 ms | 835.7× | — | — | 9/9 exact, 0 untouched |
| TypeScript (`ts0+ts1+ts2`, 9 trials) | `d5db41b` + fix | 131.2 µs | 15.5 µs | **0.167 ms** | 2.196 / 2.196 ms | 145.02 ms | **869.0×** | 13.8 µs | **0.165 ms** (875.6×) | 0 / 0 / 0 failures |

Per-sample breakdown on `d5db41b` + fix:

| Sample | Modules | Nodes | Bind p50 | Patch p50 | Targeted p50 | Targeted Max | Full p50 | Speedup | Remove Patch p50 | Remove Targeted p50 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rs0` | 400 | 3,614 | 155.9 µs | 21.4 µs | 140.5 µs | 1,665.9 µs | 118.34 ms | 842.3× | 14.2 µs | 145.9 µs |
| `rs1` | 400 | 3,467 | 143.0 µs | 18.2 µs | 297.7 µs | 954.7 µs | 109.86 ms | 369.0× | 13.8 µs | 295.9 µs |
| `rs2` | 398 | 3,554 | 128.1 µs | 16.1 µs | 289.2 µs | 621.5 µs | 112.05 ms | 387.4× | 14.1 µs | 293.0 µs |
| `ts0` | 400 | 3,920 | 124.5 µs | 18.3 µs | 411.4 µs | 440.9 µs | 146.73 ms | 356.7× | 14.1 µs | 436.3 µs |
| `ts1` | 400 | 4,141 | 263.3 µs | 15.5 µs | 139.3 µs | 334.7 µs | 145.02 ms | 1,040.8× | 14.8 µs | 141.8 µs |
| `ts2` | 400 | 3,955 | 123.4 µs | 14.1 µs | 166.9 µs | 2,195.8 µs | 141.33 ms | 846.9× | 12.1 µs | 165.1 µs |

Targeted projection performance from `1ba5600` is fully preserved on `d5db41b` (`0.258%` of full for Rust vs `0.240%` at `1ba5600`; `0.115%` of full for TypeScript vs `0.120%` at `1ba5600`), with zero byte-parity, untouched-module, or restoration failures.

## 3. Demonstrated Regression Diagnosed & Fixed (`RemoveNode` Above 4,096 Nodes)

Initial release measurements on `d5db41b` revealed a sharp `71×–250×` regression in `apply_patch_set` for `GraphOp::RemoveNode` on graphs with `>= 4,096` nodes (`PARALLEL_GRAPH_BUILD_THRESHOLD` introduced by lazy secondary index construction in [#331](https://github.com/salaryman-inc/ket/issues/331)):

- **Root cause:** `apply_operations` in `crates/ket-core/src/algebra.rs` cloned `base` into `graph` *before* checking `has_remove`. During `graph.remove_node(id)`, `unindex_node` called `LazyIndex::is_uninit_and_detach()`, detaching `graph.reverse_edges` from `base.reverse_edges`. Then dangling-reference checking called `graph.incoming_referrers(deleted_id)`, triggering a full parallel `O(N)` rebuild of `reverse_edges` on the temporary `graph` clone while leaving `base.reverse_edges` uninitialized for every subsequent removal against `base`.
- **Fix:** Warm `base.warm_reverse_edges()` before `base.clone()` *only* when `has_remove` is true (preserving #331's lazy-reopen fast path for all non-removal operations and leaving persistence untouched), and warm steady-state graph indexes once after `ingest` in the projection benchmark harness.

| Workload | Nodes | Before Fix (`RemoveNode` patch p50) | After Fix (`RemoveNode` patch p50) | Improvement |
| --- | ---: | ---: | ---: | ---: |
| `ts1` sample corpus | 4,141 | 1,129.1 µs | **14.8 µs** | **76×** |
| `synthetic-120` (Rust add/remove) | 7,207 | 1,129.6 µs | **15.0 µs** | **75×** |
| `synthetic-400` (Rust add/remove) | 24,475 | 2,984.5 µs | **17.3 µs** | **172×** |
| `synthetic-400` (TS cross-file dep remove) | 24,475 | 2,825.9 µs | **15.4 µs** | **183×** |

## 4. Multi-Size Synthetic Ladder Results (`40`, `120`, `400` Modules, Release)

Every row below passed 100% of byte-parity, untouched-module, exact-addition, and restoration checks (98/98 relative regression checks passed).

### Single-Module Addition & Removal (1 affected module, 15 trials per tier across small/medium/large files)

| Modules | Lang | Nodes | Bind p50 | Patch p50 | Targeted p50 | Targeted p95 / Max | Full p50 | Speedup | Remove Patch p50 | Remove Targeted p50 | Remove Speedup |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 40 | rust | 2,276 | 171.3 µs | 31.2 µs | **680.4 µs** | 3.015 / 3.015 ms | 35.62 ms | 52.4× | 13.2 µs | 710.2 µs | 50.0× |
| 120 | rust | 7,207 | 194.2 µs | 32.1 µs | **663.3 µs** | 3.183 / 3.183 ms | 115.08 ms | 173.5× | 15.0 µs | 685.0 µs | 168.7× |
| 400 | rust | 24,475 | 241.5 µs | 32.8 µs | **677.4 µs** | 3.348 / 3.348 ms | 396.65 ms | **585.6×** | 17.3 µs | 701.5 µs | **565.0×** |
| 40 | ts | 2,276 | 160.5 µs | 30.4 µs | **641.3 µs** | 2.795 / 2.795 ms | 32.50 ms | 50.7× | 13.5 µs | 639.4 µs | 50.9× |
| 120 | ts | 7,207 | 170.1 µs | 31.5 µs | **611.9 µs** | 2.902 / 2.902 ms | 105.91 ms | 173.1× | 14.7 µs | 635.5 µs | 166.7× |
| 400 | ts | 24,475 | 225.0 µs | 32.5 µs | **644.8 µs** | 3.272 / 3.272 ms | 366.50 ms | **568.4×** | 17.9 µs | 696.2 µs | **533.4×** |

### Representative Cross-File Changes (`5` trials per tier)

| Workload | Affected | Modules | Lang | Bind p50 | Patch p50 | Targeted p50 | Targeted p95 / Max | Full p50 | Speedup | Restore Patch p50 | Restore Targeted p50 |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cross-file symbol rename | 3 | 40 | rust | — | 11.1 µs | 220.3 µs | 311.8 µs | 35.68 ms | 162.0× | 17.5 µs | 214.5 µs |
| Cross-file symbol rename | 3 | 120 | rust | — | 10.9 µs | 235.9 µs | 324.2 µs | 115.55 ms | 489.9× | 19.1 µs | 220.6 µs |
| Cross-file symbol rename | 3 | 400 | rust | — | 13.3 µs | **251.5 µs** | 336.3 µs | 392.92 ms | **1,562.1×** | 22.2 µs | 235.4 µs |
| Cross-file symbol rename | 3 | 40 | ts | — | 9.8 µs | 190.1 µs | 287.7 µs | 32.58 ms | 171.4× | 15.5 µs | 209.0 µs |
| Cross-file symbol rename | 3 | 120 | ts | — | 9.9 µs | 195.5 µs | 262.7 µs | 106.21 ms | 543.2× | 17.3 µs | 220.0 µs |
| Cross-file symbol rename | 3 | 400 | ts | — | 12.2 µs | **189.4 µs** | 270.5 µs | 353.00 ms | **1,864.0×** | 21.8 µs | 248.4 µs |
| Cross-file dependency edit | 1 | 40 | rust | 118.2 µs | 15.5 µs | 152.8 µs | 180.6 µs | 35.73 ms | 233.9× | 12.8 µs | 155.5 µs |
| Cross-file dependency edit | 1 | 120 | rust | 124.8 µs | 16.0 µs | 172.2 µs | 180.7 µs | 115.01 ms | 667.9× | 15.4 µs | 169.4 µs |
| Cross-file dependency edit | 1 | 400 | rust | 142.2 µs | 18.5 µs | **180.2 µs** | 186.6 µs | 396.80 ms | **2,201.9×** | 17.5 µs | 184.8 µs |
| Cross-file dependency edit | 1 | 40 | ts | 87.8 µs | 15.6 µs | 136.3 µs | 144.5 µs | 32.73 ms | 240.1× | 13.5 µs | 151.9 µs |
| Cross-file dependency edit | 1 | 120 | ts | 93.3 µs | 15.8 µs | 139.8 µs | 147.9 µs | 106.55 ms | 762.0× | 14.0 µs | 166.5 µs |
| Cross-file dependency edit | 1 | 400 | ts | 103.0 µs | 17.9 µs | **157.6 µs** | 164.8 µs | 355.23 ms | **2,253.6×** | 15.4 µs | 186.0 µs |
| Cross-file symbol move | 3 | 40 | rust | — | 8.0 µs | 173.2 µs | 180.4 µs | 35.78 ms | 206.6× | 15.1 µs | 188.2 µs |
| Cross-file symbol move | 3 | 120 | rust | — | 11.5 µs | 198.9 µs | 211.7 µs | 117.56 ms | 591.0× | 18.0 µs | 224.2 µs |
| Cross-file symbol move | 3 | 400 | rust | — | 12.9 µs | **209.0 µs** | 212.2 µs | 398.23 ms | **1,905.8×** | 19.4 µs | 234.9 µs |
| Cross-file symbol move | 3 | 40 | ts | — | 9.2 µs | 160.4 µs | 175.0 µs | 32.68 ms | 203.8× | 15.1 µs | 192.3 µs |
| Cross-file symbol move | 3 | 120 | ts | — | 9.0 µs | 154.6 µs | 182.5 µs | 106.31 ms | 687.5× | 16.6 µs | 198.8 µs |
| Cross-file symbol move | 3 | 400 | ts | — | 10.8 µs | **166.2 µs** | 167.8 µs | 355.93 ms | **2,141.5×** | 19.0 µs | 228.5 µs |

## 5. Stable Relative Regression Detection

To avoid flaky wall-clock failures across heterogeneous CI runners, both `ket bench --suite projection --check-regressions` and `benchmarks/projection/verify.mjs` enforce **in-run relative invariants** and optional **baseline-relative ratio checks** rather than absolute millisecond limits:

1. **Zero-tolerance correctness:** Every trial must achieve `0` byte-parity failures (targeted == full), `0` exact-addition failures, `0` untouched-module byte diffs, and `0` restoration failures.
2. **Targeted-vs-full relative speedup (at `N >= 40`):** `targeted_pct_of_full <= clamp(12 * affected / N * 100%, 2.5%, 45%)` (and identical guard on `remove_pct_of_full`), ensuring targeted projection stays an order of magnitude faster than full projection regardless of host CPU speed.
3. **Tail bound:** `targeted_p99_pct_of_full <= min(60%, 4 * max_pct)`, preventing silent tail collapse even when median stays fast.
4. **Cross-tier scaling slope (`N_max >= 4 * N_min`):** Comparing the smallest and largest synthetic tiers (`40 -> 400`), `(targeted_pct(400) / targeted_pct(40)) <= 0.45`, and bind/patch normalized slopes `<= 0.55`. Any accidental `O(N)` scan in `project_modules`, `bind_edit`, or `apply_patch_set` pushes this ratio toward `1.0` and fails immediately.
5. **Baseline-relative comparison (`--baseline`):** Compares `targeted_pct_of_full`, `remove_pct_of_full`, `bind_pct_of_full`, and `patch_pct_of_full` against a prior JSON report, flagging material degradation (`> 2.0×` by default) above a `0.5%` noise floor.

## 6. Remaining Limitations

- **Synthetic vs real-world AST density:** The synthetic 400-file corpus matches the `~3.8 MB` byte-size distribution (`1.5–38 KB/file`) of `rs0..rs2`/`ts0..ts2`, but packs more short declarations per file (`24,475` nodes vs `~3,500–4,100` in real compiler/application files). That makes per-module targeted timings higher on the largest synthetic bucket (`~3.3 ms` for 210 functions vs `~1.7–2.2 ms` on real 38 KB files) while still verifying `O(1)` scaling across module counts. Real-world snapshots can be replayed manually via `--corpus`.
- **Cold lazy `reverse_edges` initialization on first removal:** On graphs with `>= 4,096` nodes reopened or freshly ingested without prior reverse-edge queries (#331), the very first `RemoveNode` still pays a one-time parallel `reverse_edges` index build (`~1.1 ms` at 4,141 nodes, `~2.8 ms` at 24,475 nodes); our `algebra.rs` fix ensures this cost is cached on `base` rather than repeated on every clone.
- **No external compiler invocation inside projection microbenchmarks:** `Suite::Projection` isolates `bind_edit`, `apply_patch_set`, `project_modules`, and `project` over pinned language workers; `rustc`/`tsc` verification remains covered by `span_projection.rs` and `Suite::B` / `Suite::MCP`.
- **Shared-runner noise on small sample counts:** Nightly runs execute on shared `ubuntu-latest` virtual machines with `--samples 5`; single-run timings remain investigation targets rather than hard absolute SLAs, which is why CI gates strictly on relative speedup, scaling slope, and byte-parity invariants.
- **Move restoration ordering constraint:** Exact byte-for-byte restoration after `MoveNode` back into the original module relies on moving the last declaration in the provider module and the last entry in the consumer's import list; moving a middle declaration and moving it back preserves semantics and valid formatting, though the re-inserted declaration appends at the end of the module.
