# History Storage Growth Benchmark & Compaction Study

This document accompanies issue [#346](https://github.com/salaryman-inc/ket/issues/346) ("Measure and reduce history storage growth against packed Git"). It defines the repeatable `ket bench --suite history` harness, reports measured before/after storage growth across single-file, multi-file, Rust, TypeScript, and representative real-history workloads with compiler verification retained, separates **total signed storage** from **non-signature storage**, quantifies the unavoidable post-quantum ML-DSA-87 cryptographic floor, and documents durability, compatibility, latency tradeoffs, and remaining limitations.

## 1. Environment & Reproducible Commands

### Measured Environment

| Field | Value |
| --- | --- |
| Ket version | `0.2.0` |
| Baseline commit (before) | `941a110ac37c` (`main` prior to #346) |
| Build profile | `release` (`debug_assertions = false`, `opt-level = 3`, `lto = "thin"`) |
| Compiler | `rustc 1.101.0 (4fe83d837 2026-12-22) (Homebrew)` |
| TypeScript verifier | `tsc` via `KET_TSC_CMD` (CI installs pinned `typescript@5.9.3`) |
| Git | `git version 2.54.0 (Apple Git-157)` with `gc.auto=0` and `git repack -ad` at endpoints |
| Platform | `macos-aarch64` (16 CPUs) |
| Pinned release workers | `ket-lang-python`, `ket-lang-ts`, `ket-lang-svelte`, `ket-lang-rust` verified via `KET_BUNDLED_LANGUAGE_DIGESTS` (`SHA-512`) |

### Fast Deterministic PR CI Checks

Expensive multi-hundred/thousand-edit release measurements stay manual/nightly; PR CI runs deterministic correctness, durability, compatibility, and smoke checks:

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test history_storage_invariants
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test bench_history
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-core --test lint_no_comments
```

### Manual / Nightly Release Harness

```sh
# 1. Build standalone release language workers and pin SHA-512 digests into ket-cli
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(shasum -a 512 "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli

# 2. Run the 20 / 100 / 1,000 edit ladder across Rust, TypeScript, single/multi-file, and real-history
target/release/ket bench --suite history \
  --edits 20,100,1000 \
  --workloads rs-single,rs-multi,ts-single,ts-multi,real-history \
  --files 40 \
  --check-regressions \
  --out target/history-bench

# 3. Optional: replay real sequential commits from a local Git repository (read-only)
target/release/ket bench --suite history \
  --edits 20 \
  --workloads real-history \
  --real-history-repo . \
  --check-regressions \
  --out target/history-real-git
```

All measurements use standalone temporary fixtures and retain full compiler verification (`rustc` / `tsc`). Accepted edits and verification failures are recorded separately (`accepted_edits`, `verification_failures`, `first_verification_failure`). Git repositories disable background GC (`git config gc.auto 0`) and run `git repack -ad` at both the initial baseline and final endpoint to avoid duplicate automatic packs.

## 2. What Changed (History Storage Architecture)

Four orthogonal changes eliminate the redundant storage amplification identified in the `941a110` baseline without touching startup/idle-worker lifecycle (#344):

1. **Deduplicated `state.json` (`patchCatalog` elision)** — `persist_metadata_with_lock` omits patches already durably committed in the audit log from `state.json`'s `patchCatalog`, retaining only uncommitted proposal/pending patches. `KetWorkspaceServer` and `TrackManager` lazily resolve committed patches from the audit log on demand, preserving both O(1) prefix-cache fast reopen and full legacy `state.json` backward compatibility (including fail-closed rejection of tampered legacy catalogs).
2. **Compact `latest.prefix` cache (`writerPatchIndices`)** — Instead of embedding full ML-DSA-87 signed `CausalPatch` objects in `checkpoints/latest.prefix`, the prefix cache records compact `patch_id -> log_index` pointers plus optional sealed archive metadata (`sealedLogEntryCount`, `sealedLogSha512`) and captures needed patches in the single streaming SHA-512 verification pass on reopen.
3. **Cumulative base-relative delta checkpoints & unpinned intermediate pruning** — `write_checkpoint_cumulative_delta_locked` writes a single cumulative delta pack relative to the active base checkpoint when net changed nodes remain below 25% of the graph, pruning superseded unpinned `F{prev}.{json,pack}` files only after `latest.json` is durably published (never pruning `genesis`, `latest`, the active base, or release/provenance-pinned frontiers).
4. **Maintenance compaction (`ket gc --compact`) & sealed binary audit log (`.ket/log.klog`)** — `ket gc --compact` verifies and seals `log.jsonl` into `.ket/log.klog` (`KETL1` format, `schemaVersion = 1`, trailing SHA-512 digest, zstd-compressed 64-entry JSON payload blocks, raw decoded ML-DSA-87 signatures & co-signatures stored outside zstd to eliminate 33% Base64 inflation, deterministic `entry_hash` elision), packs live loose public objects into `.kpack` (strictly keeping confidential/secret nodes loose for crypto-shredding isolation), prunes unpinned intermediate checkpoints, truncates `log.jsonl` after `latest.prefix` & `latest.json` are atomically published, and bounds non-authoritative `.ket/cache/v1/` entries to the 8 most recent files.

## 3. Before vs After: 400-File Synthetic Rust CLI Baseline (20 Edits)

Direct reproduction matching the pre-change baseline (`ket init --offline`, 20 single-file `ket land` edits to `file200.rs`, then `ket gc --compact --grace-secs 0` and `ket fsck`):

| Metric / Category (`.ket/`) | Before (`941a110`, 20 edits) | After (pre-compact, 20 edits) | After (`ket gc --compact`, 20 edits) | Change vs `941a110` |
| --- | ---: | ---: | ---: | ---: |
| Incremental delta from init (bytes) | `+398,386` | `+204,797` | `-499,791`* | `-48.6%` pre-compact |
| Incremental bytes / edit | `19,919.3` | `10,239.9` | `5,774.8`** | **`-71.0%` total** |
| Non-signature bytes / edit | `15,292.3` | `5,612.9` | `1,147.8`** (`455.4` steady-state) | **`-92.5%`** (`-97.0%` steady-state) |
| Signed audit log (`log.jsonl` + `log.klog`) | `+149,070` (`7,453.5/e`) | `+149,070` (`7,453.5/e`) | `95,277` (`4,763.9/e`) | `-36.1%` (`+136.9 B/e` over 4,627 B sig) |
| `state.json` | `+147,330` (`7,366.5/e`) | `4,282` (`214.1/e`) | `4,282` (`214.1/e`) | **`-97.1%`** |
| `checkpoints/` (excluding `latest.prefix`) | `+39,516` (40 files) | `+3,662` | `+3,662` | **`-90.7%`** |
| `checkpoints/latest.prefix` | `+16,489` | `1,945` | `2,114` | **`-87.2%`** |
| `objects/` (total bytes / files) | `+11,031` (+20 loose) | `761,957` (820 loose) | `135,639` (1 `.kpack`) | `-82.2%` total object store |
| `cache/` (non-authoritative) | `+30,895` (41 files) | `30,895` (41 files) | `6,232` (8 files) | **`-79.8%`** |
| `metrics.jsonl` | `+3,680` | `3,705` | `3,705` | unchanged |
| Total files in `.ket/` | `880+` | `880` | `31` | **`-96.5%`** |

\* Negative net delta from `init` reflects one-time packing of the 800 initial loose genesis object files (`750,926 B -> 135,639 B`, saving `615,287 B`).
\*\* Pure incremental post-compaction bytes attributable to the 20 edits (excluding the one-time genesis loose-object packing bonus): `95,277 + 4,282 + 3,662 + 2,114 + 6,232 + 3,705 + 224 = 115,496 B` (`5,774.8 B/edit`, of which `4,627.0 B/edit` is raw ML-DSA-87 signature).

Compaction took `324.2 ms`; `ket fsck` verified the compacted store in `56.9 ms`.

## 4. Release Benchmark Results (20, 100 & 1,000 Edits Across Workloads)

All runs below executed with the pinned release CLI (`ket bench --suite history --files 40 --check-regressions`): 20 and 100 edits across all 5 workloads (`rs-single`, `rs-multi`, `ts-single`, `ts-multi`, `real-history`), plus 1,000 edits across `rs-single`, `rs-multi`, and `real-history`. Every workload achieved **`0` verification failures**, **`source_parity_ok = true`**, **`fsck_ok = true`**, and **`historical_checkout_ok = true`**.

### Endpoint Totals & Pre/Post Maintenance Bytes

| Workload | Edits | Patches / edit | Ket Init (B) | Ket Pre-Maint Delta (B) | Ket Pre (B/edit) | Ket Post-Maint Total (B) | Ket Post Delta (B)* | Ket Post (B/edit) | Git Init (B) | Git Pre Delta (B) | Git Post Delta (B) | Git Post (B/edit) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rs-single` (40 files) | 20 | 1.00 | 740,160 | 203,319 | 10,166.0 | 611,355 | 0* | 0.0* | 38,231 | 32,194 | 13,037 | 651.9 |
| `rs-single` (40 files) | 100 | 1.00 | 740,160 | 993,762 | 9,937.6 | 1,017,945 | 277,785 | 2,777.8 | 38,231 | 168,284 | 71,618 | 716.2 |
| `rs-single` (40 files) | 1,000 | 1.00 | 740,160 | 9,901,135 | 9,901.1 | 5,600,748 | 4,860,588 | 4,860.6 | 38,230 | 906,768 | 675,021 | 675.0 |
| `ts-single` (40 files) | 20 | 1.00 | 758,212 | 204,053 | 10,202.6 | 619,760 | 0* | 0.0* | 39,461 | 33,285 | 12,154 | 607.7 |
| `ts-single` (40 files) | 100 | 1.00 | 758,212 | 997,127 | 9,971.3 | 1,026,175 | 267,963 | 2,679.6 | 39,461 | 116,077 | 68,705 | 687.0 |
| `rs-multi` (5/40 files) | 20 | 5.00 | 740,160 | 1,087,440 | 54,372.0 | 1,101,418 | 361,258 | 18,062.9 | 38,230 | 41,738 | 20,372 | 1,018.6 |
| `rs-multi` (5/40 files) | 100 | 5.00 | 740,160 | 5,049,265 | 50,492.7 | 3,141,470 | 2,401,310 | 24,013.1 | 38,230 | 189,402 | 114,913 | 1,149.1 |
| `rs-multi` (5/40 files) | 1,000 | 5.00 | 740,160 | 45,129,184 | 45,129.2 | 26,126,769 | 25,386,609 | 25,386.6 | 38,230 | 1,797,821 | 1,560,143 | 1,560.1 |
| `ts-multi` (5/40 files) | 20 | 5.00 | 758,212 | 1,090,854 | 54,542.7 | 1,109,915 | 351,703 | 17,585.2 | 39,460 | 44,291 | 23,816 | 1,190.8 |
| `ts-multi` (5/40 files) | 100 | 5.00 | 758,212 | 5,064,840 | 50,648.4 | 3,149,630 | 2,391,418 | 23,914.2 | 39,460 | 205,796 | 125,243 | 1,252.4 |
| `real-history` (5 files) | 20 | 1.40 | 27,764 | 438,519 | 21,926.0 | 199,620 | 171,856 | 8,592.8 | 30,809 | 19,690 | 14,607 | 730.4 |
| `real-history` (5 files) | 100 | 1.40 | 27,764 | 2,138,350 | 21,383.5 | 783,446 | 755,682 | 7,556.8 | 30,809 | 102,446 | 79,878 | 798.8 |
| `real-history` (5 files) | 1,000 | 1.40 | 27,764 | 20,644,074 | 20,644.1 | 7,362,088 | 7,334,324 | 7,334.3 | 30,809 | 874,417 | 802,014 | 802.0 |

\* On 40-file workloads, `post_delta_bytes` is clamped at `0` when initial genesis loose-object packing (`~300 KB -> ~55 KB`) exceeds the 20-edit delta. To measure pure asymptotic per-edit growth without any one-time genesis packing bonus, the steady-state slope table below computes marginal growth across intervals (`20 -> 100` and `100 -> 1,000`).

### Steady-State Incremental Growth (Marginal Slope Without Genesis Packing Bonus)

| Workload | Interval | Patches / edit | Ket Pre-Maint (B/edit) | Ket Post-Maint Total (B/edit) | ML-DSA-87 Raw Sig Floor (B/edit) | Ket Non-Sig Storage (B/edit) | Packed Git Post-Maint (B/edit) | Total Signed vs Packed Git | Non-Sig vs Packed Git |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rs-single` | `20 -> 100` | 1.00 | 9,880.5 | **5,082.4** | 4,627.0 | **455.4** | 732.3 | `6.94×` | **`0.62×`** |
| `rs-single` | `100 -> 1,000` | 1.00 | 9,897.1 | **5,092.0** | 4,627.0 | **465.0** | 670.4 | `7.59×` | **`0.69×`** |
| `ts-single` | `20 -> 100` | 1.00 | 9,913.4 | **5,080.2** | 4,627.0 | **453.2** | 706.9 | `7.19×` | **`0.64×`** |
| `real-history` | `20 -> 100` | 1.40 | 21,247.9 | **7,297.8** | 6,477.8 | **820.0** | 815.9 | `8.94×` | **`1.01×`** |
| `real-history` | `100 -> 1,000` | 1.40 | 20,561.9 | **7,309.6** | 6,477.8 | **831.8** | 802.4 | `9.11×` | **`1.04×`** |
| `ts-multi` | `20 -> 100` | 5.00 | 49,674.8 | **25,496.4** | 23,135.0 | **2,361.4** | 1,267.8 | `20.11×` | **`1.86×`** |
| `rs-multi` | `20 -> 100` | 5.00 | 49,522.8 | **25,500.7** | 23,135.0 | **2,365.7** | 1,181.8 | `21.58×` | **`2.00×`** |
| `rs-multi` | `100 -> 1,000` | 5.00 | 44,533.2 | **25,539.2** | 23,135.0 | **2,404.2** | 1,605.8 | `15.90×` | **`1.50×`** |

Key findings from the steady-state measurements (confirmed flat from 100 through 1,000 edits):

- **Non-signature storage is under 3× packed Git on every workload (`0.62×–2.00×`)**, and **smaller than packed Git (`0.62×–0.69×`) on single-file Rust and TypeScript workloads** all the way through 1,000 edits.
- **Total signed storage cannot be under 3× unsigned packed Git without dropping per-patch FIPS 204 ML-DSA-87 signatures**: a single raw ML-DSA-87 signature is `4,627` incompressible bytes (~7.99 bits/byte entropy), which alone is `6.3×–6.9×` single-file packed Git (`670–732 B/edit`). At 1,000 edits on `rs-single`, sealed `log.klog` is `4,719,750 B` (`4,719.8 B/patch`)—only **`+92.8 B/patch`** above the raw cryptographic signature for compressed patch payload, framing, and hash-chain metadata.
- **Multi-file signing amplification**: `land_human_lens` emits one independently signed `CausalPatch` per modified file/module (to preserve algebraic commutativity and per-module actor excision). Consequently, 5-file edits carry `5 × 4,627 = 23,135 B/edit` of raw ML-DSA-87 signatures (`15.9×–21.6×` unsigned packed Git total, `1.50×–2.00×` non-signature).

### Post-Maintenance Category Breakdown (100 & 1,000 Edits)

| Workload | Edits | `log.klog` | `log.jsonl` | `state.json` | `objects/` (packs / loose) | `checkpoints/` (files) | `latest.prefix` | Indexes | `cache/` | `metrics.jsonl` | Other | Git Pack | Git Reflogs | Git Loose | Git Idx/Refs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rs-single` | 100 | 472,628 | 0 | 16,130 | 55,425 (1 / 0) | 444,726 (7) | 4,777 | 327 | 6,240 | 17,527 | 4,942 | 42,703 | 29,288 | 7,207 | 3,330 |
| `rs-single` | 1,000 | 4,719,750 | 0 | 158,338 | 55,430 (1 / 0) | 478,945 (7) | 38,986 | 327 | 6,248 | 176,768 | 4,942 | 328,117 | 292,090 | 62,392 | 3,330 |
| `ts-single` | 100 | 472,633 | 0 | 16,130 | 55,789 (1 / 0) | 452,742 (7) | 4,765 | 328 | 6,240 | 17,371 | 4,942 | 40,940 | 29,288 | 7,207 | 3,410 |
| `rs-multi` | 100 | 2,364,429 | 0 | 79,330 | 58,804 (1 / 0) | 539,016 (7) | 27,589 | 327 | 6,241 | 88,381 | 4,942 | 85,997 | 29,288 | 7,207 | 3,330 |
| `rs-multi` | 1,000 | 23,635,131 | 0 | 810,338 | 58,806 (1 / 0) | 718,269 (7) | 206,754 | 327 | 6,249 | 892,707 | 4,942 | 1,213,239 | 292,090 | 62,392 | 3,330 |
| `ts-multi` | 100 | 2,364,400 | 0 | 79,330 | 59,115 (1 / 0) | 547,258 (7) | 27,109 | 328 | 6,241 | 88,016 | 4,942 | 97,477 | 29,288 | 7,207 | 3,410 |
| `real-history` | 100 | 665,439 | 0 | 22,450 | 3,871 (1 / 0) | 55,665 (9) | 20,523 | 327 | 6,240 | 24,512 | 4,942 | 42,941 | 32,688 | 7,207 | 513 |
| `real-history` | 1,000 | 6,641,024 | 0 | 223,538 | 3,873 (1 / 0) | 233,923 (9) | 198,767 | 327 | 6,244 | 248,217 | 4,942 | 416,489 | 326,090 | 62,392 | 513 |

### Latency Tradeoffs (Release, 20, 100 & 1,000 Edits)

| Workload | Edits | Ket `land` p50 (ms) | Ket `land` p95 (ms) | Ket `gc --compact` (ms) | Ket `reopen` (ms) | Ket `fsck` (ms) | Git `repack -ad` (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rs-single` | 20 | 189.8 | 266.2 | 138.1 | 3.19 | 19.07 | 27.9 |
| `rs-single` | 100 | 196.1 | 206.5 | 176.7 | 6.42 | 43.54 | 72.2 |
| `rs-single` | 1,000 | 246.8 | 394.1 | 556.3 | 16.45 | 296.93 | 127.4 |
| `ts-single` | 20 | 140.0 | 146.3 | 138.0 | 3.54 | 19.86 | 30.4 |
| `ts-single` | 100 | 142.4 | 162.8 | 168.3 | 6.03 | 39.53 | 34.6 |
| `rs-multi` | 20 | 915.9 | 1,064.9 | 192.6 | 8.02 | 47.51 | 45.2 |
| `rs-multi` | 100 | 997.5 | 1,113.3 | 355.1 | 11.51 | 155.09 | 77.8 |
| `rs-multi` | 1,000 | 2,262.9 | 3,274.9 | 1,589.0 | 40.13 | 1,321.12 | 70.5 |
| `ts-multi` | 20 | 793.0 | 856.2 | 200.5 | 9.36 | 44.91 | 46.6 |
| `ts-multi` | 100 | 782.0 | 998.7 | 313.4 | 10.64 | 142.07 | 71.3 |
| `real-history` | 20 | 182.3 | 340.5 | 89.0 | 2.27 | 8.78 | 27.3 |
| `real-history` | 100 | 182.0 | 364.0 | 135.8 | 6.12 | 33.92 | 67.3 |
| `real-history` | 1,000 | 217.7 | 503.7 | 530.4 | 36.59 | 283.29 | 24.5 |

Tradeoffs observed:

- **Reopen latency remains low (`2.3–40.1 ms` even at 5,000 signed patches!)**: `latest.prefix` validates the `log.klog` SHA-512 digest and resolves only active writer-patch indices on demand without decompressing the entire history.
- **Compaction cost is sub-second at 1,000 single-file/real-history edits (`530–556 ms`) and `1.59 s` at 5,000 multi-file patches**, running explicitly on `ket gc --compact` rather than on every `ket land`.
- **Historical checkout tradeoff**: Pruning unpinned intermediate `F{k}` checkpoints means checking out an arbitrary unpinned historical frontier replays from `genesis` + the sealed `log.klog` (or the nearest retained base/pinned checkpoint), rather than reading a pre-materialized `F{k}.json` snapshot. Pinned releases and provenance-referenced frontiers always retain their checkpoints.

## 5. Signing, Retention & Durability Model Comparison

| Dimension | Ket (post-#346) | Packed Git (`gc.auto=0`, `repack -ad`) |
| --- | --- | --- |
| Equivalent source state | Verified bit-for-bit (`source_parity_ok = true` across every file at head) | Same working-tree source files committed after every accepted Ket edit |
| Signing model | Every committed `CausalPatch` carries a FIPS 204 ML-DSA-87 post-quantum signature (`4,627 B` raw) chained by `SHA-512`; objects content-addressed by `SHA-384` | Unsigned commits (`0 B` signature overhead; optional GPG/SSH commit signatures are not enabled) |
| Retention model | Full replayable, offline-verifiable history from `genesis` + sealed `.ket/log.klog` + append tail `log.jsonl`; unpinned intermediate checkpoints compacted while release/provenance checkpoints stay pinned | Delta-compressed packfile + `.idx` + reflogs (`HEAD`, branch) |
| Confidential data & crypto-shredding | `BodyOnly` / `OpaqueScope` / `Secret` nodes stay loose outside `.kpack` so `ket gc --shred-scope` destroys DEKs and sweeps ciphertexts immediately without rewriting public packs | Not supported natively |
| Verification at land time | Real `rustc` / `tsc` verification retained on every edit; failures counted separately | None (Git records commits without invoking a compiler) |

## 6. Durability, Compatibility & Invariant Verification

Deterministic tests in [`crates/ket-daemon/tests/history_storage_invariants.rs`](../crates/ket-daemon/tests/history_storage_invariants.rs) and [`crates/ket-cli/tests/bench_history.rs`](../crates/ket-cli/tests/bench_history.rs) verify:

- **Historical checkout & replay**: Checking out `F0`, `F1`, intermediate frontiers (`F20`, `F33`), and tip (`F40`) after compaction reproduces exact source snapshots and Merkle roots.
- **Signatures & offline verification**: Every sealed ML-DSA-87 signature, co-signature, and SHA-512 hash-chain link verifies through `ket fsck` and signed tip attestation, and subsequent tail appends to `log.jsonl` chain cleanly onto the sealed tip.
- **Crash recovery**: Simulated crash after writing `log.klog` and updating `latest.prefix` but before truncating `log.jsonl` recovers idempotently without losing or duplicating entries (`reconcile_tail_entries_with_sealed` + `transaction_recovery_succeeds_with_sealed_log_pack_and_jsonl_tail`).
- **Tamper & future-schema fail-closed**: Single-byte bitflips in `log.klog` and unknown `schemaVersion` values (`99`) fail closed on open and `fsck`.
- **Backward compatibility**: Legacy workspaces with full `state.json` `patchCatalog` and legacy `latest.prefix` (`writerPatches`) open and pass `fsck`; tampering a committed patch in a legacy `patchCatalog` still fails closed.
- **GC, confidentiality, crypto-shredding & sync**: Compacted workspaces preserve release-pinned frontiers, keep confidential/secret nodes loose, crypto-shred scopes cleanly, and push/pull over native remote sync without losing history.

## 7. Limitations & Follow-Up Opportunities

1. **1,000-edit release wall-clock cost with full compiler verification**: Because `ket bench --suite history` retains real `rustc` / `tsc` verification on every landed edit, a 1,000-edit multi-file run executes 5,000 verified patch lands (48 minutes wall clock for 1,000-edit `rs-single` + `rs-multi` + `real-history` on 16-core Apple Silicon; `rs-multi` p50 `land` rises from `916 ms` at 20 edits to `2,263 ms` at 1,000 edits / 5,000 patches). All 5 workloads were measured at 20 and 100 edits, and `rs-single`, `rs-multi`, and `real-history` were additionally measured at 1,000 edits; 1,000-edit TypeScript (`ts-single`/`ts-multi`) uses the exact same `log.klog` / compaction path and stays manual/nightly alongside the full ladder.
2. **Per-file signing amplification on multi-file lands**: `land_human_lens` signs each modified file as its own `CausalPatch`, multiplying the `4,627 B` ML-DSA-87 signature floor by the number of modified files per land (`5×` on `rs-multi`/`ts-multi`). Batching multi-file human lens edits into a single signed multi-module `CausalPatch` (when policy and excision granularity allow) would cut multi-file signed storage by up to `5×`.
3. **Uncompacted telemetry & per-patch metadata**: `metrics.jsonl` (`~175 B/patch`) and `state.json` (`frontierTips` + `finality` maps, `~153 B/patch`) grow linearly with patch count; compacting or rolling `metrics.jsonl` and binary-encoding `state.json` are clean future reductions if non-signature overhead needs to shrink further at >10,000 edits.
4. **TypeScript verification requires `tsc`**: Local release benchmarks of `ts-single` and `ts-multi` require `tsc` on `PATH` or via `KET_TSC_CMD` (CI installs `typescript@5.9.3`).
5. **One-time genesis loose-object packing**: Workspaces initialized below the large-repo pack threshold start with loose genesis node blobs until the first `ket gc --compact`, which causes small edit-count runs (`n = 20` on 40–400 files) to show smaller post-compaction totals than `init_bytes`. Use the steady-state slope (`n = 20 -> 100` or `100 -> 1,000`) to evaluate asymptotic per-edit growth.
