# Live Proposal Auto-Rebase Scale & Latency Study

This study profiles and optimizes `TrackManager::refresh_all_proposals` and related Proposal integration paths when 10 to 10,000 active Proposals share one or more Tracks (issue [#304](https://github.com/salaryman-inc/ket/issues/304), extending [#78](https://github.com/salaryman-inc/ket/issues/78), [#98](https://github.com/salaryman-inc/ket/issues/98), and [#230](https://github.com/salaryman-inc/ket/issues/230), reusing release build and latency-separation conventions from [#298](https://github.com/salaryman-inc/ket/issues/298)).

Raw release-mode benchmark data for every table below is archived in:

- [`benchmarks/proposal-refresh/results/sample-release-proposal-refresh.json`](../benchmarks/proposal-refresh/results/sample-release-proposal-refresh.json)

## 1. Pinned Environment & Reproducible Commands

### Measured environment

| Field | Value |
| --- | --- |
| Ket version | `0.2.0` |
| Base commit | `7b85c970c5e0` |
| Build profile | `release` (`debug_assertions = false`, `opt-level = 3`, `lto = "thin"`) |
| Compiler | `rustc 1.101.0 (4fe83d837 2026-12-22)` |
| Platform | `macos-aarch64`, 16 CPUs |
| Track history depth | `20` patches per Track (`BASE_GRAPH_MIN_NODES = 2,048`, scaling with active Proposal count) |
| Samples per tier | `7` (10, 100, 1,000, 10,000 optimized; reference capped at 3 samples at 1,000 and 1 sample at 10,000; 5 samples for hosted cold hydrate + refresh) |

### Reproducing the CI smoke fixture and full release ladder

```sh
# Fast deterministic CI smoke fixture (10 & 100 Proposals, parity + cache + hosted)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --locked -p ket-cli --test bench_proposals

# Build pinned release CLI
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(shasum -a 512 "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli

# Run full 10 / 100 / 1,000 / 10,000 Proposal ladder
target/release/ket bench --suite proposals --samples 7 --out target/release-proposals
```

## 2. Architecture & Evaluated Optimizations

Profiling `TrackManager::refresh_all_proposals` and its callers (`land_in_track`, `land_preverified_in_track`, `integrate_proposal`, `excise_patches`, `KetWorkspaceServer::verify_track_transition_for_track`, and `ket-server` `sync_push` / `approve_proposal` / `finish_verified_proposal`) identified four dominant costs:

1. **Shared base materialization + prefix snapshot reuse (`O(1)` per identical snapshot instead of `O(P × H)`):**
   - Reference `refresh_all_proposals` replayed `base_track.patch_ids` from `base_graph` for every active Proposal, producing `10,000 × 20 = 200,000` patch applications per Frontier advance at `P = 10,000`.
   - `TrackManager` now maintains a bounded runtime `RwLock<TrackRuntimeCache>` (`64` entries) with exact-match and longest-prefix snapshot lookup. Tracks sharing identical `patch_ids` materialize their base **once** across all Tracks and share an `Arc<SemanticGraph>` (O(1) structural clone).
   - `apply_patch_set_conflicts_only` skips redundant SHA-512 Merkle trie rehashing during conflict-only refresh checks while producing identical structural, superposition, and causal conflict counts.
   - `KetWorkspaceServer::verify_track_transition_for_track` extends `base_graph` incrementally when `merged_ids` starts with `base_ids` instead of re-materializing from genesis twice, and `ket-server` moves `repo.track_state` via `std::mem::take` / `into_persisted_state()` to avoid cloning `P` proposals on hosted create/approve/integrate.
2. **Dependency-scoped recomputation (`ProposalDependencyFootprint` vs `TrackDeltaImpact`):**
   - For append-only Track advances (`new_patch_ids.starts_with(prev_patch_ids)`), `TrackManager` records the exact delta impact: introduced `PatchId`s, directly mutated `NodeId`s, old+new referenced `NodeId`s (edges, spans, templates, contract refs), and touched modules (old+new modules for add/remove/rename/move).
   - Proposals whose footprint is provably disjoint from the delta (and free of schema migrations or missing catalog entries) reuse their exact `(clean, conflict_count)` without running `apply_patch_set`, while still advancing `base_frontier`, incrementing `rebase_count`, clearing approvals, and emitting `ProposalEventKind::Refreshed` in deterministic `BTreeMap` slug order.
   - `restore_persisted_state` seeds `last_known_tracks`, so hosted `ket-server` cold per-request hydration also achieves 100% dependency-scoped reuse on disjoint advances.
3. **Bounded parallel evaluation (`std::thread::scope`, deterministic commit/event order):**
   - When `recompute_count >= 256` and `max_parallelism > 1`, recomputations split across `min(max_parallelism, cpus, ceil(recompute_count / 128))` workers (default ceiling `8`) over read-only `&SemanticGraph` and `&patch_catalog`.
   - All state mutations (`base_frontier`, `rebase_count`, `clear_approvals`, `clean`, `conflict_count`) and `ProposalEvent` emissions (including `ProposalHook` callbacks) happen on the main thread in deterministic sorted `slug` order.
4. **Explicit incomplete refreshes & speculative vs confirmed separation:**
   - `RefreshReport` and `TrackManager::incomplete_proposals()` surface `UnknownBaseTrack`, `BaseMaterializationFailed(String)`, and `BudgetExceeded` explicitly instead of silently skipping stale Proposals.
   - `KetWorkspaceServer::inspect_history` tags confirmed records with `stateKind: "confirmed"`, `refreshComplete: bool`, and `incompleteRefresh`, invalidates stale verification, and fails closed on integration until refresh completes.
   - `TrackManager::speculative_refresh_proposals(&self, ...)` and `KetWorkspaceServer::preview_proposal_refresh(&self, ...)` evaluate candidate Track advances strictly read-only (`&self`), returning `RefreshStateKind::Speculative` without mutating confirmed tracks, proposals, approvals, hooks, or events.

## 3. Core Scale Ladder Results (10 – 10,000 Proposals, Release)

Every optimized and speculative row below passed exact parity verification against `reference` for refreshed count, conflict count, clean status, and deterministic `ProposalEvent` slug order.

### Single-Track Disjoint (`1` Track, `H = 20`)

| Proposals | Reference p95 | Shared-Base p95 | Dep-Scoped Serial p95 | Optimized p95 | Speculative Preview p95 | Base Mats (Ref → Opt) | Prop Evals (Ref → Opt) | Opt Speedup | Opt Per-Prop p95 | Peak RSS (Opt) | Local 50 ms Goal |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 10 | 1.487 ms | 0.071 ms | 0.037 ms | **0.053 ms** | 0.044 ms | 10 → 1 | 10 → 0 | 28× | 5.26 µs | 19.8 MiB | Pass |
| 100 | 13.442 ms | 0.380 ms | 0.090 ms | **0.063 ms** | 0.093 ms | 100 → 1 | 100 → 0 | 213× | 0.63 µs | 23.2 MiB | Pass |
| 1,000 | 115.454 ms | 2.691 ms | 0.555 ms | **0.419 ms** | 0.667 ms | 1,000 → 1 | 1,000 → 0 | 276× | 0.42 µs | 33.2 MiB | Pass |
| 10,000 | 1,320.875 ms | 29.329 ms | 4.738 ms | **4.614 ms** | 6.191 ms | 10,000 → 1 | 10,000 → 0 | **286×** | **0.46 µs** | 186.1 MiB | **Pass** |

### Single-Track Mixed 10% Overlap (`1` Track, `H = 20`, 10% broken contract assumptions)

| Proposals | Reference p95 | Shared-Base p95 | Dep-Scoped Serial p95 | Optimized p95 | Speculative Preview p95 | Dep Reused / Evals | Workers | Opt Speedup | Opt Per-Prop p95 | Local 50 ms Goal |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 10 | 1.356 ms | 0.062 ms | 0.037 ms | **0.031 ms** | 0.040 ms | 9 / 1 | 1 | 44× | 3.06 µs | Pass |
| 100 | 13.728 ms | 0.288 ms | 0.123 ms | **0.095 ms** | 0.150 ms | 90 / 10 | 1 | 145× | 0.95 µs | Pass |
| 1,000 | 118.440 ms | 3.201 ms | 1.058 ms | **0.996 ms** | 0.934 ms | 900 / 100 | 1 | 119× | 1.00 µs | Pass |
| 10,000 | 1,239.553 ms | 26.116 ms | 9.072 ms | **8.310 ms** | 9.938 ms | 9,000 / 1,000 | 8 | **149×** | **0.83 µs** | **Pass** |

### Single-Track 100% Overlapping (`1` Track, `H = 20`, worst-case full recomputation)

| Proposals | Reference p95 | Shared-Base p95 | Dep-Scoped Serial p95 | Optimized p95 | Speculative Preview p95 | Base Mats (Ref → Opt) | Workers | Opt Speedup | Opt Per-Prop p95 | Peak RSS (Opt) | Local 50 ms Goal |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 10 | 1.399 ms | 0.081 ms | 0.102 ms | **0.097 ms** | 0.084 ms | 10 → 1 | 1 | 14× | 9.72 µs | 20.1 MiB | Pass |
| 100 | 13.346 ms | 0.440 ms | 0.514 ms | **0.514 ms** | 0.524 ms | 100 → 1 | 1 | 26× | 5.14 µs | 23.4 MiB | Pass |
| 1,000 | 120.779 ms | 4.551 ms | 4.228 ms | **3.752 ms** | 3.582 ms | 1,000 → 1 | 8 | 32× | 3.75 µs | 35.0 MiB | Pass |
| 10,000 | 1,291.509 ms | 41.525 ms | 42.076 ms | **27.864 ms** | 28.617 ms | 10,000 → 1 | 8 | **46×** | **2.79 µs** | 216.5 MiB | **Pass** |

### Multi-Track (`4` Tracks: `dev`, `staging`, `prod`, `release` sharing identical snapshot)

| Workload | Proposals | Reference p95 | Shared-Base p95 | Optimized p95 | Speculative Preview p95 | Base Mats / Cache Hits (Opt) | Opt Speedup | Local 50 ms Goal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Multi-Track (4) Disjoint | 10 | 1.422 ms | 0.131 ms | **0.035 ms** | 0.045 ms | 1 / 7 | 41× | Pass |
| Multi-Track (4) Disjoint | 100 | 13.060 ms | 0.294 ms | **0.090 ms** | 0.086 ms | 1 / 7 | 145× | Pass |
| Multi-Track (4) Disjoint | 1,000 | 116.480 ms | 2.367 ms | **0.463 ms** | 0.764 ms | 1 / 7 | 252× | Pass |
| Multi-Track (4) Disjoint | 10,000 | 1,252.587 ms | 25.152 ms | **4.899 ms** | 6.531 ms | 1 / 7 | **256×** | **Pass** |
| Multi-Track (4) Overlapping | 10 | 1.324 ms | 0.077 ms | **0.070 ms** | 0.102 ms | 1 / 7 | 19× | Pass |
| Multi-Track (4) Overlapping | 100 | 13.512 ms | 0.364 ms | **0.418 ms** | 0.642 ms | 1 / 7 | 32× | Pass |
| Multi-Track (4) Overlapping | 1,000 | 120.875 ms | 4.406 ms | **3.404 ms** | 3.871 ms | 1 / 7 | 36× | Pass |
| Multi-Track (4) Overlapping | 10,000 | 1,261.932 ms | 43.573 ms | **30.447 ms** | 31.913 ms | 1 / 7 | **41×** | **Pass** |

## 4. Verification Cache Reuse & Invalidation (`#98`)

Measuring `VerificationCache` dirty-cone lookup across active Proposals before and after a Track Frontier advance (reporting engine refresh time separately from verification checks):

| Proposals | Change Pattern | Checked Proposals | Engine Refresh p95 | Cold Check p95 | Post-Rebase Check p95 | Cache Hits / Misses | Cache Hit Rate |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | Disjoint | 10 | 0.030 ms | 0.379 ms | 0.142 ms | 10 / 0 | **100.0%** |
| 10 | Overlapping | 10 | 0.057 ms | 0.139 ms | 0.043 ms | 0 / 10 | **0.0%** (all invalidated) |
| 100 | Disjoint | 100 | 0.165 ms | 0.121 ms | 0.097 ms | 100 / 0 | **100.0%** |
| 100 | Overlapping | 100 | 0.475 ms | 0.117 ms | 0.023 ms | 0 / 100 | **0.0%** (all invalidated) |
| 1,000 | Disjoint | 100 | 0.534 ms | 0.118 ms | 0.099 ms | 100 / 0 | **100.0%** |
| 1,000 | Overlapping | 100 | 3.328 ms | 0.117 ms | 0.025 ms | 0 / 100 | **0.0%** (all invalidated) |

## 5. Hosted Engine vs Provisional 100 ms p95 Goal (External Checks & Network Separate)

Hosted `ket-server` reconstructs a fresh `TrackManager` from persisted `PersistedTrackState` per mutating request (`restore_persisted_state` → advance → `refresh_all_proposals_report` → `into_persisted_state`). Below we separate cold hydration, refresh engine work, state JSON encoding, and loopback transport RTT:

| Proposals | Pattern | Cold Hydrate p95 | Refresh p95 | Total Hosted Engine p95 | State JSON Size / Encode p95 | Loopback Net p95 (0 ms / 10 ms RTT) | External Check p95 | Hosted 100 ms Goal |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 10 | Disjoint | 0.020 ms | 0.165 ms | **0.191 ms** | 11.3 KiB / 0.014 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 10 | Overlapping | 0.010 ms | 0.160 ms | **0.174 ms** | 13.6 KiB / 0.022 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 100 | Disjoint | 0.034 ms | 0.148 ms | **0.189 ms** | 58.1 KiB / 0.040 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 100 | Overlapping | 0.035 ms | 0.451 ms | **0.497 ms** | 80.8 KiB / 0.055 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 1,000 | Disjoint | 0.284 ms | 0.541 ms | **0.913 ms** | 529.4 KiB / 0.346 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 1,000 | Overlapping | 0.326 ms | 3.518 ms | **3.960 ms** | 755.9 KiB / 0.538 ms | 0.234 ms / 15.283 ms | reported separately | Pass |
| 10,000 | Disjoint | 3.337 ms | 4.893 ms | **8.993 ms** | 5.15 MiB / 3.697 ms | 0.234 ms / 15.283 ms | reported separately | **Pass** |
| 10,000 | Overlapping | 3.529 ms | 30.771 ms | **35.111 ms** | 7.37 MiB / 5.148 ms | 0.234 ms / 15.283 ms | reported separately | **Pass** |

## 6. Supported Workload Range, Tuning Findings & Known Limits

### Supported workload range

- **Local engine (`50 ms` p95 provisional goal):** Supported up to **10,000 active Proposals** across single and multi-Track topologies for disjoint (`4.61–4.90 ms`), mixed 10% overlap (`8.31 ms`), and 100% overlapping (`27.86–30.45 ms`) Frontier advances.
- **Hosted engine (`100 ms` p95 provisional goal):** Supported up to **10,000 active Proposals** on cold per-request hydration (`8.99 ms` disjoint, `35.11 ms` 100% overlapping; plus `3.70–5.15 ms` for 5.2–7.4 MiB JSON serialization).

### Regressions found & resolved during profiling

1. **Small-batch thread-spawn regression (`N = 100` overlapping):** An initial parallel threshold of `32` proposals (`16`/worker) spawned 7 OS threads for 100 recomputations, regressing `Single-Track Overlapping @ 100` from `0.399 ms` (serial) to `0.612 ms` (`+53%`). Raising `PARALLEL_REFRESH_THRESHOLD` to `256` and `MIN_PARALLEL_PROPOSALS_PER_WORKER` to `128` eliminated the regression (`0.514 ms` serial vs `0.514 ms` optimized) while keeping the full 8-worker speedup at `1,000` and `10,000`.
2. **Per-refresh `eval_cache` cloning:** Cloning the `HashMap<String, ProposalEvalCache>` on every refresh added unnecessary `O(P)` allocation churn; switching `&mut self` refreshes to `std::mem::take` and borrowing `eval_cache` under a read guard in `speculative_refresh_proposals` eliminated it.
3. **Multi-track speculative base deduplication:** Speculative previews with overlay patches intentionally avoid mutating the confirmed `runtime_cache`, which initially caused 4 materializations across 4 identical tracks; adding a per-call `spec_snapshots` map reduced multi-track speculative materializations from `4` to `1`.

### Remaining limits & caveats

- **Hosted `state_json_bytes` & external intake quota:** Hosted `ket-server` currently persists `PersistedTrackState` as a single serialized record (`~5.2–7.4 MiB` at 10,000 proposals), and hosted external intake enforces a separate 64-submission / 32 MiB cap for untrusted external offers. Scaling past ~25,000 active Proposals in a single hosted repository will require incremental per-proposal storage rows rather than whole-state JSON CAS.
- **Non-append-only Track rewrites (excision / goal revert):** When `excise_patches` or goal revert shrinks a Track's `patch_ids`, `new_patch_ids.starts_with(prev_patch_ids)` is false; the engine safely falls back to shared-base + bounded-parallel recomputation (skipping dependency reuse) so conflict and author recomputation stays 100% sound.
- **External compiler / runner time:** Real language verifiers (`tsc`, `rustc`, sandboxed witnesses, outbound `ket runner` workers) and WAN network RTT dominate end-to-end wall time and remain reported separately from engine refresh budgets (see [`mcp-latency-benchmark.md`](mcp-latency-benchmark.md) for full external check & RTT breakdowns).
- **Per-proposal event emission floor:** Even with 100% dependency reuse (`0` `apply_patch_set` evaluations), refreshing 10,000 Proposals still updates 10,000 `Proposal` entries and constructs 10,000 `ProposalEvent` values (`~4.6 ms` at 10,000 Proposals, `~0.46 µs/proposal`).
