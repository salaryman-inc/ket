# Releasing Fresh Ingestion Memory in Foreground MCP & Persistent Hosts (`#378`)

This document analyzes why fresh foreground MCP servers (`ket serve`) retained multi-gigabyte RSS after initial ingestion on `rust-lang/rust` and `elastic/kibana`, specifies the short-lived genesis worker child architecture and atomic publication protocol, separates standalone CLI exit from long-lived host retention, and reports reproducible before/after measurements, tradeoffs, and remaining gaps against `#377`.

## 1. Root Cause Analysis

Before `#378`, `KetWorkspaceServer::load_locked` ran initial genesis ingestion (`ingest_polyglot_repo_with_store`), checkpoint packing, `.kgraph` construction, witness indexing, and search v3 indexing directly inside the long-lived host process (`ket serve` or `ket daemon start`), then dropped the in-memory `SemanticGraph` on a background thread (`ket-genesis-reclaim`) and retired idle language workers.

Even after `drop(graph)` finished and all language workers exited (`descendants = []`), baseline Linux measurements (post-`#447`, `glibc 2.43`) proved that live attributed allocations were identical between fresh and reopened servers (`8.70 MiB` Rust / `7.20 MiB` Kibana), yet the fresh process permanently retained **1.35 GiB (Rust)** and **3.39 GiB (Kibana)** of `Private_Dirty` / `Anonymous` heap pages (`LazyFree = 0.00 MiB`) inside fragmented multi-thread allocator arenas:

- Because Ket enforces `#![forbid(unsafe_code)]` workspace-wide, hosts cannot invoke platform-specific FFI heap trimmers (`malloc_trim` / `malloc_zone_pressure_relief`), and fragmented multi-arena heaps retain pages even with trim hints whenever live allocations sit near segment tops.
- In contrast, a reopened server opening the exact same published file-backed `.kgraph` + `.kpack` + search v3 + witness index settled at **55.06 MiB (Rust)** and **57.89 MiB (Kibana)** total RSS (`13.85 MiB` / `16.01 MiB` anonymous heap) — well below the `#377`/`#378` **64 MiB target** and **128 MiB ceiling**.

## 2. Architecture & Execution Model

### Separating Standalone CLI Exit from Long-Lived Hosts

- **Standalone short-lived CLI commands** (`ket init`, `ket status`, `ket check`, `ket land`, `ket sync`, `ket ingest`, `ket export`, etc.) exit naturally when their command completes; the OS reclaims 100% of their address space immediately (`0.00 MiB` residue). They do **not** opt into genesis child spawning and pay zero extra process/reopen overhead.
- **Long-lived workspace hosts** (`ket serve` and `ket agent-proxy` with an embedded foreground workspace, `ket daemon start --managed` / `--foreground`, and future persistent hosts such as `#407`) call `ket_workspace::workspace::use_genesis_worker_process()` before opening a workspace.
  - **Reopened workspaces (fast path):** `genesis_already_published(store_root)` checks `.ket/checkpoints/genesis.json` and `.ket/checkpoints/genesis.pack` before spawning anything. Already-initialized workspaces spawn **zero** helper processes and pay zero reopen overhead.
  - **Fresh workspaces:** Before acquiring `.ket/lock`, binding any listener, or allocating workspace state, the host spawns a hidden internal short-lived child (`ket genesis-worker -- <source> <store>`), waits for atomic publication and child exit/reap, and then opens the published file-backed state via the standard reopen path.

### Atomic Publication, Isolation & Cross-Platform Custody

Implemented in `crates/ket-workspace/src/workspace/genesis_worker.rs`, `crates/ket-workspace/src/object_store.rs`, and `crates/ket-lang/src/sandbox.rs`:

1. **Single atomic commit point (`genesis.json`):** `stage_genesis_checkpoint_locked`, `build_and_persist_genesis_strict`, and `prewarm_to_disk_strict` durably write `.kpack`/blobs, `.kgraph`, `genesis.pack`, `witness-index.bin`, and `.ket/search/index.v1.bin` + `seg-*.v3.bin` **before** `commit_genesis_manifest_locked` atomically renames `.ket/checkpoints/genesis.json` into place. Any write/disk-exhaustion failure or cancellation aborts before `genesis.json` is written and sweeps orphaned temp files and unpublished `genesis.pack`.
2. **Simultaneous initializers without duplicate ingestion:** The genesis worker acquires `.ket/lock` via cancellation-aware `WorkspaceLock::try_acquire` polling, sweeps stale staging dirs and temp files (never following symlinks), and rechecks `object_store.load_checkpoint_meta("genesis")` under the lock. A racing sibling initializer sees the already-published genesis and exits `0` immediately without re-ingesting.
3. **Zero overlapping large heaps:** The parent holds no workspace state while the child runs (~27 MiB parent RSS), and waits for the child to exit and be reaped before opening the file-backed store. In the dedicated `ket genesis-worker` subprocess (`run_genesis_worker_for_exit`), after atomic commit, worker retirement, and lock release, transient in-memory `graph` / `SearchIndex` drop traversal is skipped (`std::mem::forget`) so the OS reclaims the worker address space in `O(1)` on exit.
4. **Zero extra listeners and zero inherited locks or credentials:** The genesis child never binds sockets or touches `daemon.lock` / `daemon.json`, redirects `stdout` to null (protecting MCP stdio framing), uses `env_clear()` with an explicit non-secret allowlist (stripping `KET_HOME`, `KET_DAEMON_TOKEN`, `KET_WEBHOOK_SECRET`, `KET_REMOTE_*`, `KET_OIDC_TOKEN`, `KET_SERVER_ADMIN_TOKEN*`, `KET_SIGNING_KEY`, `KET_ENCRYPTION_KEY`, `KET_PLUGIN_TOKEN_*`, etc.), and falls back to in-process authentication only in the rare case where `.ket/config.json` already pins external plugins requiring `KET_HOME` trust-anchor verification.
5. **Cross-platform descendant reaping & cancellation:** `ket_lang::sandbox::ManagedChild` isolates the child in its own Unix process group (`process_group(0)` + `nix::sys::signal::killpg` on cancel/drop) on Linux/macOS and a `kill_on_close(true)` Win32 Job Object (`win_custody::Job` + explicit stdio handles) on Windows, paired with a parent-held stdin lifeline pipe (`KET_GENESIS_PARENT_LIFELINE=1`) so abrupt parent death triggers immediate child cancellation and language-worker retirement (`RetireWorkersGuard`).

## 3. Reproducible Before/After Measurements

### Environment & Protocol

- **Host:** Linux x86_64 (`glibc 2.43`), read-only pinned fixtures (`rust-lang/rust@4b4d4d66`, 260,548 nodes; `elastic/kibana@ad7284e4`, 442,527 nodes) copied to disposable disk-backed scratch directories (`target/scratch-378`, avoiding `/tmp`).
- **Build:** `rustc 1.101.0`, `dev` profile (`opt-level=0`, `debug=0`, dependencies and `ket-core`/`ket-crypto` at `opt-level=2`) on commit `47f9e48` (including `#447` Linux glibc arena & staged worker bounds).
- **Runner:** `benchmarks/fresh-retention/run.py --profile full --idle-secs 15` (`ket_search` first search -> 100 warm searches -> file-filtered search -> plain & contextual `ket_read` -> `ket_metrics` -> 15 s idle).

### Fresh vs. Reopened Foreground MCP & Standalone CLI Exit

| Fixture | Variant | First Search (ms, dev) | Process-Tree Peak RSS (MiB) | Host Lifetime `VmHWM` (MiB) | Idle 15 s Main RSS (MiB) | Idle 15 s PSS (MiB) | Idle 15 s Anon / `Private_Dirty` (MiB) | Live Attributed (MiB) | Surviving Descendants |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **Rust** (`260,548` nodes) | BEFORE Fresh `ket serve` | 61,465.9 | 2,050.92 | 2,031.09 | **1,396.84** | 1,394.22 | 1,350.98 | 8.70 | 0 |
| **Rust** | **AFTER Fresh `ket serve`** | 64,260.1 | 2,085.07 (main 27.19 + child 2,039.41) | **58.07** | **56.94** (-95.9%) | **54.41** | **13.89** (-99.0%) | 8.70 | 0 |
| **Rust** | Reopen `ket serve` | 132.95 | 55.94 | 57.36 | 55.94 | 53.53 | 13.88 | 8.70 | 0 |
| **Rust** | Standalone `ket ingest` | 49,878.0 | 1,336.06 | — | **0.00** (exited) | **0.00** | **0.00** | 0.00 | 0 |
| **Kibana** (`442,527` nodes) | BEFORE Fresh `ket serve` | 67,964.3 | 5,785.91 | 5,784.23 | **3,441.19** | 3,438.64 | 3,394.89 | 7.20 | 0 |
| **Kibana** | **AFTER Fresh `ket serve`** | 86,920.0 | **4,992.98** (main 27.03 + child 4,918.88) | **85.66** | **58.41** (-98.3%) | **55.90** | **16.05** (-99.5%) | 7.20 | 0 |
| **Kibana** | Reopen `ket serve` | 387.99 | 58.65 | 86.36 | 58.65 | 56.26 | 16.03 | 7.20 | 0 |
| **Kibana** | Standalone `ket ingest` | 28,184.9 | 2,228.30 | — | **0.00** (exited) | **0.00** | **0.00** | 0.00 | 0 |

### Summary Against `#377` / `#378` Targets

- **15 s idle RSS target (`64 MiB`) & ceiling (`128 MiB`):** **MET** for both fresh Rust (`56.94 MiB`, PSS `54.41 MiB`) and fresh Kibana (`58.41 MiB`, PSS `55.90 MiB`), matching reopened servers within `~1 MiB` (`0.01–0.02 MiB` anonymous delta) even in an unstripped dev binary (`~42 MiB` `RssFile`).
- **Standalone residue:** `0.00 MiB` (natural process exit, zero background listeners or workers).
- **Added startup overhead:** Reopen cost is `132.95 ms` (Rust) / `387.99 ms` (Kibana) in unoptimized `dev` builds (`65.2 ms` Rust / `178.9 ms` Kibana in release per `benchmarks/resources/BASELINE.md`), plus `~5–15 ms` child spawn, offset by skipping in-process `drop(graph)` and redundant child-side `.kgraph`/search reopen. Reopened startup adds only two `stat` checks (`< 0.1 ms`).

## 4. Tradeoffs, Honest Gaps & Follow-Ups

1. **Dev-profile shared-host timing variance:** Measurements above ran in `dev` (`opt-level=0`, `debug=0` for workspace crates) on a shared Linux host rather than an idle controlled release M4 Max reference machine; release-mode `N >= 100` latency series (`fresh_rust`, `fresh_kibana`, `reopen`) remain manual/nightly under `benchmarks/resources/run.py` per `#377`.
2. **Peak ingestion memory (`2.09 GiB` Rust, `4.99 GiB` Kibana) is intentionally separate:** Child isolation eliminates 96–98% of *post-ingestion retention* and prevented overlapping parent/child heaps (cutting Kibana peak by ~793 MiB), but reducing transient peak graph construction memory on 8–16 GiB laptops belongs to `#382` (streaming fresh ingestion with bounded queues and backpressure).
3. **External plugin pins in pre-existing `.ket/config.json`:** To uphold the strict zero-inherited-credentials boundary (never passing `KET_HOME` to the genesis child), workspaces whose pre-existing `.ket/config.json` pins custom external plugins fall back to in-process trust-anchor verification. Standard repositories and signed `ket.plugins.json` contracts run fully in the isolated child.
4. **Bounded MCP `ket_status` responses (`#457`):** While measuring `rust-lang/rust`, calling MCP `ket_status` previously materialized all 260,548 node metadata records into a single JSON array (`crates/ket-workspace/src/workspace.rs`). Resolved in `#457` by returning bounded summary metadata by default above 256 nodes (preserving small-workspace inline compatibility and authorization filtering) with `O(limit)` module-indexed pagination (`limit`/`cursor`/`includeNodes`/`summaryOnly`).
