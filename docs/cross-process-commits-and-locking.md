# Cross-Process Commits, Locking, and Recovery

Ket supports concurrent standalone writers operating on independent lenses that share one `.ket/` store without requiring automatic daemon promotion. Lenses isolate working files and manifest metadata, while the shared `.ket/` store coordinates commits, sync, GC, and crash recovery using OS advisory locks, optimistic snapshot verification, redo journaling, and idempotent submission identifiers.

## Global Lock Hierarchy

To prevent deadlocks across standalone CLI processes, MCP servers, optional local daemons, `ket sync`, `ket gc`, and offline maintenance (`ket fsck`, `ket migrate`), locks **must always be acquired in strictly ascending level order** and never inverted:

| Level | Lock File(s) | Scope | Rules |
| --- | --- | --- | --- |
| **1** | `<lens>/.ket-lens/lock` (`LensLock`) | Single lens working tree, `.ket-lens/manifest.json`, `.ket-lens/reads.json`, `.ket-lens/pending-submission.json` | Independent lenses lock distinct inodes and never block each other. Never acquire two different lens locks at once. Never acquire while holding Level 2–4. |
| **2** | `.ket/daemon.start.lock`, `.ket/daemon.land.lock` | Optional daemon startup and daemon HTTP land serialization | Only used when routing through a local daemon. Never acquired while holding Level 3–4. |
| **3** | `.ket/lock` (`WorkspaceLock`) | Shared `.ket/` store commit serialization: `transaction.json`, `config.json`, `state.json`, `log.jsonl`, `log.klog`, `metrics.jsonl`, `migrations.json`, checkpoints, GC mark/sweep/compaction | **Release before check verification, lens projection, dependency sync, or remote transfer I/O** (`ket check`, `ket land`, `ket sync`, `ket lens spawn`, `ket open`, `ket deps`). Capture an immutable revision-consistent snapshot under a brief lock, release `.ket/lock`, and revalidate `SnapshotToken` / authority under lock before committing effects. Never held while acquiring Level 1 or Level 2. |
| **4** | `.ket/webhook_outbox.lock`, `.ket/lenses.lock`, `.ket/probes.lock`, `<lms-key>.lock`, `<remote>/LOCK` | Auxiliary store sub-locks and remote push leases | Leaf locks only. Never acquire Level 1–3 while holding any Level 4 lock. |

### Cross-Platform Lock-File Invariants (Linux, macOS, Windows)

- **Never unlink lock files:** All processes open the same persistent path (`O_CREAT | O_RDWR`, no truncate) and synchronize via `std::fs::File::try_lock()` (`flock` on Unix, `LockFileEx` on Windows). Unlinking a lock file breaks inode identity across processes and causes sharing violations on Windows.
- **Symlink refusal:** Both `WorkspaceLock` and `LensLock` inspect `symlink_metadata` and refuse symlinked lock files or `.ket-lens` directories fail-closed.
- **Automatic release on crash:** Closing the file handle or process death (including `SIGKILL` or Windows `TerminateProcess`) immediately releases the OS advisory lock so subsequent writers and readers recover cleanly without manual lock deletion.

## Three-Phase Optimistic Commit Protocol

Standalone `land_human_lens_with_options`, standalone `KetWorkspaceServer::call_tool` (`ket_land`, `ket_edit`, `ket_solve`, `ket_resolve`), and the HTTP daemon execute verification-bearing commits in three phases:

1. **Phase 1 — Plan against a consistent snapshot (brief Level 3 `.ket/lock`):**
   - Acquire `.ket/lock`, recover any pending `.ket/transaction.json`, and reload state if the on-disk revision changed.
   - Check authoritative history for an already-committed or active submission matching `(actorId, ket.operationId)` before doing redundant work.
   - Plan edits against the consistent snapshot (`SnapshotToken`: `disk_revision`, `frontier_id`, `frontier_index`, `patch_counter`, `authority_fingerprint`, `log_entry_count`).
   - If planning stages binary `BlobRef` chunks or chunk manifests into `.ket/objects/chunks/`, acquire a durable `UploadLeaseGuard` (`.ket/gc/leases/<lease_id>.json`) **before releasing `.ket/lock`** so concurrent `ket gc --grace-secs 0` treats those chunks as live.
   - Persist `.ket-lens/pending-submission.json` (for lens lands) with the operation ID and input fingerprint.
   - Release `.ket/lock`.

2. **Phase 2 — Expensive verification outside `.ket/lock`:**
   - Execute typechecking, witnesses, project test runners, and custom verifiers against the immutable candidate snapshot with **zero `.ket/lock` held**.
   - Other standalone processes on independent lenses can read, plan, verify, and even commit concurrently while this runs.
   - Future isolated candidate verification (#403) plugs directly into this detached verification phase using `SnapshotToken` and `CommitRetryPolicy`.

3. **Phase 3 — Recheck and atomic publish (brief Level 3 `.ket/lock`):**
   - Re-acquire `.ket/lock`, recover any pending transaction, and reload if disk changed.
   - Re-check idempotency (`ket.operationId`) in case an identical submission landed concurrently.
   - Re-check `SnapshotToken` (`matches_snapshot_token`):
     - If the frontier, disk revision, patch counter, authority fingerprint, or log length moved, **reject the stale verification result** (never commit a check computed against an older frontier), release `.ket/lock`, sleep bounded jittered backoff, and retry up to `CommitRetryPolicy::max_retries`.
     - If retries are exhausted, surface structured contention (`CommitContention` / `LensLandStatus::Contention` / `"status": "contention"`) rather than holding `.ket/lock` across slow verification or looping indefinitely.
   - Re-check causal assumptions, structural/superposition conflicts, and **actor authority** (`resolve_actor_authority` + `authorize`) fresh under `.ket/lock` — catching short-lived certificate expiration, revocation, CRL updates, and capability changes that occurred during Phase 2.
   - Publish atomically via `Transaction::commit` (redo journal `.ket/transaction.json` -> atomic replace / suffix append -> fsync -> retire journal -> directory sync) and persist checkpoint, then release `.ket/lock` and drop `UploadLeaseGuard`.

4. **Phase 4 — Per-lens reconciliation (Level 1 `.ket-lens/lock` only):**
   - After `.ket/lock` is released, reconcile working files and `.ket-lens/manifest.json` from the snapshotted frontier, clear `.ket-lens/reads.json` on landed edits, and retire `.ket-lens/pending-submission.json`.

## Preventing Lost Updates Across Land, Sync, GC, and Recovery

- **Active daemon ownership** is checked by default. Neither `ket land` nor `ket sync` starts a daemon. Both commands coordinate with a healthy owner and return `E_SERVICE_UNAVAILABLE` (exit code 7) if the owner is starting, shutting down, or unreachable while holding the lock.
- **Land vs. Land (independent lenses):** Each lens holds only its own Level 1 `.ket-lens/lock`. Disjoint edits verify in parallel outside `.ket/lock`; the second writer detects the moved frontier, re-plans against the fresh frontier while preserving its lens manifest's true `base_frontier`, and commits cleanly. Incompatible edits produce explicit `Superposition`, `CausalConflict`, or `StructuralConflict` outcomes without clobbering prior commits.
- **Land vs. Sync (same lens):** Both `ket land` and `ket sync` acquire Level 1 `<lens>/.ket-lens/lock` before mutating lens files or `.ket-lens/manifest.json`, and `ket sync` snapshots the store under Level 3 `.ket/lock` and drops both `.ket/lock` and daemon/service workspace locks before reconciling lens files or refreshing `.ket-lens/conflicts.json`.
- **Check, Lens Spawn, Open, and Deps:** `ket check` (`prepare_dry_check_human_lens`), `ket lens spawn` (`LensProjectionSnapshot`), `ket open`, and `ket deps` (`DependenciesSnapshot`) capture an immutable, revision-consistent snapshot (including actor authority preflight and referenced historical frontier graphs) under a brief Level 3 `.ket/lock` and release both `.ket/lock` and daemon/service workspace mutexes before file ingestion, verification, lens materialization, or package-manager execution.
- **Idle Daemon Freshness Poller:** An active daemon's background freshness poller checks the lock-free `WorkspaceDirFingerprint`, absence of `.ket/transaction.json`, and absence of active superpositions before acquiring `.ket/lock` or `self.writer`, avoiding periodic lock contention when `.ket/` is unchanged while still refreshing promptly on external commits.
- **Land vs. Remote Sync:** `remote::push` / `remote::push_url` capture the signed bundle inputs under a brief snapshot lock and release `.ket/lock` before signing callbacks, remote locks, and object upload. `remote::pull` / `remote::pull_url` verify inventory and stage remote objects in a temporary local store outside `.ket/lock`, re-acquire `.ket/lock`, revalidate `SnapshotToken` and authority fresh under lock (retrying on stale snapshots), and commit atomically. `remote::sync_with_retries` and `remote::sync_url_with_options` refresh local `.ket/` state via `lock_current()` at the start of every retry iteration and retry on transient local/remote contention (`stale workspace`, `workspace busy`, `contention`, HTTP 409) so concurrent local commits are never missed or overwritten.
- **Remaining serialization** — Diverged remote pulls still verify rebased patches under the commit lock (#531). Remote transfers and some mutating requests can also hold the service workspace mutex (#532).
- **Land vs. GC:** Staged binary `BlobRef` chunks are protected by `UploadLeaseGuard` while verification runs outside `.ket/lock`. `run_local_gc_locked` also scans `.ket/lenses.json` to keep registered lenses' `lazy_assets` pinned as live roots, and recovers (or fails closed in `--dry-run`) any pending `.ket/transaction.json` **before** computing reachability so GC never deletes objects belonging to an interrupted commit.

## Uncertain Submissions and Ownership Transitions

Every lens landing and every MCP `ket_land` / `ket_edit` / `ket_resolve` call with `operationId` binds `"ket.operationId"` into the signed `CausalPatch.metadata`:

| Crash / Interruption Point | Durable Store State | Lens State | Recovery & Retry Outcome |
| --- | --- | --- | --- |
| **Before `transaction.json`** (e.g. killed during Phase 2 verification) | No log entry for `ket.operationId`; any `UploadLease` expires after TTL | `.ket-lens/pending-submission.json` retains `operationId` and input fingerprint | `inspect_submission` returns `NotFound`. Retrying `ket land` reuses `operationId`, verifies, commits cleanly, and clears `pending-submission.json`. |
| **Mid-publication** (`transaction.json` on disk; `state.json` missing or torn `log.jsonl` tail) | `Transaction::recover_with_key_home` verifies trust anchors & signatures, replays redo journal idempotently, retires `transaction.json`, and sweeps stale staging directories | `.ket-lens/pending-submission.json` still present; `manifest.json` at old frontier | Next reader/writer finishes publication under `.ket/lock`. Retrying `ket land` finds `SubmissionState::Committed` by `ket.operationId`, skips duplicate commit, reconciles `manifest.json`, and reports `reconciled: true`. |
| **After store publication, before lens manifest update** (including after `ket gc --compact` seals `log.jsonl` into `log.klog`) | Committed entry exists in `.ket/log.jsonl` tail or sealed `.ket/log.klog` archive (or `active_superpositions`) | `.ket-lens/pending-submission.json` present; `manifest.json` still at old frontier | Retrying `ket land` (or `reconcile_lens_submission`) searches both `log.jsonl` and `log.klog`, verifies semantic payload equivalence, reconciles `manifest.json` without creating a duplicate patch or self-superposition, and reports `reconciled: true`. |
| **Conflicting reuse of `operationId`** | Existing entry committed/queued with different semantic payload | Caller passes same `--operation-id` for different edits | Rejected fail-closed with `operation_id_conflict`. |
