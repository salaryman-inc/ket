# Storage and recovery

Run `ket doctor [root]`, `ket fsck [root]` or `ket migrate [root]` from a workspace or pass the directory containing `.ket/`. Stop writers before maintenance. These commands work without a running daemon.

## Diagnose the machine

`ket doctor` reports tool discovery for TypeScript, Rust, Python 3 and Git. It checks the root project's TypeScript installation and Python virtual environment, `KET_TSC_CMD`, `KET_PYTHON_CMD` and `PATH`. Discovery does not execute project code or prove that a compiler works. For witness execution, `ket doctor` runs a live runtime probe of OS-level sandbox primitives (`bwrap`/`unshare`/`prlimit` on Linux, Seatbelt `sandbox-exec` on macOS, Win32 AppContainer and Job Objects on Windows) and reports network, filesystem, resource-limit, and kill-on-close availability. When required isolation primitives are unavailable, witness execution fails closed unless explicitly overridden with `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`.

Check warnings about private key mode bits on Unix or access control entries on Windows. Restrict private keys to the signing account. Never share key files or daemon tokens. Persistent `.ket/lock` and `<lens>/.ket-lens/lock` files are normal. The OS releases them when a writer exits. Wait for a busy writer and never delete lock files. See [Cross-Process Commits, Locking, and Recovery](docs/cross-process-commits-and-locking.md) for the full 4-level lock order, optimistic verify-outside-lock protocol, upload leases, and uncertain-submission recovery rules. Doctor checks the registered loopback address and daemon lock when available. Without registration it probes the default port 4173, which may belong to another workspace. It sends no credentials. Warnings are informational.

## Verify history before recovery

`ket fsck` takes the workspace lock and reads files directly. It never ingests working files, finishes a pending transaction, or truncates a torn log. A pending transaction must first be recovered by normal startup. Preserve a copy of the store before attempting recovery.

- Every object, including unreferenced binary assets, must have the expected SHA-384 address. Every checkpoint header must match its object. A graph built from those objects must reproduce the manifest Merkle root and pack contents.
- Each log entry (across both the optional sealed binary archive `.ket/log.klog` and the append-only tail `.ket/log.jsonl`) must match the SHA-512 chain and carry a valid ML-DSA-87 patch signature for a registered public key. The audit checks causal parents, recorded frontier batches, replay from genesis, Track references, proposals and recorded finality against excisions. Historical log entries signed prior to the `targetEnv` → `targetTrack` rename continue to verify offline without rewriting history. Historical checkpoints predating an excision retain their own object and pack checks. Their original excision sets are unavailable for replay.
- A detached `LogTipAttestation` generated with `PatchLogStore::sign_tip` can be checked with `ket fsck --tip /trusted/path/tip.json`. An existing `.ket/log-tip.json` is also checked. The signer must be registered and the signed count and hash must match the **current** tip. Keep trusted attestations separately and refresh them after new landings. Without one, fsck reports its absence. A self-consistent local store alone cannot prove that an entire repository or its trust roots have never been replaced or rolled back.

On failure the command returns a non-zero status. `ket fsck --repair` reconstructs only missing or damaged `.pack` files after all other checks succeed. It refuses an unsupported schema. Restore missing objects, corrupt manifests or damaged signed history from a known-good backup. Never edit, re-sign, or truncate the log to make verification pass.

## Compact history and reclaim storage

Steady-state landings omit already-committed patches from `.ket/state.json`'s `patchCatalog` (reconstructing them from the authoritative signed log), store index references in `.ket/checkpoints/latest.prefix` rather than duplicating full signed patches, and publish cumulative base-relative delta checkpoints while pruning unpinned superseded intermediate checkpoints.

Run `ket gc --compact --grace-secs 0` (or omit `--grace-secs 0` to keep the default 1-hour two-phase grace window) to perform full repository maintenance analogous to `git repack -ad`:

- Seals committed `.ket/log.jsonl` entries losslessly into `.ket/log.klog` (`KETL1`, raw decoded ML-DSA-87 signatures alongside zstd-compressed patch JSON blocks and a trailing `SHA-512` checksum) while keeping `.ket/log.jsonl` as an `O(1)` append-only tail for subsequent landings.
- Packs remaining live loose public node blobs into zstd-compressed `.ket/objects/packs/*.kpack` archives while keeping confidential and secret nodes loose for independent per-scope crypto-shredding.
- Prunes unpinned intermediate checkpoints (always preserving `genesis`, `latest`, and release/provenance-pinned frontiers) and prunes stale entries from the non-authoritative `.ket/cache/` directory.

Historical checkout, offline `ket fsck`, `log-tip.json` attestations, replay from genesis, and native remote sync remain fully intact after compaction.

## Upgrade the disk format

`schemaVersion` is 1 for JSON documents and each record in nonempty JSONL files. This includes configuration, state, transactions, checkpoints, packs, metrics, Git cursors and the in-place `.ket-lens/manifest.json`. The config's older `version` must also be 1. An absent schema field denotes legacy data. Unknown versions require a compatible Ket binary. Empty streams have no records. Lock files are OS synchronization handles.

`.ket/objects/schema.json` versions the raw object namespace. SHA-384 covers the exact JSON node or binary bytes used by native sync. Adding fields inside these immutable payloads would change their addresses. Likewise, the lens manifest versions its SHA-512-addressed raw base files. Disk headers are outside canonical signed patches and remote protocol payloads.

`ket migrate` verifies the store, backs up changed metadata under `.ket/migration-backup-*`, and atomically replaces individual files. Headers are inserted around existing fields without reserializing signed history. New private key files have version headers. Migration validates legacy key files and leaves their bytes, access controls and counters untouched. Private keys and ephemeral daemon credentials never enter the backup. Never restore stale LMS counters. A write failure triggers rollback. If the process dies, legacy and versioned records can coexist safely. Run `ket migrate` again to complete the upgrade. An already current store needs no additional backup. Detached lens manifests are upgraded when saved.

The [Lean model](spec/KetSpec/Disk.lean) proves rejection of unsupported versions, idempotence and preservation of the ordered payloads of successful upgrades. File durability and cryptographic verification are exercised by Rust tests.

### Upgrading from pre-Track (`environments` / `promote`) configs

Ket enforces a clean break for public Track configuration and policy names and rejects unsupported legacy keys fail-closed (`environments`, `promotesFrom`, `canApproveEnvs`, `allowedEnvs`, `requireOnPromoteEnvs`) so restrictions are never silently dropped on load. Historical `.ket/log.jsonl` signatures remain verifiable offline without modifying log history. See [Tracks, Proposals & Workflows — Upgrading from Environments & Promote](docs/tracks-proposals-and-workflows.md#6-upgrading-from-environments--promote) for the complete field-by-field migration guide.

## Recover legacy request-signed history

Pre-#66 clients could submit a signature over only `actor/module/code` (`ket-client-edit-v1:...`) rather than the complete typed `CausalPatch`. Those entries fail full-patch verification in `ket log`, `ket fsck`, native sync and `ket git-export` because authorization for the full patch (parents, assumptions, witnesses and operations) cannot be inferred after the fact. Never edit or rewrite `.ket/log.jsonl` in place to make verification pass.

1. **Inspect read-only:** Run `ket recover-legacy inspect [root]` (add `--json` for structured output). This reads `.ket/` without modifying any files and reports the longest verified prefix, legacy request-signed entries, other unverified entries, and later entries that depend on them.
2. **Back up and recover the verified prefix:** Run `ket recover-legacy prepare [root] --out <recovered-dir> --backup <audit-backup-dir>`. This keeps the original workspace and `.ket/log.jsonl` immutable, saves an audit backup (excluding private keys), initializes `<recovered-dir>` strictly at the last verified prefix, verifies `<recovered-dir>` with `ket fsck`, and stages every post-prefix entry with its diff in `<recovered-dir>/.ket-recovery/review.json`. Unverified entries are never automatically trusted or applied.
3. **Re-review and explicitly re-sign:** Inspect `<recovered-dir>/.ket-recovery/review.json`. For each change you approve, re-sign and land it as a fresh full-patch signed commit with `ket recover-legacy apply <recovered-dir> --entry <patch-id>` (pass `--key-file <path>` if signing with a specific enrolled principal's key). Omit entries you choose to reject.
4. **Verify:** Run `ket fsck`, `ket log`, and `ket git-export` on `<recovered-dir>` and archive the original store and audit backup.
