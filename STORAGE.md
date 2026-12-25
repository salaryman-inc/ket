# Storage and recovery

Run `ket doctor [root]`, `ket fsck [root]` or `ket migrate [root]` from a workspace or pass the directory containing `.ket/`. Stop writers before maintenance. These commands work without a running daemon.

## Diagnose the machine

`ket doctor` reports tool discovery for TypeScript, Rust, Python 3 and Git. It checks the root project's TypeScript installation and Python virtual environment, `KET_TSC_CMD`, `KET_PYTHON_CMD` and `PATH`. Discovery does not execute project code or prove that a compiler works. Ket's witness runner scrubs the environment and enforces a timeout. The OS sandbox helper check reports installation only. Use a separate VM for untrusted builds.

Check warnings about private key mode bits on Unix or access control entries on Windows. Restrict private keys to the signing account. Never share key files or daemon tokens. A persistent `.ket/lock` is normal. The OS releases it when a writer exits. Wait for a busy writer and never delete its lock file. Doctor checks the registered loopback address and daemon lock when available. Without registration it probes the default port 4173, which may belong to another workspace. It sends no credentials. Warnings are informational.

## Verify history before recovery

`ket fsck` takes the workspace lock and reads files directly. It never ingests working files, finishes a pending transaction, or truncates a torn log. A pending transaction must first be recovered by normal startup. Preserve a copy of the store before attempting recovery.

- Every object, including unreferenced binary assets, must have the expected SHA-384 address. Every checkpoint header must match its object. A graph built from those objects must reproduce the manifest Merkle root and pack contents.
- Each log entry must match the SHA-512 chain and carry a valid ML-DSA-87 patch signature for a registered public key. The audit checks causal parents, recorded frontier batches, replay from genesis, environment references, previews and recorded finality against excisions. Historical checkpoints predating an excision retain their own object and pack checks. Their original excision sets are unavailable for replay.
- A detached `LogTipAttestation` generated with `PatchLogStore::sign_tip` can be checked with `ket fsck --tip /trusted/path/tip.json`. An existing `.ket/log-tip.json` is also checked. The signer must be registered and the signed count and hash must match the **current** tip. Keep trusted attestations separately and refresh them after new landings. Without one, fsck reports its absence. A self-consistent local store alone cannot prove that an entire repository or its trust roots have never been replaced or rolled back.

On failure the command returns a non-zero status. `ket fsck --repair` reconstructs only missing or damaged `.pack` files after all other checks succeed. It refuses an unsupported schema. Restore missing objects, corrupt manifests or damaged signed history from a known-good backup. Never edit, re-sign, or truncate the log to make verification pass.

## Upgrade the disk format

`schemaVersion` is 1 for JSON documents and each record in nonempty JSONL files. This includes configuration, state, transactions, checkpoints, packs, metrics, Git cursors and the in-place `.ket-lens/manifest.json`. The config's older `version` must also be 1. An absent schema field denotes legacy data. Unknown versions require a compatible Ket binary. Empty streams have no records. Lock files are OS synchronization handles.

`.ket/objects/schema.json` versions the raw object namespace. SHA-384 covers the exact JSON node or binary bytes used by native sync. Adding fields inside these immutable payloads would change their addresses. Likewise, the lens manifest versions its SHA-512-addressed raw base files. Disk headers are outside canonical signed patches and remote protocol payloads.

`ket migrate` verifies the store, backs up changed metadata under `.ket/migration-backup-*`, and atomically replaces individual files. Headers are inserted around existing fields without reserializing signed history. New private key files have version headers. Migration validates legacy key files and leaves their bytes, access controls and counters untouched. Private keys and ephemeral daemon credentials never enter the backup. Never restore stale LMS counters. A write failure triggers rollback. If the process dies, legacy and versioned records can coexist safely. Run `ket migrate` again to complete the upgrade. An already current store needs no additional backup. Detached lens manifests are upgraded when saved.

The [Lean model](spec/KetSpec/Disk.lean) proves rejection of unsupported versions, idempotence and preservation of the ordered payloads of successful upgrades. File durability and cryptographic verification are exercised by Rust tests.
