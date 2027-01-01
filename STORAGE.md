# Storage and recovery

Run `ket doctor [root]`, `ket fsck [root]`, `ket backup ...`, `ket restore ...` or `ket migrate [root]` from a workspace or pass the directory containing `.ket/`. Stop writers before maintenance. These commands work without a running daemon or service registry.

## Portable state classification

Authoritative repository data lives under `.ket/` and survives removal of the local daemon/service, lens/workspace registries, and all rebuildable caches. Inspect a workspace's exact breakdown read-only with `ket backup inventory [root] [--json]`.

| Class | Locations | Included in portable backups? | Survival & recovery |
| --- | --- | --- | --- |
| **Portable authoritative state** | `.ket/config.json`, `.ket/state.json`, `.ket/log.jsonl`, `.ket/log.klog`, `.ket/objects/` (loose blobs, `.bin`, `packs/*.kpack`, `chunks/**`, `schema.json`), `.ket/checkpoints/genesis.json` and verified `checkpoints/*.json` manifests, `.ket/keyring.json`, `.ket/migrations.json`, `.ket/plugins.lock.json`, `.ket/metrics.jsonl`, `.ket/log-tip.json`, `.ket/releases/`, `.ket/provenance/`, `.ket/git-*.json`, `.ket/webhook_outbox.json` | **Yes** (explicit allowlist) | Sufficient to verify all signatures, replay history from genesis, enforce permissions/tracks, and reconstruct every historical frontier on a clean machine. |
| **Derived rebuildable data** | `.ket/graph/*.kgraph`, `.ket/search/` (`index.v1.bin`, `delta.v1.bin`, `seg-*.v4.bin`, legacy `seg-*.v3.bin`), `.ket/witness-index.bin`, `.ket/cache/`, `.ket/checkpoints/*.pack`, `.ket/checkpoints/latest.prefix`, `.ket/deps/`, `.ket/deps-state.json`, `.ket/gc/`, `.ket/history/`, `.ket/schema-prep/`, `.ket/verification/` | **No** | Non-authoritative acceleration data. Safely deleted, rebuilt lazily on open/query, or rebuilt/pruned by `ket fsck --repair`. |
| **Machine-local runtime files** | `.ket/lock`, `.ket/daemon.lock`, `.ket/daemon.start.lock`, `.ket/daemon.land.lock`, `.ket/daemon.log`, `.ket/lenses.json`, `.ket/lenses.lock`, `.ket/probes.lock`, `.ket/webhook_outbox.lock`, `.ket/advisory.json`, `.ket/preview-nonces.json`, `.ket/transaction.json`, `.ket/migration-backup-*`, temp staging files (`.staging-*`, `.ket-*-tmp-*`), `.ket-lens/`, `.ket-private-lens/`, OS service registrations | **No** | Host-bound runtime state. Never required to open, verify, or check out a repository on another machine. |
| **Signing secrets & credentials** | `KET_HOME/keys/<bucket>/signer-key.json`, `KET_HOME/keys/<bucket>/trust-anchor.key`, `KET_HOME/keys/<bucket>/lms-release-key.json`, `KET_HOME/agents/*`, `KET_HOME/identities/*` (OIDC sessions), `.ket/daemon.json` (loopback bearer token), and any legacy in-repo key files | **Never by default** | Kept strictly outside `.ket/` under `KET_HOME` (`~/.ket/`). Managed and recovered out-of-band; never embedded in portable repository backups. |

## Consistent backup and validated restore

All backup and restore operations stage into a sibling temporary directory and activate atomically only after full verification:

1. **Create a portable backup:** Run `ket backup create [root] --out <backup-dir> [--tip <path>] [--recover] [--json]`.
   - Acquires `.ket/lock` for snapshot consistency and verifies all authoritative objects, chunks, hash-chained `ML-DSA-87` signatures, permissions, tracks, proposals, finality, and checkpoints before copying.
   - Fails safely on authoritative corruption without modifying the source store (preserving corrupt evidence for diagnosis) and without emitting a partial backup.
   - If `.ket/transaction.json` is present from an interrupted write, pass `--recover` (or run `ket status` first) to finish atomic publication before capturing the snapshot.
   - Writes `backup-manifest.json` (`schemaVersion: 1`, `formatVersion: 1`, `containsSecrets: false`) recording `SHA-512` digests and sizes for every portable file.
2. **Verify a backup read-only:** Run `ket backup verify <backup-dir> [--tip <path>] [--json]`.
   - Validates `backup-manifest.json`, checks every file's `SHA-512` and size, rejects undeclared or secret files, and runs full offline cryptographic verification in an isolated temporary staging directory without modifying `<backup-dir>`.
3. **Restore atomically:** Run `ket restore <backup-dir> --out <target-dir> [--tip <path>] [--no-checkout] [--json]`.
   - Validates the manifest and every file into a sibling temporary staging directory, rebuilds derived checkpoint packs and prefix cache, verifies that strict `ket fsck` passes with zero errors, optionally materializes a portable working checkout (`.ket-lens/manifest.json` with no machine-local paths), and atomically renames the staged directory into `<target-dir>`.
   - Refuses to overwrite non-empty targets and fails cleanly on unavailable/disconnected mount points without creating phantom directories.

## Separate credential recovery and reenrollment

Because signing secrets are excluded from portable backups by default, restoring or copying a repository to a clean machine immediately supports full offline verification and reads (`ket fsck`, `ket status`, `ket log`, `ket checkout`, `ket track`, `ket actor list`, `ket policy show`) without a daemon or `KET_HOME`. To resume signing commits:

- **Moved directory on the same machine:** Modern `.ket/config.json` stores an opaque `keyId` pointing to `KET_HOME/keys/<keyId>/`, so moving the workspace directory preserves signing automatically. For legacy path-hashed checkouts (or custom key paths), run `ket actor reconnect-key --key /path/to/signer-key.json` or set `KET_SIGNING_KEY`.
- **Transfer to a clean machine (existing principal):** Transfer `signer-key.json` out-of-band over a secure channel, store it strictly outside the workspace with restricted permissions (`chmod 600` / owner-only Windows ACL), and run `ket actor reconnect-key --key /secure/path/signer-key.json`. Ket verifies the private key against `.ket/config.json`'s enrolled `publicKeys`, registers it under the new host's `KET_HOME`, creates a fresh machine-local `trust-anchor.key`, and re-seals `config.json` and `state.json`.
- **Lost key (reenrollment):** Generate a fresh keypair (`ket actor keygen <actor> --key <private> --public-out <pub>`), have an authorized administrator enroll `<pub>` (`ket actor add <actor> --role human --public-key <pub>`), and revoke the lost identity (`ket actor revoke <old-actor>`). Revocation retains the old public key so historical signatures remain verifiable offline.
- **Stateful LMS release keys (`lms-release-key.json`):** Never duplicate an LMS release key across hosts or restore a stale leaf counter from backup. If an LMS key is lost or its counter state is uncertain, generate and pin a new release trust root (`ket release keygen --pin`) rather than reusing one-time signatures.
- **Machine-local trust anchors (`trust-anchor.key`):** `trust-anchor.key` binds `.ket/config.json` and `.ket/state.json` against silent local tampering on a specific host and is never exported in portable backups. Workspaces with configured `remotes` or `externalPlugins` fail closed on a clean machine without a matching local trust anchor so unauthenticated remote URLs or plugin binaries are never trusted silently. After `ket restore`, inspect configured entries read-only with `ket trust inspect [--json]`, review an explicit keep/drop plan with `ket trust reanchor --approve-remote <name>|--drop-remote <name> --approve-plugin <id>|--drop-plugin <id> [--remap-plugin <id>=<new-path>] [--key <signer-key.json>] --dry-run` (or `--approve-all-remotes`/`--drop-all-remotes`, `--approve-all-plugins`/`--drop-all-plugins`), and authorize the exact configuration with `--plan <planId>` (or `--interactive` in a TTY for guided per-item approve/remap/drop decisions followed by final plan confirmation). `--remap-plugin` updates an approved plugin's local path while retaining and re-verifying the original `expectedSha512` without executing the plugin. `ket actor reconnect-key` enforces the same explicit trust-approval gate whenever unauthenticated `remotes` or `externalPlugins` are present, re-sealing `.ket/config.json` and `.ket/state.json` under the new host's `trust-anchor.key` only after explicit approval.

## Diagnose the machine

`ket doctor` reports tool discovery for TypeScript, Rust, Python 3 and Git. It checks the root project's TypeScript installation and Python virtual environment, `KET_TSC_CMD`, `KET_PYTHON_CMD` and `PATH`. Discovery does not execute project code or prove that a compiler works. For witness execution, `ket doctor` runs a live runtime probe of OS-level sandbox primitives (`bwrap`/`unshare`/`prlimit` on Linux, Seatbelt `sandbox-exec` on macOS, Win32 AppContainer and Job Objects on Windows) and reports network, filesystem, resource-limit, and kill-on-close availability. When required isolation primitives are unavailable, witness execution fails closed unless explicitly overridden with `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`.

Check warnings about private key mode bits on Unix or access control entries on Windows. Restrict private keys to the signing account. Never share key files or daemon tokens. Persistent `.ket/lock` and `<lens>/.ket-lens/lock` files are normal. The OS releases them when a writer exits. Wait for a busy writer and never delete lock files. See [Cross-Process Commits, Locking, and Recovery](docs/cross-process-commits-and-locking.md) for the full 4-level lock order, optimistic verify-outside-lock protocol, upload leases, and uncertain-submission recovery rules. Doctor checks the registered loopback address and daemon lock when available. Without registration it probes the default port 4173, which may belong to another workspace. It sends no credentials. Warnings are informational.

## Verify history before recovery

`ket fsck` takes the workspace lock and reads files directly. It never ingests working files, finishes a pending transaction, or truncates a torn log. A pending transaction must first be recovered by normal startup. Preserve a copy of the store before attempting recovery.

- Every object, including unreferenced binary assets, must have the expected SHA-384 address. Every checkpoint header must match its object. A graph built from those objects must reproduce the manifest Merkle root and pack contents.
- Each log entry (across both the optional sealed binary archive `.ket/log.klog` and the append-only tail `.ket/log.jsonl`) must match the SHA-512 chain and carry a valid ML-DSA-87 patch signature for a registered public key. The audit checks causal parents, recorded frontier batches, replay from genesis, Track references, proposals and recorded finality against excisions. Historical log entries signed prior to the `targetEnv` → `targetTrack` rename continue to verify offline without rewriting history. Historical checkpoints predating an excision retain their own object and pack checks. Their original excision sets are unavailable for replay.
- A detached `LogTipAttestation` generated with `PatchLogStore::sign_tip` can be checked with `ket fsck --tip /trusted/path/tip.json`. An existing `.ket/log-tip.json` is also checked. The signer must be registered and the signed count and hash must match the **current** tip. Keep trusted attestations separately and refresh them after new landings. Without one, fsck reports its absence. A self-consistent local store alone cannot prove that an entire repository or its trust roots have never been replaced or rolled back.

On failure the command returns a non-zero status. `ket fsck --repair` reconstructs missing or damaged `.pack` files and `latest.prefix`, and prunes corrupt non-authoritative derived indexes (`.ket/graph/*.kgraph`, `.ket/search/*`, `.ket/witness-index.bin`, `.ket/cache/*`), stale interrupted temp artifacts, and corrupt unheld `.ket/daemon.json` descriptors — strictly **after** all authoritative cryptographic and structural checks succeed. It refuses an unsupported schema and never alters or deletes corrupt authoritative evidence. Restore missing objects, corrupt manifests or damaged signed history from a verified portable backup (`ket restore`). Never edit, re-sign, or truncate the log to make verification pass.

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
