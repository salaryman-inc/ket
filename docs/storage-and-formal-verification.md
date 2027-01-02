# Storage, Durability & Formal Verification

A version control system is only as trustworthy as its crash recovery and its core invariants. Ket pairs an **atomic, content-addressed on-disk store** with a **machine-checked Lean 4 formal specification** that continuously cross-checks the Rust runtime.

## 1. On-Disk Store Layout (`.ket/`)

A Ket workspace keeps all repository state under `.ket/` (always kept out of Git, while private signing keys live *outside* the repo under `~/.ket/keys/<bucket>/` or `KET_HOME`):

| File / Directory | Purpose |
| --- | --- |
| `.ket/config.json` | Schema-versioned (`schemaVersion: 1`) repository configuration: registered public keys, `CapabilityPolicy` map, `AccessControl` (roles, revocations, active certs, delegation lineage), trusted CAs, test/probe settings, webhooks, and opaque `keyId` bucket pointer. Never stores private keys. |
| `.ket/log.jsonl` | Immutable append-only audit log of every committed `CausalPatch`, hash-chained with `SHA-512` and signed with `ML-DSA-87`. |
| `.ket/state.json` | Durable snapshot of Track heads, proposals, patch counter, log tip hash, pending patches/certs, superpositions, causal conflicts, and finality records. |
| `.ket/objects/` | Content-addressed `SHA-384` object store (`objects/<2-hex>/<digest>.json` for semantic nodes, `.bin` for deduplicated binary assets >= 1 MiB). |
| `.ket/checkpoints/` | Frontier checkpoint manifests, packed node bundles (`.pack`), delta-packed checkpoints, and verified prefix cache metadata for fast startup. |
| `.ket/transaction.json` | Crash-recovery publication journal used to commit `config.json`, `state.json`, `log.jsonl`, and `metrics.jsonl` atomically. |
| `.ket/lock` | OS advisory lock shared across CLI commands and the running daemon (30s busy timeout; released automatically by the OS if a process crashes). |
| `.ket/daemon.json` & `.ket/daemon.lock` | Ephemeral loopback address, PID, and bearer token for `ket daemon start`, paired with a lifetime lock so stale descriptors from crashed daemons are ignored. |

## 2. Crash-Safe Atomic Publication & Fast Startup

- **Atomic transactions (`crates/ket-daemon/src/transaction.rs`):** Before replacing workspace metadata, Ket writes sibling temp files, flushes/syncs them (and parent directories on Unix), and commits through `.ket/transaction.json`. If a process crashes mid-write, the next startup completes any committed publication automatically before reading state.
- **Torn-tail recovery vs. fail-closed corruption:** An incomplete trailing JSON line in `log.jsonl` or `metrics.jsonl` (from an abrupt power loss) is safely truncated on startup, whereas a malformed complete record, broken `SHA-512` chain, invalid `ML-DSA-87` signature, or unsupported `schemaVersion` stops startup immediately so corrupt history is never silently accepted.
- **Delta-packed checkpoints & verified checkpoint prefix cache (`crates/ket-daemon/src/object_store.rs`):**
  - Instead of re-writing every node blob on every commit, Ket writes compact **delta packs** containing only the `k` changed nodes since the last base checkpoint (automatically compacting to a full base pack when the delta chain length hits its cap).
  - Each checkpoint records a **verified prefix cache** (bound to log entry count, byte length, raw `SHA-512`, tip hash, history hash, and graph Merkle root). On startup, if the prefix matches the on-disk `log.jsonl` prefix cryptographically, Ket hydrates directly from the checkpoint and replays only the short trailing suffix — falling back strictly to full replay from genesis on any mismatch.

## 3. Auditing, Diagnostics & Recovery

Ket includes dedicated maintenance commands (`crates/ket-daemon/src/workspace/maintenance/`, `crates/ket-cli/src/maintenance/`):

- **`ket doctor`:** Inspects local toolchains (`tsc`, `cargo`, `python3`, `git`), checks private key file permissions (`0600` / Windows ACLs), checks lock status, and probes loopback daemon health without leaking secrets.
- **`ket fsck [--repair] [--tip <path>]`:** Takes the workspace lock and verifies the entire store from raw objects up:
  - Every `SHA-384` node/binary blob and checkpoint manifest Merkle root
  - Complete `SHA-512` hash chain and `ML-DSA-87` signatures for every log entry (plus optional detached `LogTipAttestation` via `--tip` or `.ket/log-tip.json` to detect whole-store rollback)
  - Causal parent validity, Track materialization, proposal invariants, and finality consistency
  - `--repair` reconstructs missing or damaged `.pack` / `latest.prefix` files and prunes corrupt non-authoritative derived indexes (`.ket/graph/`, `.ket/search/`, `.ket/witness-index.bin`, `.ket/cache/`) and stale temp/daemon runtime files *only* after all cryptographic and structural checks pass; it never rewrites or destroys corrupt authoritative evidence.
- **`ket backup` (`create` / `verify` / `inventory`) & `ket restore`:** Classifies `.ket/` entries into portable authoritative state, derived rebuildable data, machine-local runtime files, and credentials/secrets. Portable backups verify authoritative state under lock, exclude all signing secrets, caches, and runtime files by default, write a `SHA-512`-manifested snapshot atomically, and validate snapshots in an isolated staging area before atomic activation on restore. See [STORAGE.md](../STORAGE.md#portable-state-classification) for separate credential recovery and reenrollment guidance.
- **`ket migrate`:** Upgrades legacy unversioned store files to `schemaVersion: 1` inside a backed-up, rollback-safe transaction without altering signed audit payloads or touching private keys.
- **`ket recover-legacy` (`inspect` / `prepare` / `apply`):** Provides a read-only diagnostic and explicit re-review/re-signing workflow for historical stores containing pre-full-patch legacy signatures — keeping the original `.ket/log.jsonl` immutable while re-landing reviewed changes as fresh full-patch signed commits.

## 4. Machine-Checked Lean 4 Formal Specification

Ket's core mathematical rules — patch commutation, conflict isolation, capability authorization, separation of duties, attenuated delegation, taint excision, finality, migration, and storage upgrades — are not just unit-tested; they are **formally proven in Lean 4** under `spec/KetSpec/`:

| Module | What Is Formally Proven |
| --- | --- |
| `Model.lean` | Core graph, operation, superposition, principal, and signed patch definitions. |
| `Algebra.lean` | Operation pair classification symmetry, single-pair and multi-operation commutation (`applyOp_commutes`, `applyOps_commute_head`, `applyOps_reverse_eq`), namespace-uniqueness preservation, and superposition resolution coverage. |
| `Security.lean` | Scope containment (`admit_implies_node_authorized`), unauthorized `effect_net` / `effect_db` blocking across edits and resolutions, protected witness immutability, **separation of duties** (`cosigner_cannot_self_approve`), **least-privilege co-signing** (`cosigner_requires_effect_capability`, `cosigner_requires_witness_capability`), **attenuated sub-delegation** (`attenuated_child_cannot_escalate_net`, `attenuated_child_cannot_outlive_issuer`), `M / T / C` excision partitioning, **fixed-point transitive taint-closure completeness** (`taintClosure_closed_under_deps`), and short-lived cert TTL/revocation rejection. |
| `Access.lean` | Scoped repository + certificate policy intersection, active-actor enforcement, approval-gate enforcement, and non-reusable stateful LMS leaf reservation. |
| `Finality.lean` | Verified-before-publish local landing finality (no tentative publication, fail-closed blocking on failure/timeout/cancellation/missing runner, commit-time candidate & authority revalidation, legacy tentative gating), legacy tentative excision Theorem 11–14 preservation, and post-compromise security actor excision guarantees. |
| `Migration.lean` | Bottom-up bilingual cutover ordering and moving-target stale invalidation. |
| `Dependencies.lean` | Minimal transitive closure subgraph dependency pulling and effect-cone supply-chain blocking. |
| `Disk.lean` | Rejection of unsupported `schemaVersion`s, migration idempotence, and payload preservation. |
| `Agent.lean` | Client-side signing preparation and binding verification invariants. |

### Zero-Drift Differential Testing (`spec-oracle`)

Formal proofs only guarantee real safety if the production Rust implementation matches the math. `spec/Main.lean` compiles the Lean 4 specification into a native **`spec-oracle`** binary, and `cargo test --workspace` differentially fuzzes the Rust core (`ket-core` and `ket-crypto`) directly against `spec-oracle` across **600+ randomized traces** covering patch commutation, causal DAG ancestry, capability authorization, actor excision, certificate gates, and migration transitions — failing CI immediately if Rust and Lean ever diverge.
