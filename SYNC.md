# Git and native Ket sync

## Working with a Git branch

Use a trusted Git checkout and the same project root for both Git and Ket. For a new Ket store, initialize once from a clean checkout at the common base. Keep `.ket/` out of Git, including the local private key. A separate store outside the checkout is convenient.

```sh
ket init ./project --store ../ket-store
ket git-import ./project ./project --store ../ket-store
ket git-import ./project ./project --store ../ket-store --remote origin --branch main
ket git-sync ./project ./project --store ../ket-store --remote origin --branch main
```

An existing Ket workspace can also use a separate checkout. Omit `--store` when the source directory already contains the Ket store. To start with a new local Git repository, run `ket git-export <src-dir> <git-dir>`. It creates a commit only when the tree changes and fast-forwards the checkout. Configure a remote and publish the initial branch with Git before running `git-sync`.

- `git-import` reads local HEAD by default. Use `--branch` for a local branch or `--remote` to fetch a configured remote branch (default `main`). Git credentials and branch permissions apply.
- The first import compares committed files against Ket genesis. Later imports compare the last synchronized tree with the incoming tip. One cursor per checkout in `.ket/git-*.json` records the SHA, Frontier ID, and Git-side semantic base. Use a separate checkout for each independent branch. Rewritten history stops the import.
- The bridge aligns symbols by language and kind, then unique module/name, name, body and signature matches. Ambiguous unmatched symbols become removals and additions. The bridge remaps references, edges and signatures and records source layout changes in the signed patch. The import intent identifies the Git range and base Frontier. The local signing key (any active enrolled principal holding `canSyncRemote`) signs the import under its existing capability policy.
- Changes to separate symbols advance independently of concurrent body conflicts. Conflicting body or contract edits remain as Ket superpositions. Use [signed resolution](README.md) and repeat the command. Competing renames, moves, additions and delete/edit races return structural errors. Verification failures and pending patches block publication.
- `git-sync` defaults to `origin/main`. It fetches, imports and verifies the Frontier, then pushes only a changed tree with a normal fast-forward push. Git receives the Frontier ID, graph root and signed log tip in the commit message. A rejected push can be retried. The working files, local branch and index stay untouched. Use Git to update the checkout when ready.
- Ket language adapters determine which source files are represented. Only changed projections are written on sync. Other tree entries, including binary files and links, stay in Git. A changed module uses the adapter's formatting. Use UTF-8 paths and keep reserved directories such as `.ket` out of the committed tree.

## Native filesystem transport

```sh
ket push ./src /shared/project.ket
ket pull ./empty-replica /shared/project.ket
ket open ./empty-replica ./review
```

Use a dedicated, trusted directory outside the project. Push requires an active enrolled signing key holding `canSyncRemote` (granted by default to the operator key from `ket init` and delegatable to any agent via `ket policy set <actor> --can-sync-remote true`). Pull into an empty directory to bootstrap a read-only replica. An empty key registry trusts the first signed inventory from this directory. Subsequent pulls require a known signer and reject key substitutions. Protect access to the store as you would protect access to the entire project history. Only public keys are replicated. Local private keys, capability policies, webhook configuration and working files stay local.

Protocol v1 stores immutable JSON objects under `objects/<first two hex digits>/<SHA-384>.json`. A signed `HEAD` contains the signer ID, inventory digest and ML-DSA-87 signature over `ket-sync-v1:<digest>`. The inventory links genesis and latest checkpoint manifests, public keys, frontier boundaries, and the ordered addresses of the signed audit entries. Each entry carries the causal patch ID, parents and operations, so it doubles as the DAG node. Checkpoint headers address individual semantic node blobs. Binary assets use their own SHA-384-addressed .bin objects. Sequential packs are rebuilt locally.

Push serializes writers via exclusive creation of `LOCK` and publishes HEAD last by atomic replacement. After an interrupted process, check that no writer is active before clearing a stale lock. Pull checks object hashes, signatures, the log chain, checkpoint roots and replayed graph before advancing. Both commands require a settled history without excisions and reject divergent histories. The transport supports bootstrap and fast-forward replication on a local or mounted filesystem. Network daemons and merging divergent native logs are outside v1.

## Reviewing and merging unclaimed text

An unsupported source file such as `lib.zig` or an extensionless `Buildfile` keeps its Asset ID. Use `ket diff lib.zig` for a unified working diff. Use `ket diff lib.zig --format json` to read `unifiedDiff`, an active conflict's `textMerge` plan, or a `textUnavailable` reason. No Git executable or language plugin is needed.

Sync a dirty lens normally. Ket preserves its original file base. When landing a batch with one two-writer text conflict, the client can sign a separate resolution if the merge is clean and the current signer is the eligible local owner. The original signed edits remain in history. The selected landing Track, actor capabilities, approval requirements, witness checks and escalation rules still apply. A remote sync escalates a collision to an independent resolver even when the lines compose cleanly. Review it and use `ket resolve lib.zig --merge` as that resolver, then sync again.

For overlapping edits, read the hunks in base order. Supply exactly one choice per hunk. The following command takes variant 1 for the first hunk and uses the exact bytes of a file for the second. Include the final newline in that file when the replacement needs one. An empty file deletes the hunk.

```sh
ket diff lib.zig
ket resolve lib.zig --merge --hunk 1 --hunk @replacement.txt
```

Use `--hunk 2` for the second displayed variant. Clean segments are retained automatically. Ket never writes display markers into the source. Whole-file resolution remains available through `--file`. A clean textual result makes no claim about parsing, types or program behavior.

### Workspace API and replay

Call `ket_resolve` with `actorId`, `nodeId`, `prepareOnly: true` and `previewText: true` to inspect an authorized plan. Keep its ordered parent IDs. Pass a single resolution mode like the following through the usual prepare, review, sign and submit flow.

```json
{
  "actorId": "resolver",
  "nodeId": "asset_example",
  "prepareOnly": true,
  "textMerge": {
    "strategy": "ket-lines-v1",
    "parents": ["p_1_a", "p_2_b"],
    "choices": [{"take": 1}, {"manual": "chosen\n"}]
  }
}
```

Use an empty choices array for a clean merge. The workspace checks the exact active parents and verifies both body writes against their recorded base nodes. A changed handler, missing base or blob, incompatible strategy, additional writer or exhausted budget leaves the variants available. Core and hosted replay apply the signed `ResolveSuperposition` with its inline body or BlobRef. They never infer text from an empty pointer body or recompute a merge. Historical roots and patch formats are unchanged.

### Eligibility and limits

The strategy accepts public, NUL-free UTF-8 including empty files, retaining BOM, whitespace, LF, CRLF and missing final newlines. The 1 MiB storage threshold only selects storage. To opt out for an exact repository-relative path, add `"opaquePaths": ["fixtures/raw.data"]` inside `superposition` in the local `.ket/config.json`. Secret and confidential nodes, environment files and key material are excluded. Assigned language and resource handlers take precedence. Never drop a required plugin to use text resolution.

Each input and result is limited to 4 MiB, 100,000 lines and 256 KiB per line. Unified display uses a 300 ms diff deadline. Merge trims common ends and compares interned lines using at most four million longest-common-subsequence cells per side. It coalesces identical edits, handles adjacent line replacements independently and groups moves and ambiguous repeated deletions conservatively. Git may group adjacent edits or align repeated lines differently. File moves and removals continue through the existing structural conflict rules.

Source adapters can reuse `ket_lang::text_merge::merge(base, first, second)` and the fixtures in `crates/ket-lang/tests/text_merge.rs`. The returned clean segments alternate with conflicts starting at one-based base lines. Call `resolve` with ordered choices. The caller owns base verification, parsing, binding and semantic verification. This operation makes no handler assignment or schema changes.

## Concurrent edits within a declaration

Two edits can share a NodeId. For example, one author changes a validation statement in `processOrder` while another changes the return statement. Ket keeps the function ID. It can also combine changes to different methods on one class.

A dirty human lens keeps public, span-indexed declaration bases under `.ket-lens/source`. The cache key includes identity, language, projection, contract and the original declaration hash. Sync checks the bytes against the manifest before splicing a proposal into the working copy. A missing base, changed context or ambiguous edit leaves the local declaration intact. Independent declarations still sync. Sync retains the original dirty base and makes no repository decision. The cache is disposable. A lens with a formatter that changed declaration bytes may have no matching base.

On land, the eligible owner of a single clean collision can sign a separate resolution automatically. For an escalated collision, an independent resolver can prepare the same proposal through `ket_resolve` or `ket_resolve_superposition`. Use the exact ordered patch IDs from the active variants.

```json
{
  "actorId": "reviewer",
  "nodeId": "fn_orders_processOrder",
  "parents": ["p_alice", "p_bob"],
  "sourceMerge": true,
  "prepareOnly": true
}
```

Review and sign `unsignedPatch` and resubmit with `prepareOnly` false and `clientSignature`. A changed parent set requires fresh preparation. Remote collisions and three or more writers retain the independent resolver requirement. Full read access, signing authority, Track approvals, capability checks and ordinary integration gates still apply. Never combine this mode with a variant selection, manual code or text choices.

The workspace verifies each signed body write against its recorded base node and checks the complete active writer set. It accepts two through eight writers. The assigned adapter's `LanguageAdapter::merge_units` hook can return ordered byte ranges, opt into line merging, or fail. Ket copies original slices including the gaps between units. TypeScript uses parser spans for function statements and class members. With different unit counts, or for Rust items parsed without structural support, Ket tries the bounded `ket-lines-v1` merge in deterministic source order. Missing handlers, unsupported lossless projection, adapter errors and competing edits to the same structural unit stop the proposal. Conflict diagnostics identify base bytes or lines when available. No persistent statement IDs are created.

A same-line class edit can therefore succeed even if Git and the line merge report a conflict. A multiline expression can conflict even if Git merges it cleanly. Repeated lines and formatting are preserved as source bytes. Parsing and binding must yield a single update with the same declaration identity, export shape and contract. The resolver rebuilds edges, spans and assumptions, checks contributed references and runs verification with all variants' witnesses. Two separate edits that each apply a discount may combine cleanly and still fail a test requiring exactly one discount. Both variants stay available for review.

The signed resolution records the base node digest in its intent and the exact variant IDs in its parents and supersession list. The signed inputs and sibling operations remain in history. Hosted replay applies the recorded graph operation without invoking the merge hook. Historical patch encodings and roots are unchanged.

## Partial change-set sync and offline history (`ket-change-set-v1`)

Default production writes remain gated on the existing per-patch format (`ket-patch-v1:`) until all rollout gates in [docs/change-sets/rollout-checklist.md](docs/change-sets/rollout-checklist.md) pass. When a repository activates `ket-change-set-v1` via a signed `FormatActivationRecord`, native filesystem sync and KetKeep (`ket-server`) use protocol v2 (`SyncInventory.version = 2`, `HEAD` signed with `ket-sync-v2:<manifest>`) and enforce monotonic downgrade protection (`PROTOCOL_DOWNGRADE_FORBIDDEN`) across pushes, pulls, partial clones, and offline bundles. Local publication must be settled under `#403` (no pending patches or tentative finality records) before any sync or offline export.

### Authenticated restricted visibility and KetKeep routes

- **Full sync (`POST /sync/push`, `GET /sync/refs`, `POST /sync/pull`, `GET /sync/objects/{hash}`):** KetKeep independently verifies `SyncHead`, `FormatActivationRecord`, every mixed v1/v2 audit entry, per-member and aggregate capability policies, co-signer separation of duties, info-flow, signed excisions, and checkpoint Merkle roots before advancing repository state. Restricted readers calling `GET /sync/objects/{hash}` for a mixed-sensitivity `LogEntryV2` are denied (`403 Forbidden`), and filtered `/sync/refs` / `/sync/pull` responses strip restricted sibling `patchId`s from `frontier_tips`, `track_heads`, and `excision_records`.
- **Authenticated partial change-set sync (`POST /sync/partial`, `GET /sync/partial`):** Evaluates live reader authentication (bearer token or `X-Ket-Cert` PoP with CRL and expiry checks) and effective visibility policy (`allowedReadModules`, `allowedSecretScopes`, `BodyOnly` contract stubs, `OpaqueScope` suppression). Returns unmodified `ChangeSetEnvelope`s, authorized `RetainedMember`s with on-demand RFC 9162 `MemberInclusionProof`s, privacy-preserving `omittedSlots` reasons (`restricted_by_policy`, `excised`, `crypto_shredded`, `absent_remote`), explicit `historyStatus.completeHistory = false` when partial (coordinating with `#386`), and `#388` proof byte metrics.
- **Offline change-set bundles (`ket-offline-bundle-v1:`):** Self-contained canonical `JCS-Ket-v1` bundles signed with ML-DSA-87 supporting full and restricted partial exports, verified completely offline with live revocation/CRL/expiry checks, monotonic format-activation ratchets, and fail-closed rejection on tampered proofs, non-canonical JSON, truncated transfers, or unsupported protocol versions.

### Unavoidable disclosures and header privacy hygiene

Because `ChangeSetHeader` is cryptographically bound across all members of a change set, an authenticated partial reader verifying a mixed-sensitivity change set offline unavoidably observes:

- `header.memberCount`, `header.author`, `header.principal`, `header.repository`, `header.baseFrontier`, `header.parents`, `header.intent`, `header.goalId`, `header.metadata`, `header.authorizationContext`, `header.applicationConstraints`, `header.membersRootSha512`, the zero-based `index` of each visible member, and the 64-byte opaque `SHA-512` Merkle sibling hashes along its audit path.
- Restricted sibling `patchId`s, payloads, `GraphOp`s, module/symbol names, witnesses, assumptions, `readDeps`, and per-member intents/metadata remain hidden behind `SHA-512` Merkle sibling hashes.

To prevent accidental leakage through shared headers, `PartialSyncDisclosurePolicy` (configurable via `PUT /v1/repos/{org}/{repo}/partial-sync-policy`) fails closed (`403 Forbidden` / `UNAUTHORIZED_PARTIAL_READ`) whenever:

1. Policy sets `allowPartialHeaderDisclosure: false` and a reader cannot view all members of a change set (KetKeep never strips or re-signs `ChangeSetHeader`), or
2. `forbidRestrictedNamesInHeader: true` (default) detects a restricted sibling `patchId`, module name, symbol name, file path, secret scope, or secret pattern in shared `header.intent`, `header.goalId`, `header.metadata`, or `header.parents`.

### Membership vs. permission to apply

A `MemberInclusionProof` proves historical membership and authorship only; it never authorizes applying a strict subset of a change set onto a live Track or Frontier. Applying a strict subset fails closed (`ATOMIC_LANDING_INCOMPLETE`) unless accompanied by explicit independent authorization (`ket-proposal-approve-v3:` with `approver != author` and distinct public key, or signed `ExcisionSyncRecord` + tombstones), verified causal dependency closure (`parents`, `readDeps`, `assumes`, and target nodes), and all-or-nothing atomic verification. Signed excision records and selective revert change sets (`ket.revertOf`) are preserved verbatim across replicas.

### Reconciling diverged mixed v1/v2 histories

Fast-forward pulls and ancestor pushes over mixed v1/v2 histories work automatically with `ket pull`, `ket push`, and `ket sync`. When local and remote mixed v1/v2 histories diverge, implicit `ket pull`, `ket sync`, and background KetKeep sync (`#416`) stop safely (`MIXED_HISTORY_DIVERGED`) without modifying local state.

To reconcile diverged mixed v1/v2 histories explicitly, pass `--reconcile`:

```sh
ket pull ./project <remote> --reconcile
ket sync --remote <remote> --reconcile
```

- **Preservation guarantees:** Explicit reconciliation keeps remote history intact as the prefix and re-chains each local diverged entry onto the verified remote tail without re-signing or mutating any `CausalPatch` or `ChangeSetEnvelope`. Original ML-DSA-87 author signatures, independent co-signatures, `changeSetId` commitments, causal dependencies (`parents`, `baseFrontier`, `assumes`, `readDeps`, intra-change-set order), and `atomic_all` multi-member groups are preserved verbatim.
- **Live authorization and policy re-evaluation:** Before committing any reconciled entry, Ket re-verifies full mixed audit-log integrity (`verify_mixed_audit_log_integrity`), monotonic `FormatActivationRecord` ratchets, live actor/co-signer revocations (local and remote CRLs, plus full-actor excisions), referenced short-lived certificate validity/revocation/expiry, effective capability policies, merged track approval rules (`require_approval`), and information-flow constraints against the post-remote graph. KetKeep independently re-verifies every pushed entry on `POST /sync/push`.
- **Fail-closed safety and zero history loss:** Reconciliation runs speculatively before mutating local state and fails closed with no partial commits and no history loss on:
  - Semantic, structural, or causal conflicts (concurrent edits to the same node, duplicate additions, broken `assumes` in either direction, stale `readDeps` in either direction, broken `persistentInvariants`, or any conflicting member inside an `atomic_all` change set — atomic groups are never split).
  - Authorization denials (`MIXED_RECONCILIATION_AUTHORIZATION_DENIED`) from revoked actors/co-signers, expired or revoked certificates, tightened capability policies, newly required track approvals without an independent co-signature, unknown target tracks, or info-flow violations.
  - Missing or excised causal dependencies (`MIXED_RECONCILIATION_DEPENDENCY_ERROR`).
  - Unsupported or conflicting protocol states: local diverged v1 entries after remote v2 format activation (`PROTOCOL_DOWNGRADE_FORBIDDEN`), conflicting `FormatActivationRecord`s (`CONFLICTING_FORMAT_ACTIVATION`), local diverged crypto-shredded entries (`MIXED_RECONCILIATION_UNSUPPORTED`), locally excised diverged entries, conflicting goals/releases, or colliding `patchId`/`changeSetId` with differing content.
- **Retries and concurrent pushes:** `ket sync --remote <remote> --reconcile` retries automatically on transient remote contention or HTTP 409 CAS races by pulling the newly advanced remote head, re-chaining the unmodified local diverged entries onto the new tail, and pushing again. Interrupted staging or pushes leave local history intact so retries converge idempotently. Deterministic conflict, authorization, dependency, or downgrade failures are never retried.
- **Per-user service (`KET_SERVICE_MODE=service`):** `ket sync --remote <remote>` and `ket sync --remote <remote> --reconcile` work over mixed v1/v2 histories through the warm per-user service without transferring private keys or falling back to standalone mode. The CLI keeps signing keys local, loads read-only mixed trust context from `.ket/`, verifies every re-chained mixed audit entry, `FormatActivationRecord`, and `ket-sync-v2:` manifest before signing `SyncHead`, and rejects unrequested mixed reconciliation or legacy `ReconciledPatch` re-signing. Standalone bridge commands (`ket pull`, `ket push`) continue to fail closed when `KET_SERVICE_MODE=service` is active.
