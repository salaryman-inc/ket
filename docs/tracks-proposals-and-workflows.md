# Tracks, Proposals & Workflows

In Git, teams create dozens of long-lived branches that drift out of date every time `main` moves, and testing two pull requests together requires building a throwaway integration branch. Ket replaces branches with **Goals**, **Lenses**, declarative **Tracks**, and **auto-rebasing Proposals** backed by a single live Patch DAG.

A **Track** is a named line of development with its own advancing Frontier and policies. **Land** submits new changes to a Track. **Integrate** incorporates existing changes from a Track or Proposal into a destination Track while preserving destination-only work. **Approve** authorizes a candidate under policy. Neither landing nor integrating implies deployment—deployment belongs to external systems consuming Ket's lifecycle events.

> **Implementing M1–M2 Roadmap Issues?** Several remaining lifecycle upgrades are tracked on `main` (clean breaks, no deprecated aliases):
> - Auto-managed **`ket daemon`** + `remotes.origin` ([#194](https://github.com/salaryman-inc/ket/issues/194)) and `ket clone` / `ket login` ([#212](https://github.com/salaryman-inc/ket/issues/212)).
> - First-class stored/synced **`Goal`** lifecycle (`open` → explicit `complete` → `integrated`, automatic safety regressions to `open`/`degraded`, and `ket goal abort` whole-goal excision) ([#209](https://github.com/salaryman-inc/ket/issues/209)).
>
> See [VISION.md](VISION.md) for the full target architecture.

---

## 1. Goals & Lenses Instead of Branches

A **Lens** is a coherent view over the semantic graph — a base Frontier plus a chosen set of patches:

- **Shared live Frontier:** Agents and developers read from the live graph instead of juggling 50 stale branch copies.
- **No branch drift:** Because independent patches commute algebraically, there is no serial rebase queue; unrelated work flows continuously while true collisions stay isolated on the exact colliding node.
- **Goals as Branch-Equivalent Work Units (`goalId` & `ket_story`):** Tagging patches with a `goalId` folds all commuting micro-edits, resolved superpositions, and verification outcomes for a feature into one readable causal changelog (`ket_story`). In [#209](https://github.com/salaryman-inc/ket/issues/209), goals become stored, searchable, synced records with explicit completion (`ket goal complete`), atomic integration guards, stacked-goal dependency checks, and clean throwaway experimentation (`ket goal abort` via whole-goal `M/T/C` excision).

---

## 2. Declarative Tracks & Integration Gates

Ket maintains declarative, project-configurable **Tracks** (`crates/ket-core/src/tracks.rs`) under `tracks` in `.ket/config.json` (`tracks.defaultLanding`, `tracks.defaultProposalBase`, and `tracks.definitions`), synced across `ket-server` remotes (`GET/PUT /v1/repos/{org}/{repo}/tracks`) and bounded by org-wide glob rules (`OrgTrackPolicyRule`, e.g. `prod*` / `*-prod`):

### Three First-Class Topologies

1. **Single-Track (`ket init --tracks main`):** One `main` track (`defaultLanding = defaultProposalBase = "main"`, `protected = true`) with zero unnecessary staging layers.
2. **Staged (`ket init --tracks dev,qa,prod`):** Linear pipeline (`qa.integrateFrom = ["dev"]`, `prod.integrateFrom = ["qa"]`, `prod.requireApproval = true`) enforcing ordered verification and source restrictions.
3. **Branching DAG (`ket track create` / `ket track update`):** Arbitrary acyclic integration graphs—for example `dev → qa → {us-prod, eu-prod}` or `main` plus `release-2.0`—where each track declares its own `integrateFrom`, `requireApproval`, `minVerificationTier`, `secretScope`, and `protected` flag.

```sh
# Single-Track workspace
ket init --tracks main

# Custom branching Track DAG
ket track create qa --from dev --integrate-from dev
ket track create eu-prod --from qa --integrate-from qa --require-approval true \
  --secret-scope secrets/eu-prod --protected true --init-secret-scope
ket track list
ket track show eu-prod
```

### Integration Invariants

- **Independent Track Frontiers:** Changes landed on `dev` never leak into `prod` or `eu-prod` until an authorized integration (including across restarts and checkpoints).
- **Preserve destination-only work:** `ket integrate <source> <destination>` (and MCP `ket_integrate`) merges source patches onto the destination Track's current Frontier without discarding patches that landed only on the destination.
- **Source restrictions & selective backports:** A track with non-empty `integrateFrom` rejects direct integrations from unlisted tracks and rejects proposals whose patches violate the upstream path. To selectively backport a specific fix onto a maintenance track (for example `main` → `release-1`, where `release-1` declares `integrateFrom: ["main"]` and `requireApproval: true`, while `main` does **not** list `release-1`), submit a targeted Proposal containing only the fix patches authorized by an independent principal holding `canApproveProposals` + `canApproveTracks` for `release-1`. Destination-only patches on `release-1` stay preserved, unrelated `main` patches stay excluded, and no reverse `release-1` → `main` path is granted.
- **Target-bound approval, secret scopes & verification:** Integrating into a destination Track enforces `requireApproval` (`approver != author`, cryptographically bound to `workspaceId`, `targetTrack`, `baseFrontier`, and `patchIdsDigest`), verifies referenced `.env`/`SecretNode` values against the destination's `secretScope`, checks `minVerificationTier`, and runs full verification (including any `requireOnIntegrateTracks` behavioral probes) on the resulting destination graph before advancing the Frontier.

---

## 3. Proposals: Submission as Integration Request, Approval as Authorization

Submitting a Proposal requests integration into the selected Track. Ket records a revision and evaluates compatibility immediately. Verification and independent review can proceed in either order. Once the final gate passes, Ket advances the Track and records the terminal outcome in the same transaction. Submission and review use signed requests. The proposer can disconnect. The daemon publishes the request before running verification outside the writer, and standalone commands finish their verification before returning. Reopening the workspace resumes interrupted decisions.

On an approval-free Track, the submitter needs integration authority for the destination (`canApproveTracks`). An eligible independent approval can supply that authority. On a gated Track, a human or delegated reviewer must have both `canApproveProposals` and destination rights. Ket rechecks certificate validity, current policy, signed authors, read scope and upstream lineage. A requested attestation tier with no eligible attestation stays blocked. Automatic processing only accepts signed patches present in the local audit log. An external submission needs upstream admission first. Until #209 supplies stored Goal completion, a named Goal must include every active landed patch in that Goal.

### Concurrent changes and protection

An approved revision waiting on checks has priority for five minutes. Ket checks the incoming change together with all protected selections on the destination, including their assumptions and witnesses. For example, renaming a symbol and changing its body can compose. Two competing replacements for the same body cannot. Conflicts return a generic message or a `protected` gate so restricted work stays private. Unapproved work has no priority. Failure, requested edits, supersession, loss of authority and terminal outcomes release protection. A stalled request stays open and must regain eligibility against the current state. Safety rollback and security excision take precedence.

Inspection exposes `timings` in integer Unix milliseconds. Compare `reviewedAtMs` and `verifiedAtMs` with `submittedAtMs` to measure the overlapping gates. `integrationDelayMs` is the time from `lastGatePassedAtMs` to `integratedAtMs`. The terminal event carries the same timings. Absent timestamps are null.

### Repair and replay

Use one slug throughout a repair. Each submission records an ordered patch selection, patch digests, verified authors, destination, submission Frontier, timestamp and optional Goal. A refresh updates the live Frontier and invalidates verification without incrementing the revision. Historical decisions remain available. Ket checks the signature against its original reviewed Frontier and requires the new base to extend that exact history with compatible changes. A changed dependency, conflicting operation, different revision or different destination requires fresh approval. Refreshed verification is bound to the resulting Track and current check inputs.

```sh
ket proposal inspect checkout
ket proposal verify checkout --expected-revision 1
ket proposal revise checkout --expected-revision 1 --goal checkout-fix
ket proposal request-changes checkout --expected-revision 2 --instructions "Add a zero-total test" --key-file ~/.ket/reviewer.key
ket proposal revise checkout --expected-revision 2 p_4_coder-1 p_5_coder-1
ket proposal approve checkout --expected-revision 3 --key-file ~/.ket/reviewer.key
ket proposal inspect checkout --diff-revision 1 --after 2
```

Only the proposer can revise or withdraw. Use `--base` when revising to change the destination. A Goal selects its non-excised landed patches in log order. Explicit IDs supplied with a Goal must belong to it. Inspect again after a stale revision error. An independent reviewer with destination approval rights can request changes or run `ket proposal reject`. Use `ket proposal withdraw` to close your own request. Both commands require `--expected-revision`. Closed slugs remain inspectable and cannot be reused. Legacy open proposals start at revision 1 and retain their original approval digest.

The JSON response separates `outcome` (open, integrated, rejected, withdrawn) from `state`. While open, check `outstandingGates` and the latest event. Repair `checks_failed`, address `changes_requested`, and resolve compatibility problems for `blocked`. For `infrastructure_unavailable`, restore the runner and verify the same revision again. Verification runs against the destination with its required probes. Integration rechecks the resulting graph under the workspace lock. A verification action returning `ok: true` means Ket recorded the result. Inspect `verification` to determine whether it passed.

On a full-profile daemon, use `ket_proposal_inspect`, `ket_proposal_revise`, `ket_proposal_verify`, `ket_proposal_review` (decision `request_changes` or `reject`) and `ket_proposal_withdraw`. Supply `slug` and `expectedRevision` for changes. Direct MCP clients prepare and sign each request including inspection. The local proxy handles signatures for these tools. The TypeScript SDK exposes `inspectProposal(slug, after, diffRevision)` and `reviseProposal(slug, expectedRevision, { goalId, patchIds, baseTrack })`. Rust clients use `AgentClient::inspect_proposal` and `AgentClient::revise_proposal`.

Subscribe to `ket://tracks` for wakeups. Inspect after reconnect using the last processed per-proposal `cursor` as `after`. Pages contain up to 64 durable `KetEvent` records. Continue while `hasMore` is true. Deduplicate by `eventId` and commit the cursor with the work it triggered. This cursor is independent of SSE sequence numbers. The authenticated workspace journal retains redacted diagnostics and reviewer instructions across restarts. Replay checks current read and certificate scope for every revision. Detailed feedback stays off the shared notification stream. Events include `recordedAtMs` and verification reports include integer durations in milliseconds (`durationMs`) and microseconds (`durationUs`). Whole units keep the authenticated journal stable across JSON round trips.

### CLI Example (Gate Status, Revision Feedback & Integration)

```sh
# 1. Submit an integration request targeting prod
ket proposal create checkout p_1_coder-1 --base prod

# 2. Inspect gate status (clean vs conflict count, baseFrontier, approvals)
ket proposal list
# Example output:
#   proposal:checkout  base=prod@F3  clean=true  conflicts=0  rebases=1  approvals=[]  (awaiting prod approval)

# If prod advances and introduces a conflict, Ket refreshes the proposal immediately
# (clean=false, conflicts=1) so the proposer revises the patch and resubmits.

# 3. Independent reviewer authorizes the exact revision for prod (approver != author)
ket proposal approve checkout --target-track prod --key-file ~/.ket/reviewer.key

# 4. Inspect the durable result at any time
ket proposal inspect checkout
```

### Signed offline Proposals

Use two independent stores with the same genesis graph and a common Track prefix. For example, initialize identical public source trees with separate key homes and different operators. Keep the contributor's local credentials and policy in their own store. The upstream example uses a writable default landing Track and a separate approval-gated destination `prod`.

In the contributor store, a human or enrolled agent lands changes locally and offers a Proposal. Replace the example IDs with those from `ket log`. Include all causal parents outside the shared prefix. Complete any Goals before submission.

```sh
ket proposal create rates --base prod p_1_contributor p_2_contributor
ket proposal export rates --out ../rates.ket
```

Transfer only the bundle over a channel appropriate for the content. It is signed public JSON, without encryption. Export refuses restricted reads, confidential nodes, secret nodes, registered redactions, recognizable credential patterns and unavailable blob content. Review free text and source for unmarked sensitive values before sharing. Use a fresh output path.

In the upstream store, import prints a JSON review. Copy its `bundle` and `slug` values into `BUNDLE` and `SLUG`. Verify the source and author public-key fingerprints independently. Actor names and patch IDs are local to each store.

```sh
ket proposal import ../rates.ket --target prod
ket proposal review-bundle "$BUNDLE" --target prod
ket proposal review-bundle "$BUNDLE" --target prod --patch p_1_contributor
```

Review shows the semantic diff, submitted witnesses, conflicts, destination Frontier and required checks. Omit `--patch` for the full submission or repeat it in signed order for a subset. Missing dependencies and partial Goals are rejected. Import and review never run the submission. Reimporting the same offer for this destination reuses its staged copy. To decline before admission, use `ket proposal reject-bundle "$BUNDLE" --target prod`. A rejected offer remains blocked for that destination.

**Admission is a write.** Repeat the reviewed selection when admitting it. The local signer needs upstream landing rights. Ket signs one atomic upstream patch with a digest of the provenance and selection, runs landing checks, and submits that patch for normal Proposal integration. Admission can trigger automatic integration if the destination gates are already satisfied.

```sh
ket proposal admit "$BUNDLE" --target prod --patch p_1_contributor
ket proposal inspect "$SLUG" --diff-revision 1
ket proposal approve "$SLUG" --expected-revision 1 --key-file /secure/reviewer.json
```

Use an independent enrolled reviewer where approval is required. Review the upstream project runner configuration before explicitly setting `KET_TRUST_PROJECT_RUNNERS=1` for authorized checks. Checks require OS isolation with network access disabled, scrubbed child environments and no injected workspace secrets. An unsafe fallback flag cannot enable bundle checks. Admission refuses custom verifiers, external language plugins, dependency preparation requiring a local cache, witness removals, pending work and repositories requiring explicit local Goal bindings. A failed landing leaves Tracks unchanged. After a successful landing, failing destination checks leave that patch on the landing Track and keep the destination unchanged.

For repairs, revise the contributor Proposal, export to a fresh path and import again. The same source public key and slug identify the same upstream Proposal. Use the new bundle ID with the **current upstream** revision. Alternatively, land a local follow-up and include the admitted patch ID from `inspect` and the follow-up ID in a normal revision.

```sh
ket proposal admit "$NEW_BUNDLE" --target prod --expected-revision 1
ket proposal inspect "$SLUG" --after 0
ket proposal revise "$SLUG" --expected-revision 2 "$ADMITTED_PATCH" "$FOLLOW_UP"
```

A new selection or destination requires a fresh revision and approval. Import again with the new target to change destination. Compatible destination advances retain applicable reviews and rerun checks. Use the ordinary `request-changes`, `reject` and `verify` commands after admission. Each admitted revision records original principals and the admitting actor in `origin`. The integration event records the deciding upstream principal.

Version 1 accepts canonical bundles up to 8 MiB, 128 patches and 4,096 base references and patch objects. Ket verifies the signed manifest, original patch signatures, Goal completion proofs and ordered base digests against local history. Keep `.ket/offers/` with the store for the original signed evidence. The sender's keys remain verification evidence only. Policies, credentials, approvals and Goal bindings stay local. Transport code can call `KetWorkspaceServer::review_bundle_for_policy` with authenticated read permissions for side-effect-free validation and review. Hosted intake and submission queues are separate.

### MCP Example (`ket://tracks`, `ket_tracks`, `ket_proposal_approve`)

Subscribe to `ket://tracks` over Streamable HTTP (`/mcp`) to react to `proposal.created`, `proposal.refreshed`, `proposal.approved`, and `proposal.integrated` without polling:

```json
// 1. Inspect declared tracks, gate status, and active proposals (read-only)
{ "name": "ket_tracks", "arguments": {} }

// 2. Submit a proposal requesting integration into prod (prepareOnly -> client ML-DSA-87 sign -> submit)
{
  "name": "ket_proposal_create",
  "arguments": {
    "slug": "checkout",
    "actorId": "coder-1",
    "baseTrack": "prod",
    "patchIds": ["p_1_coder-1"],
    "prepareOnly": true
  }
}

// 3. Independent reviewer agent authorizes the exact revision for prod
{
  "name": "ket_proposal_approve",
  "arguments": {
    "slug": "checkout",
    "approverId": "reviewer-bot",
    "targetTrack": "prod",
    "prepareOnly": true
  }
}

```

### Local Web Review UI Example (`GET /`)

1. Open **Frontier & Tracks** (`GET /`) to view each declared Track (`<name>@F<n>`, `integrateFrom` edges, and `Direct` vs `Approval Gate` badge) alongside the live `/events` `KetEvent` feed (`proposal.created`, `proposal.refreshed`, `proposal.approved`, `proposal.integrated`).
2. Under **Active Proposals (`proposal:<slug>`)**, each row displays real-time gate status (`clean` vs `<k> conflict(s)`), current `baseFrontier`, `rebaseCount`, authors, and recorded target-bound approvals.
3. Click **Approve** to open **Cryptographic Approvals**, prepare the `ket-proposal-approve-v2` payload bound to the destination Track, sign locally with `ket sign --payload-b64 <payload>`, and submit. Watch for `proposal.integrated` in the event stream after the last gate passes.

---

## 4. Two First-Class Agent Workflows

Ket supports two distinct multi-agent setups over the exact same live Frontier:

### Setup A: Pure-MCP Stateless Agents (Stateless Workers, Remote Bots, Zero-Shell Security)
Agents connect to the shared local daemon (`ket daemon`) via `ket agent-proxy` or Streamable HTTP (`/mcp`) with zero local filesystem checkout or shell:
- **Loopback security & bearer auth:** Binds on `127.0.0.1`, writes private `.ket/daemon.json` (`0600` / current-user ACL), enforces exact loopback `Origin` checks, and uses `.ket/daemon.lock`.
- **Two MCP profiles:** `--profile agent` (focused agent toolset: `ket_explore`, `ket_search`, `ket_read`, `ket_check`, `ket_land`, `ket_resolve`) and `--profile full` (full workspace administration including `ket_tracks`, `ket_track_*`, `ket_proposal_*`, and `ket_integrate`).
- **Zero-trust `ket agent-proxy`:** Keeps the agent's `ML-DSA-87` private key strictly local, verifies each prepared edit against a compact frontier-cached `bindingContext`, signs locally, and submits.
- **Streamable HTTP (`/mcp`) + live subscriptions + SSE (`/events`):** Agents and SDKs (`crates/ket-agent/`, `sdk/typescript/`) subscribe to `ket://frontier`, `ket://status`, `ket://superpositions`, `ket://node/{id}`, and `ket://tracks`.

### Setup B: Disk-First Full-Environment Agents & Human IDEs (Local Lenses)
Developers in VS Code/Cursor and disk-first coding agents (Claude Code, Codex, Cursor, T3 Code) work on real files on disk while backed by Ket's semantic graph:
- **Interactive Local Web Review UI (`GET /`) & `ket-lsp`:** Self-contained zero-CDN review UI with live SSE updates, superposition collapse, DAG/story explorer, and client-signed approvals; `ket-lsp` + `editors/vscode/` deliver zero-polling SSE inline diagnostics, hover provenance, CodeLens/CodeActions, and status bar updates.
- **Lens CLI commands:** `ket init`, `ket diff` / `ket status`, `ket land`, `ket sync`, `ket resolve <symbol>`, `ket watch`, `ket checkout`, `ket revert`, `ket excise`, and `ket lens` (`spawn`, `list`, `close`, `check-edit`, `record-read`).

---

## 5. Git Interoperability & Native Remote Replication

Ket works alongside existing Git repositories and supports native Ket-to-Ket replication (`crates/ket-daemon/src/git/`, `remote.rs`):

- **Fail-closed bidirectional Git bridge (#170):** `ket git-export`, `ket git-import`, and `ket git-sync` enforce the fail-closed confidentiality/redaction export boundary (never leaking encrypted scopes or plaintext secrets to Git) while preserving Frontier ID, graph root, and signed `SHA-512` log tip trailers.
- **Native algebraic sync (`ket push` / `ket pull` / `ket sync`, #172):** Replicates immutable `SHA-384` objects, streaming `BlobRef` chunks (#160), declarative `tracks` configuration, and signed audit history over local directories or hosted `ket-server` HTTP(S) remotes (`#173`, `#174`), algebraically reconciling diverged offline histories with automatic CAS retries.
- **Hosted `ket-server` Track governance:** `GET/PUT /v1/repos/{org}/{repo}/tracks` replicates Track definitions while validating every track against `OrgCapabilityPolicy.allowedTracks` and glob-matched `OrgTrackPolicyRule` ceilings (`prod*`, `*-prod`).

---

## 6. Upgrading from Environments & Promote

Ket uses a **clean break** for public Track and Integrate names—legacy `environments`/`promote` config and policy keys are **rejected explicitly (fail closed)** so security restrictions (such as `canApproveEnvs`, `allowedEnvs`, `promotesFrom`, or `requireOnPromoteEnvs`) are never silently dropped on upgrade.

### What Remains Compatible Automatically

- **Signed audit history (`.ket/log.jsonl`):** Existing `SHA-512` log chains, `ML-DSA-87` patch signatures, and historical `LandingAuthorization` co-signatures signed with `"targetEnv"` continue to pass `ket fsck`, `PatchLogStore::verify_integrity`, `verify_patch_signature`, and `verify_landing_approval` offline without rewriting history.
- **Object store & checkpoints:** `.ket/objects/` (`SHA-384`) and `.ket/checkpoints/` require no re-hashing.

### Field-by-Field Store, Config & Policy Migration

Before opening a pre-Track store with an upgraded `ket` binary, back up `.ket/` and update config/policy JSON files cleanly:

| Legacy Name (Rejected Fail-Closed) | Current Track / Integrate Name |
| --- | --- |
| `.ket/config.json`: `"environments"` | `"tracks"` (`defaultLanding`, `defaultProposalBase`, `definitions`) |
| `TrackDefinition`: `"promotesFrom"` / `"promoteFrom"` | `"integrateFrom"` |
| `CapabilityPolicy` / `RepoCapabilityOverride`: `"canApproveEnvs"` | `"canApproveTracks"` |
| `CertScope` / `OrgCapabilityPolicy` / `OidcClaimPolicyRule`: `"allowedEnvs"` | `"allowedTracks"` |
| `OrgCapabilityPolicy`: `"envPolicies"` | `"trackPolicies"` (`trackPattern`, `requiredIntegrateFrom`) |
| `BehavioralProbeConfig`: `"requireOnPromoteEnvs"` | `"requireOnIntegrateTracks"` |
| `.ket/state.json`: `"environments"` | `"tracks"` (with `defaultLanding` / `defaultProposalBase`) |

### CLI, MCP, HTTP, Events & Benchmark Client Migration

| Legacy Surface | Current Surface |
| --- | --- |
| `ket env` / `ket env list` / `ket env set-approval <env> <bool>` | `ket track` / `ket track list` / `ket track update <track> --require-approval <bool>` |
| `ket promote <src> <dst>` / `ket env promote <src> <dst>` | `ket integrate <src> <dst>` |
| `ket cert issue --allowed-envs ... --can-approve-envs ...` | `ket cert issue --allowed-tracks ... --can-approve-tracks ...` |
| `ket policy set --can-approve-envs ...` | `ket policy set --can-approve-tracks ...` |
| `ket secret set/run --env <name>` | `ket secret set/run --track <name>` |
| MCP `ket_envs` / `ket_promote` | MCP `ket_tracks` / `ket_track_*` / `ket_integrate` |
| MCP resource `ket://envs` | MCP resource `ket://tracks` |
| MCP / HTTP payloads `targetEnv` / `baseEnv` | `targetTrack` / `baseTrack` / `fromTrack` / `toTrack` |
| `ket-server` `/v1/repos/{org}/{repo}/environments` | `/v1/repos/{org}/{repo}/tracks` |
| SSE / webhook event `proposal.promoted` | `proposal.integrated` (in versioned `KetEvent` envelope) |
| Benchmark CLI `ket bench --track a\|b` (`## Track A/B`) | `ket bench --suite a\|b` (`## Suite A/B`, `BENCHMARKS.md`) |

After migrating `.ket/config.json`, reissue any short-lived agent certificates with `--allowed-tracks` / `--can-approve-tracks`, run `ket fsck` to confirm full offline audit verification, and restart `ket daemon` / `ket-server`.
