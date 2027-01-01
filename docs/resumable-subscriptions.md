# Resumable Scoped Agent Subscriptions

This document describes how coding agents watch a **Goal**, **Track**, or **symbol** over MCP without polling, resume after missed events with bounded authorized deltas, and reconcile cleanly when cursors expire, permissions change, or history diverges (issue [#303](https://github.com/salaryman-inc/ket/issues/303), extending `#53`, `#190`, `#201`, and `#299`).

## 1. Event Cursor vs. Semantic Frontier

Ket strictly separates two notions of progress that serve different purposes:

| Dimension | Semantic Frontier (`frontier`, `merkleRoot`, `tips`) | Event Cursor (`cursor`, `cursorSeq`, `streamEpoch`) |
| --- | --- | --- |
| **What it identifies** | Immutable, content-addressed state of the semantic code graph (`F0`, `F1`, ...) | Monotonic position in the workspace/repository event stream (`evt:v1:<streamEpoch>:<policyHash>:<seq>`) |
| **When it advances** | Only when a graph-mutating patch lands, resolves a superposition, or excises/rewrites graph history | On **every** committed observable event — both graph mutations and out-of-band lifecycle transitions |
| **Non-Frontier changes** | Does **not** advance on verification/finality transitions (`finality.tentative` → `finality.settled`), Proposal creation/revision/verification/review/approval (`proposal.*`), Goal metadata updates (`goal.updated`), or access/CRL changes | **Always advances**, allowing consumers to observe verification and Proposal updates even when `frontierChanged: false` |
| **History & policy binding** | `merkleRoot` cryptographically commits to graph contents at that Frontier | `streamEpoch` detects restarts/incompatible history; `policyHash` detects caller read-scope or capability changes |

Because of this distinction:

- Two snapshots can share the **exact same semantic Frontier** (e.g. `F1`) while having **different event cursors** (`cursorSeq: 3` before Proposal verification vs `cursorSeq: 5` after `proposal.verification` and `finality.settled`).
- Resuming with **both** `sinceCursor` and `sinceFrontier` (plus `sinceMerkleRoot`) lets `ket_changes` return:
  1. Authorized changed/removed nodes since `sinceFrontier` (via `O(k log N)` Merkle trie diffs), **and**
  2. Authorized verification, Proposal, Goal, Track, and superposition changes since `sinceCursor` — including changes where `frontierChanged` is `false`.

## 2. Scoped MCP Resource Subscriptions

Standard MCP resource subscriptions (`resources/subscribe`, `resources/read`, `resources/unsubscribe`, `notifications/resources/updated`) support four resource templates (`resources/templates/list`):

| Template | Scope | What `resources/read` returns | Push filtering (`notifications/resources/updated`) |
| --- | --- | --- | --- |
| `ket://node/{id}` | Single semantic node ID | Node metadata, caller-safe rendered code, `frontier`, `merkleRoot`, `cursor`, `cursorSeq`, `streamEpoch` | Only events touching that node (plus excision, access change, or reset) |
| `ket://symbol/{symbol}` | Symbol alias (`module::name` or `name`, percent-encoding supported) | Same scoped node view resolved by symbol alias | Only events touching that symbol/node (plus excision, access change, or reset) |
| `ket://goal/{goalId}` | Goal identifier | Goal state, member patches, finality, related Proposals, scoped superpositions, `frontier`, `cursor` | Only events touching that Goal, its patches, or Proposals referencing it (plus global reset/excision/access) |
| `ket://track/{track}` | Configured Track name | Track state, Proposals targeting the Track, `frontier`, `cursor` | Only events touching that Track or Proposals targeting it (plus global reset/excision/access) |

Existing workspace-wide resources (`ket://frontier`, `ket://status`, `ket://superpositions`, `ket://tracks`, `ket://goals`, `ket://releases`) remain unchanged, with `ket://frontier` also exposing `cursor`, `cursorSeq`, `streamEpoch`, `earliestAvailableSeq`, and `latestSeq`. Existing per-session `frontierNotice` footers on `tools/call` responses remain active.

## 3. Bounded Paginated Deltas (`ket_changes`)

Where a single `resources/read` cannot supply a bounded delta across multiple changed symbols or non-Frontier lifecycle events, call the `ket_changes` MCP tool (available in both `--profile agent` and `--profile full`; `ket-agent` / `ket agent-proxy` automatically injects `actorId` and the active short-lived ML-DSA-87 `cert`).

### Key arguments

- **Scope filters** (optional; combine or omit for workspace-wide authorized scope): `goalId`, `track`, `symbol`, `symbols`, `nodeId`, `nodeIds`, `module`.
- **Resume anchors**: `sinceCursor` (`evt:v1:<streamEpoch>:<policyHash>:<seq>`), `sinceSeq`, `sinceFrontier`, `sinceMerkleRoot`.
- **Pagination & bounds**: `limit` (`1..=200`, default `32`), `maxBytes` (`512..=262144`, default `65536`), `pageCursor` (snapshot-pinned `chg:v1:...` continuation token).
- **Modes**:
  - **Delta mode** (default when any `since*` anchor is supplied): returns `mode: "delta"`, `frontierChanged`, `cursorAdvanced`, `changedNodes`, `removedNodeIds`, `verificationChanges`, `proposalChanges`, `goalChanges`, `trackChanges`, `superpositionChanges`, deduplicated `events` (each carrying a stable `eventId` and `seq`), and scoped `status`.
  - **Snapshot/recovery mode** (`includeSnapshot: true` or no `since*` anchor): returns `mode: "snapshot"`, bounded paginated `nodes` in the watched scope, scoped `status`, and consistent `cursor` + `frontier` + `merkleRoot` anchors.

## 4. Lag, Coalescing, Reconnect, Stale State, and Authorized Recovery

### Streamable HTTP SSE (`GET /mcp`)

- **Reconnect with `Last-Event-ID`**: Reuses `#299`'s bounded monotonic `EventReplayBuffer`. If the cursor is still in the retained window, missed events are replayed and filtered by scope without forcing a reset.
- **Coalescing**: Bursts of rapid events affecting the same subscribed URI are coalesced into one `notifications/resources/updated` frame carrying the latest SSE `id` (`cursorSeq`) and `coalescedCount`.
- **Lag & expiry signaling**: When a live consumer lags past retained events or reconnects with an evicted/expired/invalid `Last-Event-ID`, the daemon emits `notifications/resources/updated` with `stale: true`, `resetRequired: true`, and `reason` (`broadcast_lagged`, `cursor_expired`, `cursor_ahead_of_stream`, `invalid_cursor`).

### Explicit stale state & recovery matrix

When `ket_changes` detects any gap, divergence, or policy change, it fails closed with `stale: true`, `resetRequired: true`, `recovery: "snapshot_reconcile"`, and an explicit `resetReason` (never emitting partial or unauthorized deltas):

| Condition | `resetReason` / status | Consumer behavior |
| --- | --- | --- |
| Cursor evicted from replay window | `cursor_expired` | Expose `stale`, reconcile via paginated `includeSnapshot: true` |
| Live SSE broadcast lag past retention | `broadcast_lagged` | Expose `stale`, reconcile via paginated `includeSnapshot: true` |
| Daemon restart, replica switch, or `sinceMerkleRoot` mismatch | `incompatible_history` | Expose `stale`, reconcile to new `streamEpoch` + `frontier` snapshot |
| Actor excision (`ket_excise_actor`) or probe excision | `history_excised` | Expose `stale`, reconcile to post-excision authorized snapshot |
| Caller's read modules, secret scopes, or confidentiality changed | `scope_changed` / `access_changed` | Expose `stale`, reconcile so newly forbidden/redacted nodes are dropped or redacted |
| Cursor ahead of stream or malformed | `cursor_ahead_of_stream` / `invalid_cursor` | Expose `stale`, reconcile cleanly |
| Multi-page snapshot drifted mid-pagination | `page_snapshot_advanced` | Remain `stale`, restart snapshot pagination atomically |
| Actor or certificate revoked / expired | `ok: false`, `status: "security_rejected"`, `stale: true`, `revoked: true` | Fail closed, purge cached view, refuse further actions until re-authorized |

Authority is rechecked on **every** `ket_changes`, `ket_read`, `ket_land`, and authenticated `resources/*` call against the live `ReadAuthoritySnapshot` (ML-DSA-87 signatures, expiry, revocation list, and signed CRLs).

## 5. Client Helpers & No-Poll Headless Example

- **Rust (`ket-agent`)**: Use `ket_agent::ScopedConsumer` + `SubscriptionScope` (`Goal`, `Track`, `Symbol`, `Symbols`, `Module`, `Workspace`) with `AgentClient`. `ScopedConsumer::state()` exposes `Uninitialized`, `Synchronized`, `Stale { reason }`, and `Revoked { reason }`, deduplicates events by `eventId`, and converges to the exact same `CanonicalScopedView` as a clean reload.
- **Local per-user service (`ket-daemon::user_service`)**: External automation clients can subscribe directly over authenticated local IPC (`subscription.subscribe` + `POST /v1/subscriptions/resume`, or `ServiceEventConsumer`) with structured `SubscriptionFilter` (`categories`: `symbol`, `dependency`, `verification`, `proposal`, `lens_drift`, `frontier`, `superposition`, `goal`, `track`, `release`, `security`; `module`/`modules`, `symbols`, `nodeIds`, `goalId`, `track`, `lensId`, `eventTypes`) and bounded backpressure (`maxEvents`, `maxBytes`, `hasMore`, `truncated`, plus explicit `EventExceedsByteBudget` recovery when a single event exceeds `maxBytes`). Per-store committed events persist in bounded `0600` `.ket/service-events.json` journals mirrored into MCP `EventHub` (`streamEpoch`, monotonic `seq`, stable `eventId`), preserving durable ordering across store unload/reload, emitting explicit `OfflineGap` resets when offline proposal/verification transitions cannot be losslessly reconstructed on reload, and concealing global counts, frontiers, internal sequences, hidden `goalId`s, and decodable cursor internals behind fixed-length AEAD-sealed `ket-cur-v2.` tokens for restricted subscribers.
- **TypeScript (`@ket/agent`)**: Use `agent.changes(options)` and `onUpdate(uri, meta)` in `connectAgent`.
- **Headless no-poll example**: See [`examples/resumable-scoped-watcher/`](../examples/resumable-scoped-watcher/README.md) (`watcher.mjs --demo`) for a zero-poll push-driven watcher.

## 6. Measurements (`#298` Harness, Zero Paid Calls)

Reproducible pinned-release measurements comparing a scoped push + `ket_changes` consumer (`ket://symbol/src__pricing::taxRate`, zero polling) against an unscoped `ket://frontier` + full-reload consumer (`ket_explore` + `ket_read` on every Frontier advance) across a 6-event stream (3 irrelevant `src/catalog.ts` edits, 1 restricted `src/internal_audit.ts` edit hidden by capability policy, and 2 relevant `src/pricing.ts::taxRate` edits) over controlled loopback RTT (`0 / 10 / 50 ms`, 3 runs per RTT, 0 billed tokens, `$0.00` USD) are archived in [`benchmarks/mcp-latency/results/sample-release-mcp-resumable.json`](../benchmarks/mcp-latency/results/sample-release-mcp-resumable.json):

| RTT (ms) | Baseline Delay p50 (ms) | Scoped Delay p50 (ms) | Baseline Wire Bytes | Scoped Wire Bytes | Bytes Saved | Response Bytes Saved | Model Calls (Base -> Scoped) | Model Calls Saved | Tokens Saved | Recovery p50 (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| 0 | 2.87 | **1.07** (-62.7%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 0.77 |
| 10 | 33.29 | **19.42** (-41.7%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 13.62 |
| 50 | 139.87 | **82.71** (-40.9%) | 211,147 | **26,880** | **87.3%** | **88.7%** | 6 -> **2** | **66.7%** | **98.4%** | 57.87 |

Every trial converged to the identical authorized outcome hash and Frontier Merkle root (`polls = 0`, `billedTokens = 0`, `usdCost = 0.00`). Reproduce with:

```sh
KET_BIN=target/release/ket node benchmarks/mcp-latency/resumable.mjs \
  --mock --latency 0,10,50 --runs 3 --out target/release-mcp-resumable
```

See [`docs/mcp-latency-benchmark.md`](mcp-latency-benchmark.md) for the broader `#298` transport study.
