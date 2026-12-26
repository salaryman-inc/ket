# Environments, Previews & Workflows

In Git, teams create dozens of long-lived branches that drift out of date every time `main` moves, and testing two pull requests together requires building a throwaway integration branch. Ket replaces branches with **Lenses**, **named environments**, and **auto-rebasing Preview Lenses** backed by a single live Patch DAG.

## 1. Lenses Instead of Branches

A **Lens** is simply a coherent view over the semantic graph — a base Frontier plus a chosen set of patches:

- **Shared live Frontier:** Agents and developers read from the live graph instead of juggling 50 stale branch copies.
- **No branch drift:** Because independent patches commute algebraically, there is no serial rebase queue; unrelated work flows continuously while true collisions stay isolated on the exact colliding node.
- **Intent-grouped Narrative Views (`ket_story`):** Without pull-request branches, you can still review an entire feature as one cohesive story. Tagging patches with a `goalId` lets `ket_story` fold all commuting micro-edits, resolved superpositions, and verification outcomes for that goal into one readable, causal changelog.

## 2. Environments (`dev`, `staging`, `prod`) & Promotion Gates

Ket maintains named environments (`crates/ket-core/src/environments.rs`) — `dev`, `staging`, and `prod` by default — each tracking its own ordered patch history and Frontier label (e.g., `prod@F12`):

- **Independent environment roots:** Changes landed in `dev` never leak into `prod` until explicitly promoted (including across restarts and checkpoints).
- **Configurable approval gates:** Each environment has a `requireApproval` flag (defaulting to `false` on `dev`/`staging` and `true` on `prod`, configurable via `ket env set-approval <env> <true|false>`).
- **Verified promotions:** Promoting an environment or preview (`ket promote` / `ket_promote`) runs full verification on the exact merged target graph before advancing the destination environment.
- **Delegatable approvals:** When an environment requires approval, either an independent authorized co-signer (for direct landings) or an approved Preview Lens signed by an independent principal holding `canApprovePreviews` and `canApproveEnvs` for that environment (human, release agent, or QA agent) satisfies the gate.

## 3. Auto-Rebasing Preview Lenses (`preview:<slug>`)

A **Preview Lens** lets you stage, deploy, inspect, and promote a set of landed patches against a target environment (`prod` by default):

1. **Create (`ket preview create` / `ket_preview_create`):** Creates `preview:<slug>` over `baseEnv` with one or more patch IDs.
2. **Automatic rebasing:** Whenever `prod` advances, Ket automatically re-materializes every active preview on top of the new `prod` Frontier, increments `rebaseCount`, updates `clean` / `conflictCount`, and emits a `Refreshed` preview event. Previews never silently go stale.
3. **Algebraic composition (`ket preview combine` / `ket_preview_combine`):** Combine two or more previews into one composed preview lens (`preview:combined`) on a shared base environment to test multiple features together before either promotes — with full structural, superposition, causal-conflict, and compiler verification.
4. **Vendor-neutral deployment webhooks & replay-safe callbacks:**
   - **Outbound webhooks (`--webhook-url` / `--webhook-secret`):** Ket emits signed `X-Ket-Signature` HMAC-SHA256 JSON notifications (with retries and HTTPS support) on preview creation, refresh, and promotion so external deployers (Vercel, Cloudflare, Fly, custom CI) can build live preview URLs.
   - **Inbound callbacks (`POST /api/preview/deployment`):** External deployers post live preview URLs and statuses (`pending`, `building`, `ready`, `failed`) signed with `KET_WEBHOOK_SECRET` (HMAC-SHA256 over exact raw bytes). Every callback embeds `deliveryId`, `timestamp` (bounded by `KET_WEBHOOK_MAX_AGE_SECONDS`), and `deploymentId` / `rebaseCount` so stale timestamps, conflicting replays, and out-of-order callbacks are rejected cleanly across daemon restarts, while exact retries are idempotent (`200 OK`).
5. **Independent approval & promotion:** An authorized approver (different from the preview's author) signs approval with ML-DSA-87 (`ket preview approve --key-file ... [--cert-file ...]`), and `ket promote preview:<slug> prod` verifies and promotes atomically.

## 4. Multi-Agent Daemon, MCP & `ket agent-proxy`

Ket exposes a shared local daemon (`ket serve-http`) and stdio server (`ket serve`) built for concurrent coding agents (`crates/ket-daemon/src/server/`, `crates/ket-agent/`):

- **Loopback security & bearer auth:** `ket serve-http` binds on loopback (`127.0.0.1`), writes a private `.ket/daemon.json` descriptor (`0600` / current-user ACL) with a per-session bearer token, enforces exact loopback `Origin` checks, and uses `.ket/daemon.lock` so the CLI ignores descriptors left by crashed processes.
- **Two MCP profiles:**
  - `--profile agent`: Focused 5-verb surface (`ket_explore`, `ket_read`, `ket_check`, `ket_land`, `ket_resolve`) designed to minimize LLM tool confusion.
  - `--profile full`: Complete workspace management surface (including environments, previews, promotions, withdrawals, narratives, excisions, and metrics).
- **Streamable HTTP MCP (`/mcp`) + live subscriptions + SSE (`/events`):** Agents and UIs subscribe to `ket://frontier`, `ket://status`, `ket://superpositions`, `ket://node/{id}`, and `ket://envs` and receive real-time push notifications on commits, conflicts, finality changes, and excisions — while read endpoints serve the last committed snapshot without stalling behind in-progress verifications.
- **Zero-trust `ket agent-proxy` & minimal binding context:** Standard MCP hosts (Claude Code, Cursor, Codex, etc.) connect via `ket agent-proxy`, which keeps the agent's `ML-DSA-87` private key strictly local, verifies each prepared edit against a compact frontier-cached `bindingContext` (only target nodes + referenced signature stubs — never transferring unrelated secret modules), signs locally, and submits.
- **Rust & TypeScript SDKs:** Ready-to-use clients live in `crates/ket-agent/` and `sdk/typescript/`.

## 5. Local Filesystem Lens Workflow (`ket land` / `ket sync` / `ket watch`)

Developers and file-based agents working directly in an IDE or local checkout can use Ket without changing editors:

- **`ket init`:** Initializes `.ket/` at the project root, captures the initial graph and file hashes without overwriting sources, and writes the local signing key outside the workspace.
- **`ket diff` / `ket status`:** Shows semantic changes, unified diffs, active superpositions, pending patches, and test witnesses.
- **`ket land`:** Computes minimal base-to-local semantic operations (preserving untouched sibling symbols edited concurrently by agents, detecting symbol moves, and handling new/deleted files and assets), signs locally with the active enrolled key (`KET_SIGNING_KEY` or local bucket key), and submits to the running daemon (or directly to disk if no daemon is running).
- **`ket sync`:** Pulls the latest Frontier into working files, updating clean symbols while preserving overlapping local edits on disk.
- **`ket resolve <symbol>`:** Collapses a superposition via interactive selection, `--take N`, `--file`, or `$EDITOR`, signing locally.
- **`ket watch`:** Monitors local saves and incoming Frontiers (with optional `--sync` and `--once`).
- **`ket checkout <frontier>` / `ket revert <patch-id>`:** Inspects historical snapshots or lands a signed inverse patch.

> **Next step (#56):** Today `GET /` on `ket serve-http` is a minimal status page and editors use CLI/watch integration. Issue **#56** builds an interactive local Web Review UI (live SSE Frontier/preview dashboard, side-by-side superposition collapse, signed approvals) and `ket-lsp` + IDE extension for inline conflict diagnostics.

## 6. Git Interoperability & Native Replication

Ket works alongside existing Git repositories and supports native Ket-to-Ket replication (`crates/ket-daemon/src/git/`, `remote.rs`):

- **Bi-directional Git bridge:**
  - `ket git-export` materializes any verified Frontier into standard Git commits carrying `Ket-Frontier`, graph root, and signed `SHA-512` log tip trailers.
  - `ket git-import` lifts commits from a local or remote Git branch into signed Ket patches, aligning renamed/moved symbols and isolating conflicts as superpositions.
  - `ket git-sync` fetches, imports, verifies, and fast-forward pushes changes back to Git.
- **Native filesystem transport (`ket push` / `ket pull`):** Replicates immutable `SHA-384` objects, checkpoint manifests, public audit keys, and signed audit history to a shared filesystem object store with exclusive `LOCK` serialization and signed `HEAD` updates (requiring `canSyncRemote`).

> **Next step (#59):** Expanding remote sync into a hosted multi-tenant `ket-server` with object storage, OIDC/SSO short-lived CA, org-wide policy inheritance, and OpenTelemetry observability is tracked in **#59**.
