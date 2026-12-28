# Environments, Proposals & Workflows

In Git, teams create dozens of long-lived branches that drift out of date every time `main` moves, and testing two pull requests together requires building a throwaway integration branch. Ket replaces branches with **Goals**, **Lenses**, **named environments**, and **auto-rebasing Proposals** (currently implemented as *Preview Lenses*, renaming cleanly to *Proposals* in [#210](https://github.com/salaryman-inc/ket/issues/210)) backed by a single live Patch DAG.

> **Implementing M1–M2 Roadmap Issues?** Several naming and lifecycle upgrades are scheduled as clean breaks (no deprecated aliases):
> - `ket serve-http` → auto-managed **`ket daemon`** + `remotes.origin` ([#194](https://github.com/salaryman-inc/ket/issues/194)) and `ket clone` / `ket login` ([#212](https://github.com/salaryman-inc/ket/issues/212)).
> - Hardcoded `dev`/`staging`/`prod` → declarative project-configurable environments & `promoteFrom` DAG in `.ket/config.json` ([#211](https://github.com/salaryman-inc/ket/issues/211)).
> - `Preview` (`ket preview`, `preview:<slug>`, `canApprovePreviews`) → **`Proposal`** (`ket proposal`, `proposal:<slug>`, `canApproveProposals`), moving deployment URL/status tracking (`previewUrl`, inbound deployment callbacks) out of Ket core to KetHub/CI ([#210](https://github.com/salaryman-inc/ket/issues/210)).
> - First-class stored/synced **`Goal`** lifecycle (`open` → explicit `complete` → `promoted`, automatic safety regressions to `open`/`degraded`, and `ket goal abort` whole-goal excision) ([#209](https://github.com/salaryman-inc/ket/issues/209)).
>
> See [VISION.md](VISION.md) for the full target architecture. The sections below describe **what runs on `main` today** alongside these planned transitions.

---

## 1. Goals & Lenses Instead of Branches

A **Lens** is a coherent view over the semantic graph — a base Frontier plus a chosen set of patches:

- **Shared live Frontier:** Agents and developers read from the live graph instead of juggling 50 stale branch copies.
- **No branch drift:** Because independent patches commute algebraically, there is no serial rebase queue; unrelated work flows continuously while true collisions stay isolated on the exact colliding node.
- **Goals as Branch-Equivalent Work Units (`goalId` & `ket_story`):** Tagging patches with a `goalId` folds all commuting micro-edits, resolved superpositions, and verification outcomes for a feature into one readable causal changelog (`ket_story`). In [#209](https://github.com/salaryman-inc/ket/issues/209), goals become stored, searchable, synced records with explicit completion (`ket goal complete`), atomic promotion guards, stacked-goal dependency checks, and clean throwaway experimentation (`ket goal abort` via whole-goal `M/T/C` excision).

---

## 2. Environments & Promotion Gates

Ket maintains named environments (`crates/ket-core/src/environments.rs`) — currently initialized to `dev`, `staging`, and `prod` by default (becoming fully declarative and project-configurable in `.ket/config.json` with `defaultLanding`, `defaultProposalBase`, `promoteFrom` DAGs, and `ket env create/delete` in [#211](https://github.com/salaryman-inc/ket/issues/211)) — each tracking its own ordered patch history and Frontier label (e.g., `prod@F12`):

- **Independent environment roots:** Changes landed in `dev` never leak into `prod` until explicitly promoted (including across restarts and checkpoints).
- **Configurable approval & secret gates:** Each environment has a `requireApproval` flag (configurable via `ket env set-approval <env> <true|false>`), integrates with per-environment encrypted `.env` / `SecretNode` scopes (`#166`, blocking promotion when required target-env secrets are missing), and will enforce `minVerificationTier` (`none` | `self_attested` | `runner_attested`, [#199](https://github.com/salaryman-inc/ket/issues/199)).
- **Verified promotions:** Promoting an environment or proposal (`ket promote` / `ket_promote`) runs full verification on the exact merged target graph before advancing the destination environment.
- **Delegatable approvals:** When an environment requires approval, either an independent authorized co-signer (for direct landings) or an approved Proposal/Preview signed by an independent principal (`approver != author`, human or permissioned agent) satisfies the gate.

---

## 3. Auto-Rebasing Proposals (Currently `preview:<slug>`, Renaming in #210)

An auto-rebasing Proposal (currently invoked as `ket preview` / `preview:<slug>`, renaming cleanly to `ket proposal` / `proposal:<slug>` in [#210](https://github.com/salaryman-inc/ket/issues/210)) stages, verifies, approves, and promotes one goal, multiple combined goals, or explicit patches against a target base environment:

1. **Create (`ket preview create` / target `ket proposal create`):** Creates an isolated integration view over `baseEnv` with one or more patch IDs (or `--goal <goalId>` in #209).
2. **Automatic rebasing:** Whenever the base environment advances, Ket automatically re-materializes every active proposal on top of the new base Frontier, increments `rebaseCount`, updates `clean` / `conflictCount`, invalidates stale approvals if rebased, and emits a lifecycle event. Proposals never silently go stale.
3. **Algebraic composition (`ket preview combine` / target `ket proposal combine`):** Combine two or more proposals onto a shared base environment to test multiple features or release candidates together before promoting any of them — with full structural, superposition, causal-conflict, and compiler verification.
4. **Independent approval & promotion:** An authorized approver (`approver != author`) signs approval with `ML-DSA-87`, and `ket promote` verifies and promotes atomically.
5. **Lifecycle events vs. external deployment tracking:** Ket emits signed outbound lifecycle events (`created`, `refreshed`, `approved`, `promoted` — standardizing on the `KetEvent` envelope in [#201](https://github.com/salaryman-inc/ket/issues/201)). While `main` currently includes inbound deployment URL/status callbacks (`POST /api/preview/deployment`, `previewUrl`), [#210](https://github.com/salaryman-inc/ket/issues/210) removes deployment-provider state from Ket core so KetHub, Vercel, Cloudflare, and CI own deployment URLs and build status externally.

---

## 4. Two First-Class Agent Workflows

Ket supports two distinct multi-agent setups over the exact same live Frontier:

### Setup A: Pure-MCP Env-Less Agents (Stateless Workers, Remote Bots, Zero-Shell Security)
Agents connect to the shared local daemon (`ket serve-http` → `ket daemon` #194) via `ket agent-proxy` or Streamable HTTP (`/mcp`) with zero local filesystem checkout or shell:
- **Loopback security & bearer auth:** Binds on `127.0.0.1`, writes private `.ket/daemon.json` (`0600` / current-user ACL), enforces exact loopback `Origin` checks, and uses `.ket/daemon.lock`.
- **Two MCP profiles:** `--profile agent` (focused agent toolset) and `--profile full` (full workspace administration).
- **Zero-trust `ket agent-proxy`:** Keeps the agent's `ML-DSA-87` private key strictly local, verifies each prepared edit against a compact frontier-cached `bindingContext`, signs locally, and submits.
- **Streamable HTTP (`/mcp`) + live subscriptions + SSE (`/events`):** Agents and SDKs (`crates/ket-agent/`, `sdk/typescript/`) subscribe to `ket://frontier`, `ket://status`, `ket://superpositions`, `ket://node/{id}`, and `ket://envs`.
- **Planned Setup A upgrades (M1–M2):** Strict `inputSchema`s + proxy-clean descriptions + `prompts/list` (#186), filtered `ket_explore` + semantic `ket_search` + context/file `ket_read` (#187), surgical `old`/`new` edits & atomic multi-symbol batches (#188), on-demand `ket_check` (#189), rendered superpositions + surgical `ket_resolve` + `frontierNotice` (#190), automatic zero-downtime cert refresh (#192), self-resolve-default superposition ownership & escalation (#193), and the runnable Pure-Agent Swarm Demo (#204).

### Setup B: Disk-First Full-Environment Agents & Human IDEs (Local Lenses)
Developers in VS Code/Cursor and full-env coding agents (Claude Code, Codex, Cursor, T3 Code) work on real files on disk while backed by Ket's semantic graph:
- **Interactive Local Web Review UI (`GET /`) & `ket-lsp`:** Self-contained zero-CDN review UI with live SSE updates, superposition collapse, DAG/story explorer, and client-signed approvals; `ket-lsp` + `editors/vscode/` deliver zero-polling SSE inline diagnostics, hover provenance, CodeLens/CodeActions, and status bar updates.
- **Lens CLI commands:** `ket init`, `ket diff` / `ket status`, `ket land`, `ket sync`, `ket resolve <symbol>`, `ket watch`, `ket checkout`, `ket revert`, and `ket excise`.
- **Planned Setup B upgrades (M1):**
  - Per-symbol preserved base frontiers in `LocalLensManifest` + SSE-backed `ket watch --sync` so syncing never masks concurrent edits (#181).
  - Structured conflict diagnostics on `ket land`/`ket check`, stacked LLM-friendly `ket diff` variants, and in-place `ket resolve <symbol> --from-lens` (#182).
  - Self-contained lens bindings & `ket lens spawn` / `close` lifecycle (#183).
  - Fast (<50ms) read-only `ket lens check-edit <file>` + harness post-edit hook scaffolding (#184) and optional disk causal `ket lens record-read` (#185).
  - Lockfile-fingerprinted local dependency refresh (#195) and post-projection repo formatters (#196).

---

## 5. Git Interoperability & Native Remote Replication

Ket works alongside existing Git repositories and supports native Ket-to-Ket replication (`crates/ket-daemon/src/git/`, `remote.rs`):

- **Fail-closed bidirectional Git bridge (#170):** `ket git-export`, `ket git-import`, and `ket git-sync` enforce the fail-closed confidentiality/redaction export boundary (never leaking encrypted scopes or plaintext secrets to Git) while preserving Frontier ID, graph root, and signed `SHA-512` log tip trailers.
- **Native algebraic sync (`ket push` / `ket pull` / `ket sync`, #172):** Replicates immutable `SHA-384` objects, streaming `BlobRef` chunks (#160), and signed audit history over local directories or hosted `ket-server` HTTP(S) remotes (`#173`, `#174`), algebraically reconciling diverged offline histories with automatic CAS retries.
- **Planned onboarding (#194, #212):** `ket remote add origin <url>`, automatic upstream SSE connection in `ket daemon`, `ket login <server>` OIDC onboarding, and single-command `ket clone <remote> [dir]`.
