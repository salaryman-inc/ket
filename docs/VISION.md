# Ket North Star Vision & Target Architecture

> **Thesis:** Stop retrofitting 2005 file-and-branch version control onto fleets of autonomous coding agents. Make the repository a **live, verified, post-quantum-signed semantic graph** where independent edits commute mathematically, real conflicts isolate into witness-guided superpositions, any workflow can be safely delegated to permissioned agents, and software evolves continuously from first edit to production.

This document is the **authoritative architectural north star** for Ket — combining what is already working on `main` today with the concrete workflows, system boundaries, and roadmap tracked across Milestones **M1–M4** (`#100`–`#212`). Agents and contributors implementing open issues should treat the terminology, lifecycles, and boundaries below as ground truth so new changes stay aligned and never conflict with legacy docs.

---

## 1. The Four Shifts That Define the North Star

Git was designed in 2005 for humans mailing text diffs on a mailing list. When dozens of autonomous agents and humans build software together at high velocity, four foundational shifts unlock an order-of-magnitude leap in safety and throughput:

1. **From text files to a lossless semantic graph:** Code, structured configs, docs, and typed `.env` secrets live as stable-ID nodes and typed edges. Files, imports, and formatting are projections — never a source of false merge conflicts.
2. **From 3-way line diffs to algebraic patches and first-class superpositions:** Independent edits commute mathematically in milliseconds. True collisions on the same symbol become typed `A ⊕ B` superpositions that never block unrelated work and collapse through witness-guided synthesis that preserves *both* sides' guarantees.
3. **From branches and serial merge queues to continuous verified Frontiers, Goals & Proposals:** Every green connected component advances in parallel, **Goals** (`goal_id`) group multi-patch features and throwaway experiments atomically, and **Proposals** rebase and compose automatically over live target environments.
4. **From spoofable branch permissions and human bottlenecks to cryptographic capability delegation:** Every principal — human, coding agent, reviewer agent, security agent, verifier runner, or orchestrator — authenticates with post-quantum `ML-DSA-87` keys (paired with `ML-KEM-1024` confidentiality keys) or attenuated short-lived certificates. Security is enforced by **least-privilege capabilities** and **separation of duties (`approver != author`, `verifier != author`)**, remaining provably fail-closed and surgically reversible.

---

## 2. Canonical Vocabulary & Lifecycle (Target Architecture)

As Ket matures through M1–M2 (pre-1.0 clean breaks, **no deprecated aliases**), every layer converges on one crisp, Git-approachable vocabulary:

| Concept | Role | Git Analogy | Tracking Issues |
| --- | --- | --- | --- |
| **Frontier** (`F0`, `F1`, ...) | Live, verified, Merkle-addressed semantic graph tip | `HEAD` / commit DAG (without merge commits) | Core |
| **Goal** (`goal_id`) | Stored, searchable, synced unit of feature or experimental work (`open` → `complete` → `promoted`, or `degraded` / `aborted` via `ket goal abort`) | Feature / experiment branch | [#209](https://github.com/salaryman-inc/ket/issues/209) |
| **Proposal** (`proposal:<slug>`) | Auto-rebasing, composable, approval-gated promotion candidate over a base environment (replaces `preview` cleanly; deployment URLs/status live in KetHub/CI, not Ket core) | Pull Request / Merge Train candidate | [#210](https://github.com/salaryman-inc/ket/issues/210) |
| **Environment** | Project-configurable promotion targets & optional `promoteFrom` DAG declared in `.ket/config.json` (replaces hardcoded `dev`/`staging`/`prod`) | Protected target branches (`main`, `qa`, `prod`, `eu-prod`) | [#211](https://github.com/salaryman-inc/ket/issues/211) |
| **Lens** (`.ket-lens/`) | Local filesystem projection for humans & disk-first agents with per-symbol base tracking and zero-flag bindings | Working tree / `git worktree` | [#181](https://github.com/salaryman-inc/ket/issues/181)–[#185](https://github.com/salaryman-inc/ket/issues/185) |
| **Release** | Frozen Frontier signed with stateful RFC 8554 / SP 800-208 LMS/HSS | Signed release tag | Shipped (#58) |
| **`ket daemon`** | Seamless auto-started local workspace edge daemon with idle shutdown & `remotes.origin` upstream SSE (replaces `ket serve-http` cleanly) | `watchman` / `git fsmonitor--daemon` | [#194](https://github.com/salaryman-inc/ket/issues/194) |
| **`ket runner`** | Optional outbound sandboxed verification worker signing `VerificationAttestation`s (`ket.verifier/v1`) | Dedicated verification runner | [#199](https://github.com/salaryman-inc/ket/issues/199) |

### Key Lifecycle Invariants
- **Goals never auto-complete:** A goal starts `open` (draft) and transitions to `complete` (ready for review) **only** via an explicit human/agent action (`ket goal complete <slug>` or `ket proposal create <slug> --goal <id> --complete`), which fails closed if any patch is `tentative`, `pending`/in-superposition, or excised. Only **safety regressions** happen automatically (`complete` → `open` on late patch; `open`/`complete` → `degraded` on Loop-2 or security excision).
- **Whole-goal excision for experiments:** `ket goal abort <id> [--dry-run]` (and `ket excise <actor> --whole-goals`) runs Lean-verified `M / T / C` causal taint excision over the entire goal, letting teams throw away speculative experiments on a shared live Frontier with zero revert conflicts.
- **One-off patches remain zero-ceremony:** Patches with `goal_id: None` require no goal completion step.

---

## 3. Two First-Class Agent Workflows (Setup A & Setup B)

Ket is deliberately designed so **full-environment agents**, **pure-MCP stateless agents**, and **humans in IDEs** can collaborate on the **same live Frontier** at the same time:

### Setup B — Disk-First Full-Environment Agents (Claude Code, Codex, Cursor, T3 Code)
Coding agents today are heavily trained on reading/editing files on disk, running local shells/tests, and calling short VCS CLI commands. Ket makes disk-first lenses first-class:
- **Safe continuous sync (#181):** `LocalLensManifest` preserves per-symbol base frontiers on locally dirty symbols so `ket sync` and SSE-backed `ket watch --sync` never silently clobber concurrent edits.
- **Agent-ergonomic CLI loop (#182):** `ket land` and `ket check` return structured conflict reports (superpositions, causal/structural conflicts, competing author/intent, `--json`), `ket diff <symbol>` emits stacked LLM-friendly variant blocks, and `ket resolve <symbol> --from-lens` resolves directly from the edited source file after running local tests.
- **Zero-flag multi-agent lenses (#183):** `ket lens spawn <actor> --modules ... --goal ... <dir>` binds store, identity, external key/cert refs, and active goal in `.ket-lens/manifest.json` so commands inside the lens need zero extra flags.
- **Real-time feedback & causal reads via harness hooks (#184, #185):** Fast (<50ms) read-only `ket lens check-edit <file>` runs via `PostToolUse` edit hooks to warn immediately on concurrent symbol/contract overlaps, while optional `ket lens record-read <file>` feeds `CausalPatch.read_deps`.

### Setup A — Pure-MCP Env-Less Agents & High-Fan-Out Swarms
For stateless API orchestrators (10–100 parallel micro-agents), remote chat/Slack/ticket bots, and zero-shell enterprise environments:
- **Proxy-clean MCP surface (#186):** Complete JSON Schema `inputSchema`s on every tool, signing plumbing (`prepareOnly`, `clientSignature`, `actorId`, `cert`) stripped/hidden by `ket agent-proxy`, plus built-in `prompts/list` workflow prompts.
- **Virtual-file & semantic navigation (#187, #188, #189):** Filtered `ket_explore`, semantic `ket_search` (code grep + `callersOf`/`calleesOf`), rich context + projected file reads in `ket_read`, surgical `old`/`new` (and unified diff) edits targeting symbols or projected file paths, atomic multi-symbol/file `changes: [...]` batches in `ket_check`/`ket_land`, and on-demand `ket_check` with compiler-style diagnostics.
- **Smooth conflict collapse & freshness (#190, #192, #193):** Rendered Base/Variant superposition summaries, `take`/surgical `ket_resolve`, per-session `frontierNotice` footers piggybacked on replies, automatic zero-downtime cert refresh in `ket agent-proxy`, and **"latest colliding agent self-resolves by default, policy/TTL escalation to resolver agent or human as fallback."**
- **Reference Swarm Blueprint & Live Benchmark (#204, #205):** Contract-first Wave 0 → parallel module-scoped pure coder Wave 1 (with pinned `goalId` certs) → independent Reviewer/Sentinel Wave 2, validated end-to-end against Git worktrees and Setup B in the Track C Live-LLM Swarm Benchmark.

---

## 4. System Topology & Ket vs. KetHub Boundary

Ket must remain **100% standalone and self-hostable** with zero dependency on KetHub. Ket owns the open protocols, deterministic engine, cryptographic attestations, and reference binaries; KetHub (and external CI/security/deployment tools) builds elastic multi-tenant compute and UX on top:

### Progressive Adoption Ladder
1. **Local only (`ket` + auto-managed `ket daemon` #194):** Zero servers, zero runners. All parsing, signing, verification, and local Review UI run on the developer's machine.
2. **`ket-server` alone + local edge `ket daemon`s:** Multi-tenant HTTP(S) sync, OIDC/SSO CA & CRLs, org/repo policies, cross-machine SSE fanout, cryptographic & algebraic push verification, SLSA provenance, and read-only remote MCP. Code verification runs on each local edge (optionally emitting `self_attested` provenance).
3. **`ket-server` + optional outbound `ket runner` (#199):** Unlocks remote write MCP for env-less Setup A agents, always-on Loop-2 probes & proposal verification, and independent `runner_attested` (`verifier != author`, `canAttestVerification`) promotion gates—**while `ket-server` itself never executes untrusted repository code or community language plugins**.

### Explicit Architectural Boundaries

| Boundary | Owned by **Ket** (Standalone / Self-Hostable) | Owned by **KetHub / External Tooling** |
| --- | --- | --- |
| **Compute & Runners** | Open `ket.verifier/v1` protocol, 3-tier `VerificationAttestation` (`unattested` / `self_attested` / `runner_attested`), standalone outbound `ket runner` (#199), lockfile-fingerprinted local dep sync (#195). | Managed warm Firecracker/gVisor microVM pools, auto-scaling, pre-baked OverlayFS/SquashFS lockfile env snapshots, billing & quotas. |
| **Deployments & UI** | `proposal.*` lifecycle events on the unified `KetEvent` envelope (#201, #210), semantic Frontier range diffs (#203), signed opaque correlation `metadata` (#202), offline local Web Review UI. | Vercel/Cloudflare/Fly deployment triggers, preview URLs & deployment status tracking, multi-repo web UI, GitHub App sync, ticket integrations. |
| **Security Detection & Response** | Deterministic `SecurityEvent` signals (`capability_denial`, `sandbox_violation`, `canary_leak`, `effect_path_introduced`, etc.) + signed enforcement actuators (`quarantine`, `step-up`, `revoke`+CRL, `excise --dry-run` / `M/T/C` excision) (#200). | Behavioral anomaly scoring, SIEM/SOAR playbooks, autonomous Security Sentinel agents, org-wide delegation-tree & incident dashboards. |
| **Formatting & Languages** | Formatter-independent canonical `SemanticGraph` Merkle roots; optional post-projection repo formatter execution on changed files only (#196); first-class signed, sandboxed installable `ket.plugin` system (#206) leading to standalone official `ket-lang-*` Rust plugins (#207). | Community & private enterprise plugin registries (HTTP/OCI), third-party language/DSL adapters. |

---

## 5. Today vs. North Star

| Pillar | Working Today on `main` | North Star Target (Open Issues by Milestone) |
| --- | --- | --- |
| **Local UX, Daemon & Onboarding** | Local `.ket/` store, `ket serve-http` loopback daemon, interactive offline Web Review UI, `ket-lsp` + VS Code/Cursor extension (#56), `ket sync` algebraic remote sync (#172), cross-platform installers (#57). | **M1:** Auto-managed `ket daemon` + `remotes.origin` + grouped `ket --help` (#194), `ket clone` + OIDC `ket login` (#212), `Preview` → `Proposal` rename & deployment decoupling (#210), declarative configurable environments + `promoteFrom` DAG (#211), post-projection repo formatters (#196), local edge lockfile-gated dep sync (#195). |
| **Disk-First & Pure-MCP Agents** | Local IDE lens (`open`/`land`/`sync`/`watch`), 5-verb `--profile agent` MCP, `ket agent-proxy`, Rust/TS SDKs, Streamable HTTP + SSE resources. | **M1:** Per-symbol preserved lens bases + SSE `watch --sync` (#181), structured `ket land`/`check` + `ket resolve --from-lens` (#182), zero-flag `ket lens spawn` (#183), `ket lens check-edit` + hooks (#184), disk `record-read` (#185); strict MCP schemas + proxy cleanup + `prompts/list` (#186), `ket_search` + rich/file `ket_read` (#187), surgical `old`/`new` + batch `ket_land` (#188), on-demand `ket_check` (#189), rendered superpositions + `frontierNotice` (#190), auto cert refresh (#192), superposition ownership & escalation (#193). **M2:** Pure-agent swarm demo (#204) & Track C live-LLM benchmark (#205). |
| **Goals, Events & Extensibility** | `goal_id` narrative ledger (`ket_story`), ad-hoc SSE broadcast, `ket diff` on local lens. | **M1:** Unified versioned `KetEvent` envelope + `Last-Event-ID` cursor replay (#201). **M2:** First-class stored/synced `Goal` lifecycle, stacked-goal checks & `ket goal abort` whole-goal excision (#209), signed opaque correlation `metadata` (#202), structured semantic Frontier range diffs (#203). |
| **Verification, Cloud Runners & Scale** | Warm incremental overlays (`WarmVerificationPool`), content-addressed verification cache, OS-level witness sandbox (#40), Loop-1 `redToGreen` + Loop-2 stateful model-checking/property probes (`quint`, `tla`, `fast-check`, `hypothesis`, `proptest`, `kani`) + counterexample pinning (#99), hosted `ket-server` with SQLite/PostgreSQL + S3 + incremental `sync_push` (#173, #174) + concurrent chunk GC (#171). | **M3:** 3-tier `VerificationAttestation` + optional outbound `ket runner` + `ket-server` MCP delegation (#199), stateless multi-replica `ket-server` HA + distributed SSE pub/sub + S3 small-chunk packing & presigned URLs (#175). |
| **Confidentiality, Security & Provenance** | `ML-DSA-87` client-side signing, capability delegation & separation of duties (#102), OIDC/SSO short-lived CA & signed CRLs (#59), Lean-verified `M/T/C` excision, RFC 8554 LMS/HSS releases (#58), SLSA v1.0 provenance, **`ML-KEM-1024` envelope encryption + typed `.env`/`SecretNode`s (#166)**, **granular read access control & encrypted code modules (#167)**, **fail-closed Git-bridge export boundary & telemetry redaction (#170)**, DEK crypto-shredding (#171). | **M2:** Deterministic `SecurityEvent` signals (`sandbox_violation`, `canary_leak`, `effect_path_introduced`) & graduated actuators (`quarantine`, `step-up`, `excise --dry-run`) (#200). **M3:** Private encrypted lenses/proposals (#169), enterprise KMS/HSM & threshold break-glass recovery (#168). |
| **Languages, Resources & Plugins** | Built-in lossless span-indexed TS/TSX, Rust, Svelte, Python (#39), polyglot resource linking (Tauri IPC, OpenAPI, SQL/Prisma, GraphQL), pointer-only `BlobRef` + FastCDC/Zstd `StorageCodec` (#160), pluggable `ResourceAdapter` registry with Tier-1 structured data (JSON/YAML/TOML/CSV) & Markdown adapters (#161), sandboxed `SHA-512`-pinned `ket.plugin/v1` ABI (#55), `BilingualMigrationTracker`. | **M4:** First-class installable `ket.plugin` system (dynamic lens lookup, warm sessions, `discover_tests`, signed official/private registries, `ket plugin` CLI) (#206), extracting first-party Rust adapters into official `ket-lang-*` plugins (#207), `DerivedFrom` deterministic artifacts (#164), media/vector (#162), Parquet/SQLite/Safetensors/ONNX + resource plugins (#163), ZIP/PDF codecs (#165), Blood language (#100, #101). |

---

## 6. Guiding Design Principles

As Ket evolves toward this North Star, every change is held to six non-negotiable standards:

1. **Deterministic core, untrusted edges:** Zero LLM calls on the happy path; canonical Merkle roots never depend on external formatters or community plugins. Every AI synthesizer, reviewer, or coding agent is an untrusted proposer judged by the deterministic algebra, capability, compiler, and witness referee.
2. **Fail closed, never silently drop work:** Missing compilers, missing reports, digest mismatches, scope escalations, degraded goals, or corrupt history always fail explicitly — and conflict resolution / lens sync must conserve every unrelated edit.
3. **Meet agents where they are:** Support both disk-first full-environment agents (Setup B) and pure-MCP stateless swarms (Setup A) as first-class citizens over the same live Frontier.
4. **Delegatable by default, separated by duty:** Never hardcode "human-only" where a capability-bearing independent principal (`approver != author`, `verifier != author`) can be delegated safely.
5. **Standalone & zero-trust by construction:** Ket runs completely local-first or self-hosted without KetHub; servers and relays never hold client private keys and never execute untrusted repository code in-process; provenance tiers (`unattested` / `self_attested` / `runner_attested`) are always cryptographically honest.
6. **Prove what matters:** Formalize core invariants in Lean 4 (`spec/KetSpec/`) and differentially test the Rust engine against the compiled oracle so implementation and specification never drift apart.
