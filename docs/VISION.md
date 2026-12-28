# Ket vision and target architecture

**Ket is version control for humans and coding agents working on the same software concurrently.** A developer working alongside several agents should be able to integrate independent changes continuously, see where assumptions conflict, and decide exactly what gets released.

Ket enforces the integrity of changes. Teams decide how to organize the work. The simplest workflow is **edit → land** on one Track. A team can add Goals, Proposals, approvals and Releases as needed. Repository policy determines which gates apply.

This document guides design decisions through M1–M4. The terminology below describes the target architecture. [Implementation status](#5-today-vs-north-star) distinguishes existing capabilities from roadmap work.

## 1. Which workflows shape Ket?

### Four first-class workflows

Design the architecture, CLI and documentation around these workflows. Test them end to end and measure the cost of coordination.

| Workflow | What success looks like |
| --- | --- |
| Solo development | A developer can initialize a repository, edit, inspect a diff and land a fix locally without setting up a server, creating a Goal or configuring a pipeline. This sets the complexity budget for every feature. |
| Continuous trunk-based development | Humans and agents work on one shared Track. Independent verified edits advance while a collision stays isolated to the affected work. Optimize for this case first. |
| Selective integration and release trains | A team can integrate complete, independent Goals while unfinished work continues on the source Track. Ket rejects a selection that would silently omit a required dependency. The team chooses when to cut a Release. |
| Disposable agent swarms | Short-lived workers discover code, receive scoped authority, check assumptions, submit changes, resolve or escalate conflicts and exit. Their signed contributions remain attributable after they disappear. |

### Five workflows supported by composition

Use existing operations before adding a command, policy or lifecycle. For example, run competing implementations on disposable Tracks from the same Frontier. An orchestrator benchmarks the alternatives, integrates the winner and removes the temporary Tracks.

| Workflow | Building blocks |
| --- | --- |
| Retrospective review | Subscribe to events, inspect witnesses and semantic diffs, then submit a correction or revert. Reserve excision for work that must be removed with its causal dependents. |
| Competing implementations | Use separate Tracks for isolation, Lenses for editing and Proposals for evaluating candidates. A Goal alone does not isolate edits. |
| Hotfixes and backports | Select the relevant patches and integrate them into each compatible Track under its own policy. Verify each resulting state. |
| Occasionally connected work | Work in a local store, then reconcile signed histories through native replication. |
| Follow-the-sun development | Hand off a shared Goal and its narrative history. Each contributor keeps their own identity and Lens. |

### External contributions through Proposals

An outside developer or agent with read access should be able to work in an independently governed copy and submit a signed Proposal without upstream write access. This is a capability of Proposals across trust boundaries. A fork is a relationship between repositories, so it needs no additional core object.

For example, a contributor offers a parser fix and an unrelated cleanup. The maintainer can review both, request a revision, reject the submission or integrate just the fix if it includes all required dependencies and preserves atomic Goals. Ket retains the original authorship and records who authorized integration upstream.

- **Admission.** Stage external changes separately. Check signatures, shared ancestry, dependencies and resource limits before review. Receiving a submission cannot advance a Track, grant authority or execute contributed code.
- **Review.** Upstream controls admission and authorization. A changed selection, revision or destination requires fresh authorization. Apply the same compatible rebase rules as for internal work. Run required checks in isolation without upstream secrets.
- **Transport.** Portable bundles support offline exchange in M2 ([#226](https://github.com/salaryman-inc/ket/issues/226)). In M3, `ket-server` adds permission to submit independently of permission to write ([#227](https://github.com/salaryman-inc/ket/issues/227)). Both paths use the same checks and work without KetHub.

### Four workflows outside the design target

Teams may use Tracks for **permanent product editions** or **long-term maintenance**. Leave variant matrices, maintenance schedules and automated backport selection to external tools. Hosts can organize **community contribution workflows** such as mailing lists and maintainer queues around Ket's Proposal interface. Manage **long-running initiatives** such as phased migrations by correlating independently shippable Goals through metadata.

Keep Git interoperability available for teams whose established workflows fit Git better. These use cases alone do not justify dedicated Ket subsystems.

## 2. Canonical vocabulary and lifecycle

Ket represents source as a lossless semantic graph with stable identities and typed relationships. Independent patches commute. When two edits disagree, preserve both variants and use witnesses to check the resolution. A clean textual merge can still violate an assumption, so verification must cover the actual combined state.

**Semantic identity and merge granularity are independent.** A function or class can keep one stable identity while Ket reconciles edits to individual statements or methods. The [planned reconciliation rules](semantic-graph-and-patch-algebra.md#planned-reconciliation-within-one-node) aim to combine compatible edits automatically when policy permits and the combined result passes verification. Preserve unresolved variants for review.

**Teams should be able to adopt Ket before their language has a plugin.** The target baseline is lossless file recovery for every format and built-in line diffs and three-way merging for ordinary text. Teams can adopt richer language or resource support later. A repository records its chosen handlers so collaborators agree on how to interpret a revision.

Changing that interpretation requires a reviewed migration. Existing revisions keep their identities, signatures and attribution. New plugins can help readers explore old content while keeping inferred relationships distinguishable from recorded facts. See the [plugin lifecycle](languages-and-polyglot.md#plugin-lifecycle-roadmap).

Keep the domain model small. Introducing another core concept requires an architectural justification. The pre-1.0 vocabulary migration uses clean breaks without deprecated aliases ([#211](https://github.com/salaryman-inc/ket/issues/211), [#221](https://github.com/salaryman-inc/ket/issues/221)).

| Concept | Responsibility |
| --- | --- |
| **Patch** | Express a signed change and the assumptions it depends on. |
| **Frontier** | Identify an exact repository state. |
| **Track** | Maintain a named, advancing Frontier with configurable integration, verification and approval policies. |
| **Lens** | Present a working view of the graph to a developer or disk-first agent. |
| **Goal** | Group related patches into an optional atomic unit of integration. |
| **Proposal** | Request automatic integration of a specific revision into a destination Track once all required conditions pass. |
| **Superposition** | Preserve competing changes to the same symbol until resolution. |
| **Witness** | Supply evidence for evaluating a change or resolution. |
| **Release** | Bind a version label to an exact Frontier through an immutable signed attestation, optionally including artifact checksums. |

**Land** submits new changes to a Track. **Integrate** incorporates existing changes from a Track or Proposal into a destination Track, preserving destination-only work. **Approve** authorizes a candidate under policy. **Release** designates a version. Deployment belongs to external systems.

### From submission to integration

Minimize the time between producing a correct change and incorporating it into the shared repository. Keep unfinished work in a Lens or open Goal. Submitting a Proposal declares readiness. A completed Goal can remain unsubmitted until its author wants it integrated. There is no separate draft Proposal or final merge step.

1. **Submit.** Record the destination and immutable patch set. Once admitted, make the revision available for review and start authorized verification concurrently. An orchestrator can use `proposal.created` to wake an independent reviewer agent. Ket must also work with human reviewers or no approval requirement.
2. **Respond immediately.** Send the first required failure to the proposer without waiting for other checks or review. Include the revision, failing check, relevant symbols or locations and actionable diagnostics. A failed check or requested change leaves the Proposal open for repair. A runner outage calls for a retry. Explicit rejection or withdrawal closes the request.
3. **Revise.** Submit corrected work as a new revision of the same Proposal. Retain prior evidence and decisions for audit. Late results for an older revision cannot authorize or block its replacement. A disconnected proposer or replacement agent can recover feedback through event replay.
4. **Integrate.** Whichever required gate passes last triggers an atomic check of the current revision, destination, policy, approvals, compatibility and verification evidence. If eligible, integrate exactly once. Recover pending decisions after restart without relying on a live author, reviewer or webhook.

For example, if verification takes 12 seconds and agent review takes 25 seconds, aim to integrate in about 25 seconds plus Ket's processing time. With no approval required, only the checks and integration remain. Target seconds to minutes for automated work and measure human review time separately.

### Approval priority and compatible rebases

Approval authorizes the reviewed changes for a specific destination. Verification establishes whether the exact resulting state meets policy. Preserve the signed review context across compatible base advances. Reuse evidence only when its inputs remain valid. If the destination advances during verification, re-evaluate against its latest state before committing.

- A viable approved revision awaiting checks takes priority over later conflicting changes on that Track. Check the combined effect of protected candidates in approval order. Allow independent work and compatible edits to the same symbol to advance without repeat review.
- Block an incompatible incoming landing, integration or approval and explain the conflict to its author. An unapproved Proposal reserves nothing. A compatible refresh alone neither creates a revision nor invalidates approval.
- Release protection on definitive failure, requested changes, supersession, rejection, withdrawal, loss of authority or integration. Bound protection during outages. Security excision and safety rollbacks take precedence.

### Lifecycle guarantees

- A single `main` Track is sufficient. Projects can declare `tracks.defaultLanding`, `tracks.defaultProposalBase` and optional `integrateFrom` restrictions. Enforce destination policy and verify the resulting state on both Track and Proposal integration paths.
- One-off patches with `goal_id: None` need no Goal ceremony. Under [#209](https://github.com/salaryman-inc/ket/issues/209), only an explicit human or agent action can move a Goal from `open` to `complete`. Tentative, pending, conflicting or excised work blocks completion. Late patches reopen the Goal. Excision degrades it. Both invalidate stale approvals.
- Track inclusion is independent of Goal completion. A complete Goal can be integrated into several Tracks. Reverting on one destination leaves the others intact. Distinguish current inclusion from historical integration.
- Before discarding an experiment, `ket goal abort <id> --dry-run` shows the affected patches. Whole-Goal excision removes the selected work and causally tainted dependents while preserving unrelated changes.
- Under [#222](https://github.com/salaryman-inc/ket/issues/222), a Release remains discoverable, verifiable and reproducible after the source Track advances or disappears. Withdrawal preserves the signed record. External systems track where a version runs.

## 3. Two agent access models (Setup A & Setup B)

Both models serve the same workflows. **Full-environment agents**, **pure-MCP stateless agents**, and **humans in IDEs** can collaborate on the **same live Frontier** at the same time:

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
- **Reference Swarm Blueprint & Live Benchmark (#204, #205):** Contract-first Wave 0 → parallel module-scoped pure coder Wave 1 (with pinned `goalId` certs) → independent Reviewer/Sentinel Wave 2, validated end-to-end against Git worktrees and Setup B in the Suite C Live-LLM Swarm Benchmark.

---

## 4. System topology and responsibilities

Ket runs locally or self-hosted without KetHub. The core enforces patch algebra, causal integrity, authorization, verification and recovery. The CLI, SDKs and MCP expose these operations to people and agents. KetHub and external clients coordinate work through those same interfaces, including agent assignment, experiment selection, project planning, release scheduling and deployment.

### Progressive Adoption Ladder
1. **Local only (`ket` + auto-managed `ket daemon` #194):** Zero servers, zero runners. All parsing, signing, verification, and local Review UI run on the developer's machine.
2. **`ket-server` alone + local edge `ket daemon`s:** Multi-tenant HTTP(S) sync, OIDC/SSO CA & CRLs, org/repo policies, cross-machine SSE fanout, cryptographic & algebraic push verification, SLSA provenance, and read-only remote MCP. Code verification runs on each local edge (optionally emitting `self_attested` provenance).
3. **`ket-server` + optional outbound `ket runner` (#199):** Unlocks remote write MCP for env-less Setup A agents, always-on Loop-2 probes & proposal verification, and independent `runner_attested` (`verifier != author`, `canAttestVerification`) integration gates—**while `ket-server` itself never executes untrusted repository code or community language plugins**.

### Explicit Architectural Boundaries

| Boundary | Owned by **Ket** (Standalone / Self-Hostable) | Owned by **KetHub / External Tooling** |
| --- | --- | --- |
| **External contributions** | Signed Proposal exchange, submission permissions, provenance, isolated review and upstream integration policy. | Hosted fork creation and discovery, discussions, notifications, reputation and moderation. |
| **Compute & Runners** | Open `ket.verifier/v1` protocol, 3-tier `VerificationAttestation` (`unattested` / `self_attested` / `runner_attested`), standalone outbound `ket runner` (#199), lockfile-fingerprinted local dep sync (#195). | Managed warm Firecracker/gVisor microVM pools, auto-scaling, pre-baked OverlayFS/SquashFS lockfile env snapshots, billing & quotas. |
| **Deployments & UI** | `track.*`, `proposal.*` and `release.*` lifecycle events on the unified `KetEvent` envelope (#201, #210), semantic Frontier range diffs (#203), signed opaque correlation `metadata` (#202), offline local Web Review UI. | Vercel/Cloudflare/Fly deployment triggers, preview URLs & deployment status tracking, multi-repo web UI, GitHub App sync, ticket integrations. |
| **Security Detection & Response** | Deterministic `SecurityEvent` signals (`capability_denial`, `sandbox_violation`, `canary_leak`, `effect_path_introduced`, etc.) + signed enforcement actuators (`quarantine`, `step-up`, `revoke`+CRL, `excise --dry-run` / `M/T/C` excision) (#200). | Behavioral anomaly scoring, SIEM/SOAR playbooks, autonomous Security Sentinel agents, org-wide delegation-tree & incident dashboards. |
| **Formatting & Languages** | Formatter-independent canonical `SemanticGraph` Merkle roots; optional post-projection repo formatter execution on changed files only (#196); built-in text handling (#245), shared plugin host (#206), portable repository requirements (#242) and migration validation (#243). | Plugin catalogs, third-party language and resource adapters, managed analysis workers and upgrade review interfaces. |

---

## 5. Today vs. North Star

| Pillar | Working Today on `main` | North Star Target (Open Issues by Milestone) |
| --- | --- | --- |
| **External contributions** | Signed patches and native replication between repositories. | **M2** — Portable Proposal export, isolated import and review (#226). **M3** — Remote submission and revision through `ket-server` (#227). |
| **Local UX, Daemon & Onboarding** | Local `.ket/` store, `ket serve-http` loopback daemon, interactive offline Web Review UI, auto-rebasing `Proposal` workflow (`ket proposal`, `proposal:<slug>`, `canApproveProposals`, #210), `ket-lsp` + VS Code/Cursor extension (#56), `ket sync` algebraic remote sync (#172), cross-platform installers (#57). | **M1:** Auto-managed `ket daemon` + `remotes.origin` + grouped `ket --help` (#194), `ket clone` + OIDC `ket login` (#212), declarative Tracks, `integrateFrom` and `ket integrate` (#211, #221), post-projection repo formatters (#196), local edge lockfile-gated dep sync (#195). |
| **Disk-First & Pure-MCP Agents** | Local IDE lens (`open`/`land`/`sync`/`watch`), 5-verb `--profile agent` MCP, `ket agent-proxy`, Rust/TS SDKs, Streamable HTTP + SSE resources. Structured `ket check` and `ket resolve --from-lens` (#182), semantic `ket_search` and rich `ket_read` (#187). | **M1:** Per-symbol preserved lens bases + SSE `watch --sync` (#181), zero-flag `ket lens spawn` (#183), `ket lens check-edit` + hooks (#184), disk `record-read` (#185); strict MCP schemas + proxy cleanup + `prompts/list` (#186), surgical `old`/`new` + batch `ket_land` (#188), on-demand `ket_check` (#189), rendered superpositions + `frontierNotice` (#190), auto cert refresh (#192), superposition ownership & escalation (#193). **M2:** Pure-agent swarm demo (#204) & Suite C live-LLM benchmark (#205). |
| **Proposal integration** | Auto-rebasing Proposals and versioned `KetEvent` replay (#201). | **M1** — [Automatic integration and approval priority](https://github.com/salaryman-inc/ket/issues/230) and [revision history and immediate feedback](https://github.com/salaryman-inc/ket/issues/231). |
| **Goals, Events & Extensibility** | `goal_id` narrative ledger (`ket_story`), `ket diff` on local lens. | **M2:** First-class stored/synced `Goal` lifecycle, per-Track inclusion, stacked-goal checks & `ket goal abort` whole-goal excision (#209), signed opaque correlation `metadata` (#202), structured semantic Frontier range diffs (#203), replicated Release registry and checkout (#222). |
| **Verification, Cloud Runners & Scale** | Warm incremental overlays (`WarmVerificationPool`), content-addressed verification cache, OS-level witness sandbox (#40), Loop-1 `redToGreen` + Loop-2 stateful model-checking/property probes (`quint`, `tla`, `fast-check`, `hypothesis`, `proptest`, `kani`) + counterexample pinning (#99), hosted `ket-server` with SQLite/PostgreSQL + S3 + incremental `sync_push` (#173, #174) + concurrent chunk GC (#171). | **M3:** 3-tier `VerificationAttestation` + optional outbound `ket runner` + `ket-server` MCP delegation (#199), stateless multi-replica `ket-server` HA + distributed SSE pub/sub + S3 small-chunk packing & presigned URLs (#175). |
| **Confidentiality, Security & Provenance** | `ML-DSA-87` client-side signing, capability delegation & separation of duties (#102), OIDC/SSO short-lived CA & signed CRLs (#59), Lean-verified `M/T/C` excision, RFC 8554 LMS/HSS releases (#58), SLSA v1.0 provenance, **`ML-KEM-1024` envelope encryption + typed `.env`/`SecretNode`s (#166)**, **granular read access control & encrypted code modules (#167)**, **fail-closed Git-bridge export boundary & telemetry redaction (#170)**, DEK crypto-shredding (#171). | **M2:** Deterministic `SecurityEvent` signals (`sandbox_violation`, `canary_leak`, `effect_path_introduced`) & graduated actuators (`quarantine`, `step-up`, `excise --dry-run`) (#200). **M3:** Private encrypted lenses/proposals (#169), enterprise KMS/HSM & threshold break-glass recovery (#168). |
| **Languages, Resources & Plugins** | Built-in lossless span-indexed TS/TSX, Rust, Svelte, Python (#39), polyglot resource linking (Tauri IPC, OpenAPI, SQL/Prisma, GraphQL), pointer-only `BlobRef` + FastCDC/Zstd `StorageCodec` (#160), pluggable `ResourceAdapter` registry with Tier-1 structured data (JSON/YAML/TOML/CSV) & Markdown adapters (#161), sandboxed `SHA-512`-pinned `ket.plugin/v1` ABI (#55), `BilingualMigrationTracker`. | Built-in text merging (#245) can ship independently. Reconciliation within a semantic node (#247) reuses that engine alongside optional structural merging. **M4** includes the shared plugin platform (#206, #240), repository locks (#242), schema migrations (#243), historical interpretation (#244) and official language and resource packages (#207, #241). Format work includes generated artifacts (#164), media (#162), data and models (#163), containers (#165) and Blood (#100, #101). |

---

## 6. Guiding Design Principles

As Ket evolves toward this North Star, every change is held to six non-negotiable standards:

1. **Deterministic core, untrusted edges:** Zero LLM calls on the happy path; core computes canonical Merkle roots from accepted graph state. Replay requires neither a formatter nor the plugin that proposed the operations. Every AI synthesizer, reviewer, or coding agent is an untrusted proposer judged by the deterministic algebra, capability, compiler, and witness referee.
2. **Fail closed, never silently drop work:** Missing compilers, missing reports, digest mismatches, scope escalations, degraded goals, or corrupt history always fail explicitly — and conflict resolution / lens sync must conserve every unrelated edit.
3. **Meet agents where they are:** Support both disk-first full-environment agents (Setup B) and pure-MCP stateless swarms (Setup A) as first-class citizens over the same live Frontier.
4. **Delegatable by default, separated by duty:** Never hardcode "human-only" where a capability-bearing independent principal (`approver != author`, `verifier != author`) can be delegated safely.
5. **Standalone & zero-trust by construction:** Ket runs completely local-first or self-hosted without KetHub; servers and relays never hold client private keys and never execute untrusted repository code in-process; provenance tiers (`unattested` / `self_attested` / `runner_attested`) are always cryptographically honest.
6. **Prove what matters.** Formalize core invariants in Lean 4 (`spec/KetSpec/`) and differentially test the Rust engine against the compiled oracle so implementation and specification never drift apart.

### Deciding whether a feature belongs in Ket

1. Which first-class workflow measurably improves?
2. Which integrity or security guarantee requires enforcement inside Ket?
3. Can existing primitives express the behavior safely?
4. Can an external client coordinate it through the CLI, SDK, MCP or event APIs?
5. What complexity do users pay if they never use the feature?
6. Which assumptions would it impose on unrelated workflows?

Prefer composition when it works. If clients cannot implement a workflow safely, identify the missing guarantee and add the smallest operation that enforces it. For example, Ket must reject a partial atomic Goal. An external scheduler can decide which eligible Goals ship on Thursday.

Prioritize correctness, recovery and agent usability over new workflow modes. Use [Suite C (#205)](https://github.com/salaryman-inc/ket/issues/205) to compare real tasks against Git worktrees and measure completion time, token use, conflict recovery and passing tests. Check the overhead on conflict-free work as well.

Measure time to review start, first failure to proposer feedback, submission to integration and the delay between the final gate passing and integration. Under sustained concurrent edits, track unnecessary re-verification, repeat approvals, starvation and independent integrations per second.
