# Ket Design Documentation

Welcome to the plain-English design documentation for **Ket** — a version control system built for teams of humans and autonomous coding agents working on the same codebase at the same time.

Traditional version control (like Git) treats a codebase as plain text files edited on isolated branches and merged line-by-line after the fact. That model works well for humans sending occasional pull requests, but breaks down when dozens of coding agents modify the same modules concurrently: import blocks collide, harmless refactors trigger merge conflicts, silent contract breaks sneak past text merges, and a single bad edit can stall an entire merge queue.

Ket replaces text diffs and branches with a **live semantic graph**, **typed patch operations that commute mathematically**, **side-by-side superpositions for real collisions**, **automatic contract and test verification**, and **cryptographic capability-based delegation**.

## Onboarding & Practical Guides

Start here if you want to install Ket, adopt it on a real repository, or configure agents and policies:

| Guide | What It Covers |
| --- | --- |
| [Quickstart on an Existing Git Repo](quickstart-existing-repo.md) | Install `ket` (`install.sh`, `install.ps1`, `cargo-binstall`, or source), initialize an existing repository, land semantic edits, and sync with GitHub in under 5 minutes. |
| [Configuration Precedence & Policy Authority](configuration.md) | Understand scopes (`default`, `machine`, `user`, `repository`, `lens`, `env`, `flag`), authority classes, `ket config` inspection/editing, secret redaction, and backend parity. |
| [Connecting Coding Agents](connecting-coding-agents.md) | Configure Claude Code, Cursor, and Codex via `ket agent-proxy` and `ket daemon start`, issue scoped short-lived certificates, and set up attenuated multi-agent sub-delegation. |
| [Security & Capability Policy Playbook](security-capability-policy-guide.md) | Configure `.ket/config.json`, capability delegation and separation of duties (`approver != author`), OS-level witness sandboxing, surgical excision, and signed release verification. |
| [Self-Hosting `ket-server`](self-hosting-ket-server.md) | Deploy `ket-server` with SQLite WAL or PostgreSQL + S3/MinIO, migrate from JSON metadata, and manage orgs/repos/actors/tokens via `ket server`. |

## Architecture & Design Docs

Every design document below describes **how Ket actually works today** (honestly calling out current limitations and open issues), followed by the long-term **North Star Vision**:

| Document | What It Explains |
| --- | --- |
| [North Star Vision & Target Architecture](VISION.md) | **Start here when implementing roadmap issues:** canonical vocabulary (`Track → Goal → Proposal → Integrate → Release`), Setup A (pure-MCP) & Setup B (disk-first) agent workflows, Ket vs. KetHub boundaries, and the M1–M4 roadmap. |
| [Architecture Overview](architecture-overview.md) | End-to-end crate map (`ket-core` through hosted multi-tenant `ket-server`), client vs. local edge daemon vs. control plane vs. optional `ket runner` responsibilities, pluggable storage backends, OIDC/SSO CA, OpenTelemetry observability, and SLSA v1.0 provenance. |
| [Semantic Graph & Patch Algebra](semantic-graph-and-patch-algebra.md) | How code is stored as functions, types, and edges; why unrelated edits combine cleanly without merge commits; how superpositions (`A ⊕ B`), causal assumptions, and the Frontier Solver work. |
| [Verification & Finality](verification-and-finality.md) | How Ket checks edits before and after landing: warm incremental typechecking, dirty-cone test selection, strict per-case red-to-green evidence, and two-stage finality (`Tentative` → `Settled` / `RolledBack`). |
| [Languages & Polyglot Support](languages-and-polyglot.md) | How Ket handles TS/TSX, Rust, Svelte, Python, structured data/Markdown (`ResourceAdapter`), `BlobRef` assets, `.env` secrets, Tauri/REST/SQL/GraphQL contract linking, and the [planned plugin lifecycle](languages-and-polyglot.md#plugin-lifecycle-roadmap) covering generic text, shared packages, migrations and historical interpretation. |
| [Canonical Projection (Rust & TypeScript)](canonical-projection.md) | Deterministic, project-configured canonical formatting (`#323`) for checkout, export, Git bridge, and lenses—versioned settings, pinned backends inside the plugin trust boundary, rendered-output caching, adoption guide, and when a separate formatter is still needed. |
| [Security, Identity & Delegation](security-and-delegation.md) | Post-quantum `ML-DSA-87` signing, `ML-KEM-1024` confidentiality scopes & granular read AC (#166, #167, #170), capability delegation & separation of duties, surgical actor/goal excision, 3-tier `VerificationAttestation` (#199), and deterministic `SecurityEvent` signals & actuators (#200). |
| [Tracks, Proposals & Workflows](tracks-proposals-and-workflows.md) | Goals & lenses vs. branches, declarative project-configurable Tracks & `integrateFrom` DAGs (#211, #221), auto-rebasing Proposals (submission as integration request, approval as authorization, automatic integration #230/#231), Setup A (pure-MCP) & Setup B (disk-first) agent workflows, Interactive Local Web Review UI, Git/native sync, and upgrade guide. |
| [Storage, Durability & Formal Verification](storage-and-formal-verification.md) | Crash-safe atomic transactions, `SHA-384` content-addressed storage, delta-packed checkpoints, verified prefix caches, `ket fsck`, legacy recovery, and the machine-checked Lean 4 specification & 600-trace differential oracle. |
| [Signed Change Sets (`ket-change-set-v1`)](change-sets/README.md) | Versioned specification, threat model, rollout checklist, and interoperable ML-DSA-87 test vectors for mandatory single-author signed change sets with independently addressable causal patches ([#387](https://github.com/salaryman-inc/ket/issues/387); writes gated on [#388](https://github.com/salaryman-inc/ket/issues/388) and rollout criteria). |
| [Cross-Process Commits, Locking & Recovery](cross-process-commits-and-locking.md) | Global 4-level lock order, snapshot -> verify-outside-lock -> recheck-and-commit protocol, bounded contention retries, upload leases for GC safety, and idempotent recovery of uncertain submissions across independent lenses. |
| [Per-User Service Installation & Lifecycle](per-user-service.md) | Install, enable, stop, restart, upgrade, roll back, diagnose (`ket doctor`), and uninstall the bundled `ket-daemon` via systemd, launchd, or Windows Task Scheduler. |
| [Optional Per-User Service IPC Contract](service-ipc-contract.md) | Authenticated local IPC, ownership fencing, caller authorization, durable receipts, and recovery primitives. |
| [Multi-Repository Workspace Host](workspace-host.md) | Shared `ket-workspace-host` primitives for canonical store identity, non-scanning lazy discovery, single-flight activation, RAII lease-protected residency, scoped isolation, disposable registries, and `#425` recovery across local services and `ket-server`. |
| [Native File Cloning (`APFS`, Linux Reflink, `ReFS`)](native-file-cloning.md) | Native copy-on-write backends (`#353`), edge-case & fallback guarantees, embedded/service parity, and manual or dedicated-runner verification for `Btrfs`, `XFS`, `APFS`, and `ReFS` / `Dev Drive`. |

## Operational Guides (Repository Root)

If you want command-by-command usage instructions rather than architecture explanations, see the root guides:

- [Quick start & CLI overview](../README.md)
- [CLI Contract: Non-Interactive Behavior, Structured Output, Safety & Errors](cli-contract.md)
- [Standalone Ket CLI Contract for CI & Ephemeral Runners](ci-standalone-cli-contract.md)
- [Keys, certificates, capabilities, and delegation](../ACCESS.md)
- [Connecting coding agents via MCP & `ket agent-proxy`](../AGENTS-MCP.md)
- [Resumable scoped agent subscriptions (`ket_changes`, event cursors vs Frontiers)](resumable-subscriptions.md)
- [Storage format, `ket fsck`, upgrades, and recovery](../STORAGE.md)
- [Git bridge and native filesystem sync](../SYNC.md)
- [Running and interpreting benchmarks](../BENCHMARKS.md)
- [Authenticated MCP latency & verified-change benchmark study](mcp-latency-benchmark.md)
- [Live Proposal auto-rebase scale & latency study](proposal-refresh-benchmark.md)
- [Targeted Rust & TypeScript projection performance guard](projection-performance-benchmark.md)
