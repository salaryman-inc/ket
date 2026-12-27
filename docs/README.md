# Ket Design Documentation

Welcome to the plain-English design documentation for **Ket** — a version control system built for teams of humans and autonomous coding agents working on the same codebase at the same time.

Traditional version control (like Git) treats a codebase as plain text files edited on isolated branches and merged line-by-line after the fact. That model works well for humans sending occasional pull requests, but breaks down when dozens of coding agents modify the same modules concurrently: import blocks collide, harmless refactors trigger merge conflicts, silent contract breaks sneak past text merges, and a single bad edit can stall an entire merge queue.

Ket replaces text diffs and branches with a **live semantic graph**, **typed patch operations that commute mathematically**, **side-by-side superpositions for real collisions**, **automatic contract and test verification**, and **cryptographic capability-based delegation**.

## Onboarding & Practical Guides

Start here if you want to install Ket, adopt it on a real repository, or configure agents and policies:

| Guide | What It Covers |
| --- | --- |
| [Quickstart on an Existing Git Repo](quickstart-existing-repo.md) | Install `ket` (`install.sh`, `install.ps1`, `cargo-binstall`, or source), initialize an existing repository, land semantic edits, and sync with GitHub in under 5 minutes. |
| [Connecting Coding Agents](connecting-coding-agents.md) | Configure Claude Code, Cursor, and Codex via `ket agent-proxy` and `ket serve-http`, issue scoped short-lived certificates, and set up attenuated multi-agent sub-delegation. |
| [Security & Capability Policy Playbook](security-capability-policy-guide.md) | Configure `.ket/config.json`, capability delegation and separation of duties (`approver != author`), OS-level witness sandboxing, surgical excision, and signed release verification. |
| [Self-Hosting `ket-server`](self-hosting-ket-server.md) | Deploy `ket-server` with SQLite WAL or PostgreSQL + S3/MinIO, migrate from JSON metadata, and manage orgs/repos/actors/tokens via `ket server`. |

## Architecture & Design Docs

Every design document below describes **how Ket actually works today** (honestly calling out current limitations and open issues), followed by the long-term **North Star Vision**:

| Document | What It Explains |
| --- | --- |
| [Architecture Overview](architecture-overview.md) | End-to-end crate map (`ket-core` through hosted multi-tenant `ket-server`), pluggable storage backends, OIDC/SSO CA, OpenTelemetry observability, and SLSA v1.0 provenance. |
| [Semantic Graph & Patch Algebra](semantic-graph-and-patch-algebra.md) | How code is stored as functions, types, and edges; why unrelated edits combine cleanly without merge commits; how superpositions (`A ⊕ B`), causal assumptions, and the Frontier Solver work. |
| [Verification & Finality](verification-and-finality.md) | How Ket checks edits before and after landing: warm incremental typechecking, dirty-cone test selection, strict per-case red-to-green evidence, and two-stage finality (`Tentative` → `Settled` / `RolledBack`). |
| [Languages & Polyglot Support](languages-and-polyglot.md) | How Ket handles real TypeScript/TSX, Rust, Svelte, and Python projects without custom syntax, how assets and ignores work, Tauri cross-language IPC linking, and Tier-2 plugin pinning. |
| [Security, Identity & Delegation](security-and-delegation.md) | Post-quantum `ML-DSA-87` client-side signing, capability-based permissions and separation of duties (no hardcoded human-only gates), attenuated certificate sub-delegation, surgical actor excision, and `LMS` release attestations. |
| [Environments, Previews & Workflows](environments-previews-and-workflows.md) | Lenses vs. branches, `dev`/`staging`/`prod` promotion gates, live auto-rebasing Preview Lenses, composed previews, signed deployment webhooks, Interactive Local Web Review UI (`GET /`), `ket-lsp` + VS Code/Cursor IDE integration, MCP agent workflows, and Git/native sync. |
| [Storage, Durability & Formal Verification](storage-and-formal-verification.md) | Crash-safe atomic transactions, `SHA-384` content-addressed storage, delta-packed checkpoints, verified prefix caches, `ket fsck`, legacy recovery, and the machine-checked Lean 4 specification & 600-trace differential oracle. |
| [North Star Vision](VISION.md) | Where Ket is heading: the full paradigm-shift design combining the original architecture spec, current progress, and all open roadmap issues. |

## Operational Guides (Repository Root)

If you want command-by-command usage instructions rather than architecture explanations, see the root guides:

- [Quick start & CLI overview](../README.md)
- [Keys, certificates, capabilities, and delegation](../ACCESS.md)
- [Connecting coding agents via MCP & `ket agent-proxy`](../AGENTS-MCP.md)
- [Storage format, `ket fsck`, upgrades, and recovery](../STORAGE.md)
- [Git bridge and native filesystem sync](../SYNC.md)
- [Running and interpreting benchmarks](../BENCHMARKS.md)
