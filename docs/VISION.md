# Ket North Star Vision

> **Thesis:** Stop retrofitting 2005 file-and-branch version control onto fleets of autonomous coding agents. Make the repository a **live, verified, post-quantum-signed semantic graph** where independent edits commute mathematically, real conflicts isolate into witness-guided superpositions, any workflow can be safely delegated to permissioned agents, and software evolves continuously from first edit to production.

This document lays out the **North Star architecture** Ket is building toward — combining the original paradigm-shift vision, what is already working in the Rust + Lean 4 engine today, and the roadmap tracked in open GitHub issues.

---

## 1. The Four Shifts That Define the North Star

Git was designed in 2005 for humans mailing text diffs on a mailing list. When dozens of autonomous agents and humans build software together at high velocity, four foundational shifts unlock an order-of-magnitude leap in safety and throughput:

1. **From text files to a lossless semantic graph:** Code lives as stable-ID functions, types, polyglot resources, and typed edges. Files, imports, and formatting are lossless projections — never a source of false merge conflicts.
2. **From 3-way line diffs to algebraic patches and first-class superpositions:** Independent edits commute mathematically in milliseconds. True collisions on the same symbol become typed `A ⊕ B` superpositions that never block unrelated work and collapse through witness-guided synthesis that preserves *both* sides' guarantees.
3. **From branches and serial merge queues to continuous verified Frontiers & live Lenses:** Every green connected component advances in parallel, breaking cross-module refactors land atomically as entangled components, and previews rebase and compose automatically over live production.
4. **From spoofable branch permissions and human bottlenecks to cryptographic capability delegation:** Every principal — human, coding agent, reviewer agent, security agent, release agent, or orchestrator — authenticates with post-quantum `ML-DSA-87` keys or attenuated short-lived certificates. Security is enforced by **least-privilege capabilities** and **separation of duties (`approver != author`)**, so *as little as possible depends on a human in the loop* while remaining provably fail-closed and surgically reversible.

---

## 2. Today vs. North Star

| Pillar | Working Today | North Star Target (Open Issues) |
| --- | --- | --- |
| **Syntax & Projection** | Lossless span-indexed AST projection (`SymbolSpanRef`) across all Tier-1 adapters (`oxc_parser` TS/TSX, `syn`/`proc-macro2` Rust, Svelte SFC, Python) and Tier-2 `ket.plugin/v1` external plugins with uniform capture-avoiding alpha-renaming and byte-for-byte comment/macro/overload preservation (#39, #55). | **Incremental CST reuse & Blood Tier-1 promotion:** Persistent syntax tree reuse across edits and native Tier-1 Blood integration (#100, #101). |
| **Verification Speed** | Warm incremental overlays (`WarmVerificationPool`), content-addressed verification cache (`.ket/cache/`, positive + negative verdicts keyed on verifier fingerprint, witness/suite hash, transitive dirty-cone Merkle hash, and config assets), dirty-cone witness indexing, delta-packed checkpoints, 100k–1M node low-latency solving. | **Distributed shared build/verification cache (via `ket-server` #59):** Optional remote read-through sharing of verified deterministic cache entries across CI and agent fleets while preserving local fail-closed verification. |
| **Behavioral Assurance** | Loop-1 typecheck + inline witnesses + per-case red-to-green (Vitest, Jest, pytest, Cargo) + sandboxed Loop-2 stateful model-checking & property-based probes (`quint`, `tla`, `fast-check`, `hypothesis`, `proptest`, `kani`, structured JSON) with shortest/shrunk `CounterexampleTrace` rollback, synchronous `requireOnPromoteEnvs` promotion gates, closed-loop Layer-1 regression pinning (`ket_pin_counterexample` / `ket witness pin-counterexample`), and `CapabilityPolicy.protectedWitnesses` invariant locks (#99). | **Continuous fuzzing fleets & Blood `verify.spec` integration:** Distributed background fuzzing corpora and native compiler-checked `verify.spec` model checking for Blood (#59, #101). |
| **Execution Isolation** | Static `EffectNet`/`EffectDb` detection + OS-level witness sandbox (#40): Linux `bwrap`/`unshare` + `prlimit`, macOS Seatbelt + `ulimit`, Windows AppContainer + Job Objects, capability-threaded network gating, fail-closed fallback (`--unsafe-unsandboxed-witnesses` opt-in), and `KET_TRUST_PROJECT_RUNNERS=1` for project suites. | **Deterministic effect cassettes & microVM isolation:** Record/replay deterministic outbound network/DB cassettes for authorized effects and optional hardware-virtualized microVM sandboxes for multi-tenant hosted execution. |
| **Polyglot & Language Ecosystem** | Built-in TS/TSX, Rust, Svelte, Python; live incremental polyglot resource re-linking with persisted assumptions across Tauri IPC, OpenAPI/REST, SQL/Prisma, and GraphQL; sandboxed `SHA-512`-pinned Tier-2 `ket.plugin/v1` external plugin ABI (#55); durable `BilingualMigrationTracker` CLI & MCP workflow (`.ket/migrations.json`). | **Ecosystem Tier-2 plugins & Blood language (#100, #101):** Community Tier-2 plugins (Go, Java, C#, Blood #100), Protobuf/gRPC linkers, and first-class Tier-1 Blood integration (#101) leveraging compiler-checked `needs`/`provide` effects, `where` refinements, and `verify.spec` model checking. |
| **Dependencies & Migrations** | Formal Lean 4 specs (`Dependencies.lean`, `Migration.lean`), durable `.ket/migrations.json` `BilingualMigrationTracker` with moving-target invalidation, bottom-up cutover gates, CLI (`ket migration`), and MCP tools (#55). | **Graph-native subgraph dependencies & automated differential fuzzing:** Pull only the minimal `Closure(used)` subgraph from an upstream Settled Frontier (eliminating SemVer false lockouts, diamond hell, and unreachable CVEs while blocking upstream `EffectNet` supply-chain attacks), and run automated cross-language differential fuzzing over bilingual twins. |
| **Identity, Delegation & Releases** | Pure `ML-DSA-87` client-side signing, capability-based delegation & separation of duties (#102), attenuated cert sub-delegation + cascading revocation, **OIDC/SSO short-lived `ML-DSA-87` CA & signed CRL distribution (`ket-server`, #59)**, `M/T/C` causal taint excision, standards-compliant **RFC 8554 / NIST SP 800-208 LMS + HSS** releases (#58) with SHA-256/SHAKE256 parameter sets, official KAT vectors, pinned `.ket/config.json` trust roots, low-leaf warnings, and signed key rotation/revocation. | **SPIFFE/mTLS workload federation & hardware-backed CA KMS:** Plug cloud HSM/KMS root keys and SPIRE SVID attestation into `ket-server`'s `CaService`. |
| **Human & Agent Experience** | CLI, local IDE lens, 5-verb MCP agent profile, `ket agent-proxy`, SSE + Streamable HTTP, minimal frontier-cached binding context, **Interactive Local Web Review UI** (`GET /` on `ket serve-http`, 100% offline, live SSE Frontier/preview dashboard, side-by-side superposition collapse with live `ket_check`, causal DAG/audit/narrative explorer, and zero-trust client-signed ML-DSA-87 approval/co-sign/excision via `ket sign`), **`ket-lsp`** (`ket lsp` + standalone `ket-lsp` with zero-polling SSE diagnostics, hover provenance, CodeLens/CodeActions, and `ket/status` updates) + VS Code/Cursor extension (`editors/vscode/`) (#56), multi-OS CI (Linux/macOS/Windows), automated 5-target release pipeline (`SHA512SUMS` + dogfooded RFC 8554 LMS/HSS attestation), `install.sh` / `install.ps1` / `cargo-binstall` / Homebrew formula, and 5-minute onboarding guides (#57). | **Multi-editor & hosted review experience:** First-class Neovim/Zed plugins consuming `ket-lsp`, hosted multi-repo web review console on `ket-server`, and optional browser hardware-key/WebAuthn local signer bridge. |
| **Team & Cloud Scale** | Single-repo durable local daemon + Git bridge + native local & HTTP(S) `push`/`pull` + **hosted multi-tenant `ket-server` foundation (#59)** with pluggable object storage (local disk & S3-compatible `SigV4`) and metadata store (JSON & SQL-compatible table interface), org-wide `CapabilityPolicy` inheritance, multi-tenant MCP Streamable HTTP & isolated per-repo SSE, shared preview environments, structured `tracing`/OpenTelemetry/Prometheus observability, and SLSA v1.0 / audit provenance export. | **Distributed shared verification cache & multi-region HA clustering:** Remote read-through sharing of verified deterministic cache entries and active-active multi-region `ket-server` clusters. |

---

## 3. How the Pieces Fit Together in the North Star

Picture a 50-agent + human engineering team operating at the North Star:

1. **Delegated Autonomy Without Human Bottlenecks:**
   - An organization's root policy delegates scoped capabilities through short-lived OIDC/SPIFFE certificates (#59) and attenuated sub-delegation (#102).
   - **Orchestrator agents** (`canIssueCerts`) spin up short-lived, module-scoped **coding agents** for individual tasks.
   - **Security/policy agents** (`canApproveEffects`) automatically audit and co-sign legitimate network/DB additions while blocking exfiltration.
   - **Verifier agents** (`allowProtectedWitnessEdits` / `canApproveProtectedWitnesses`) maintain domain invariants and model-checking specs (#99).
   - **QA & release agents** (`canApprovePreviews`, `canApproveEnvs: ["staging", "prod"]`) run composed preview checks, approve clean previews, promote to `prod`, and attest releases with standards-compliant RFC 8554 / SP 800-208 LMS/HSS.
   - Humans step in **only when genuinely needed** — for product direction, true specification conflicts where competing witnesses are mutually unsatisfiable, or high-level policy updates — using the interactive Web Review UI and `ket-lsp` (#56) plus intent-grouped Narrative Views (`ket_story`).

2. **Monotonically Stronger Codebases:**
   - Every routine edit hits warm incremental overlays and the content-addressed verification cache inside an OS-enforced sandbox (#40), landing in milliseconds.
   - Background stateful model checkers and property-based probes (#99) continuously search for subtle multi-step interleavings and edge-case bugs.
   - Whenever a probe catches a regression, Ket automatically excises the tentative patch (leaving unrelated work untouched), attaches the shortest shrunk counterexample trace, and pins it as a permanent Loop-1 deterministic witness — so **no caught bug class can ever regress again**.

3. **One Graph Across Every Language, Boundary & Dependency:**
   - Frontend components, backend services, database columns, HTTP/IPC routes, and even imported upstream library slices live in one lossless, span-indexed semantic graph (#39, #55).
   - Effect-typed languages like **Blood** (#100, #101) plug directly into Ket's capability and finality layers — turning compiler-checked `needs`/`provide` clauses, `where` refinements, and `verify.spec` models into native VCS guarantees.
   - Cross-language migrations happen incrementally node-by-node behind bilingual superpositions without freezing feature development.

4. **Mathematically Grounded Core:**
   - Every new layer — from lossless CST projection and verification caching to attenuated delegation and subgraph dependencies — stays anchored to the deterministic, machine-checked Lean 4 kernel (`spec/KetSpec/`) and differential conformance oracle so speed and scale never compromise correctness.

---

## 4. Guiding Design Principles

As Ket evolves toward this North Star, every change is held to five non-negotiable standards:

1. **Deterministic core, untrusted edges:** Zero LLM calls on the happy path. Any AI synthesizer, reviewer, or coding agent is treated as an untrusted proposer whose output must pass the deterministic algebra, capability, compiler, and witness referee.
2. **Fail closed, never silently drop work:** Missing compilers, missing reports, digest mismatches, scope escalations, or corrupt history always fail explicitly — and conflict resolution must conserve every unrelated edit.
3. **Delegatable by default, separated by duty:** Never hardcode "human-only" where a capability-bearing independent principal (`approver != author`) can be delegated safely.
4. **Zero-trust cryptography:** Servers and relays never hold client private keys; history and release attestations remain independently verifiable offline.
5. **Prove what matters:** Formalize core invariants in Lean 4 and differentially test the Rust engine against the compiled oracle so implementation and specification never drift apart.
