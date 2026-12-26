# Semantic Graph & Patch Algebra

## Why Text Files Cause Unnecessary Conflicts

In Git, a repository is a folder of text files. If Agent A renames `processPayment` to `authorizePayment` while Agent B fixes a rounding bug inside `processPayment` and Agent C adds `refundPayment` at the bottom of the same file, Git sees overlapping lines and import changes. Even worse, if Agent A changes a function's parameters while Agent B writes a new caller in a different file using the old signature, Git merges both files cleanly and silently breaks the build.

Ket solves both problems by changing what the repository stores.

## 1. The Semantic Graph

Instead of treating text files as the source of truth, Ket stores a **semantic graph** (`SemanticGraph` in `crates/ket-core/src/graph.rs`) made of:

- **Nodes (`SemanticNode`):** Every top-level function, method, class, type, interface, constant, or statement block gets a **stable immutable ID** (a `NodeId`). Each node carries:
  - Its current display `name` and logical `module`
  - Its **contract** (normalized public signature with byte-indexed `signature_spans`, plus optional behavioral tags)
  - Its **body** (lossless original source bytes — preserving inline comments, formatting, macros, and literal `@{...}` text with zero escaping)
  - Its **symbol span table** (`symbol_spans: Vec<SymbolSpanRef>` — structured byte ranges distinguishing `SelfDecl` vs. external `NodeId` references, syntactic `SymbolSpanKind`, and `SpanBindingMode`)
  - Its **outgoing edges** (the other nodes and external imports it depends on)
  - Metadata needed to project clean files back to disk (language, file path, directives like `"use client"`, declaration order, leading comments/trivia, export style)
- **Edges (`Edge`):** Typed directional links connecting one `NodeId` to another:
  - Code relationships: `Calls`, `UsesType`, `Implements`, `Contains`
  - Resource/contract links: `ProvidesResource`, `ConsumesResource` (for example, a Rust `#[tauri::command]` and a Svelte `invoke()` call)
  - Side-effect edges: `EffectNet` (outbound network calls), `EffectDb` (database queries), `EffectClock`, `EffectState`
- **Assets:** Non-code files (such as `package.json`, `Cargo.toml`, stylesheets, lockfiles, and images) travel alongside the semantic graph as content-addressed assets so real projects build cleanly without losing configuration or binary files.

Because every node has a permanent ID that outlives its name and file location, **renaming a function or moving it to another file does not change its identity**. When Ket writes files back to disk (called **projection**), it generates the right import statements automatically from the graph's outgoing edges.

> **Lossless span-indexed projection:** Node bodies store exact lossless original source bytes alongside structured `SymbolSpanRef` byte-range tables (`symbol_spans` and `contract.signature_spans`) derived from real language parsers (`oxc_parser`, `syn`/`proc-macro2`, and scope-aware Svelte/Python parsers). Renames, cross-module import synthesis, and capture-avoiding alpha-renaming operate strictly over typed spans with zero `@{nodeId}` string interpolation or `@@{` escaping; untouched nodes round-trip byte-for-byte, while legacy pre-#39 persisted snapshots remain backward-compatible on deserialization.

## 2. Typed Patch Operations (Patch Algebra)

In Ket, an edit is not a unified line diff. It is a **typed patch** (`CausalPatch`) containing one or more **algebraic graph operations** (`GraphOp` in `crates/ket-core/src/algebra.rs`):

| Operation | What It Does |
| --- | --- |
| `AddNode` | Introduces a brand-new node with a fresh, never-reused `NodeId` (and rejects duplicate names in the same module). |
| `RemoveNode` | Retires an existing node (rejected if any live node still points to it). |
| `MutateBody` | Replaces a node's implementation and outgoing edges without changing its public signature/contract. |
| `ChangeContract` | Changes a node's public signature (or declared behavioral tags) alongside its body and edges. |
| `RenameSymbol` | Changes a node's display name; all callers automatically render the new name on projection. |
| `MoveNode` | Moves a node to a different module; all callers automatically get updated imports on projection. |
| `ResolveSuperposition` | Collapses a multi-variant conflict (`A ⊕ B`) on a node into one unified implementation, explicitly listing the superseded patch IDs. |

Because these operations target stable IDs rather than line numbers, Ket can decide **mathematically** how any two concurrent operations interact:

| Operation A | Operation B | Result |
| --- | --- | --- |
| Add `foo` in module M | Add `bar` in module M | **Commutes** — both land in any order with zero conflict. |
| Edit body of `foo` | Edit body of `bar` | **Commutes** — completely independent. |
| Rename `foo` → `baz` | Edit body of `foo` | **Commutes** — rename updates the name; body edit updates the logic. |
| Move `foo` to module N | Edit body of `foo` | **Commutes** — imports regenerate automatically. |
| Edit body of `foo` | Edit body of `foo` (same base) | **Superposition (`A ⊕ B`)** — both versions are kept side-by-side. |
| Delete `foo` | Edit `foo` or add a caller to `foo` | **Structural conflict** — blocked so no dangling references can ever land. |
| Change contract of `foo` | Add/edit caller assuming old `foo` contract | **Causal conflict** — even though they edited completely different nodes! |

"Commutes" means **order does not matter**: applying A then B produces the exact same graph as applying B then A. That property is formally proven in Lean 4 (`spec/KetSpec/Algebra.lean`).

## 3. Causal Patch Triples: `(assumes, mutates, witnesses)`

Every `CausalPatch` records three things:

1. **`assumes` (Why the edit is valid):**
   - Whenever an agent edits a function, Ket automatically records **contract assumptions** for every referenced symbol (the exact signature/contract hash the author saw).
   - It can also record **behavioral tag assumptions** and **graph query assumptions** (for example, asserting the exact list of implementations in a module).
   - Every patch also carries its **base Frontier** (`base_frontier`) and explicit **causal parents** (`parents`), so Ket can tell the difference between a stale concurrent write (which must form a superposition) and a deliberate follow-up write after reading the latest version (which cleanly advances).
2. **`mutates` (What changed):** The list of typed `GraphOp`s.
3. **`witnesses` (How to prove it works):** Inline assertions or project test cases attached to the patch so verification — and later conflict resolution — knows what guarantees must survive.

## 4. First-Class Superpositions (`A ⊕ B`)

In Git, a conflict corrupts files with `<<<<<<<` markers and halts rebases until somebody untangles it. In Ket, **a conflict is a structured value stored cleanly in the graph**:

- If Agent A adds idempotency checking to `processPayment` and Agent B adds fraud checking to `processPayment` from the same base Frontier, `processPayment` enters a **Superposition** holding the base version plus both competing variants and their witnesses.
- **Unrelated work is never blocked:** Every other patch touching other functions keeps advancing into the Frontier immediately.
- **Collapse requires full coverage and conservation:** Resolving a superposition (`ket_resolve` / `ket resolve`) produces a signed `ResolveSuperposition` patch that must name the exact current set of competing variants. If a third edit arrives concurrently on the same node, it is treated as a fresh conflict rather than silently overwritten; unrelated operations bundled in a superseded patch are never silently dropped.
- **Both sides' witnesses stay enforced:** The unified resolution must pass compilation plus the witnesses from both competing variants.

## 5. The Continuous Frontier Solver

Instead of a serial merge queue, Ket runs a **deterministic Frontier Solver** (`crates/ket-core/src/solver.rs`):

```txt
Pending Causal Patches (P1 ... Pk)
               │
               ▼
  1. Build dependency & collision graph
     (same-node writes, explicit parents, assumptions, shared namespace slots)
               │
               ▼
  2. Partition into independent connected components
               │
     ┌─────────┴──────────────────────┐
     ▼                                ▼
  Green component                 Conflicting / failing component
  - Commute ops & apply           - Isolate A ⊕ B superposition or
  - Check contracts & assumptions   emit exact (old → new) causal delta
  - Run compiler & witnesses      - Hold component without blocking others
  - Advance Frontier atomically
```

- **Disjoint components advance in parallel:** A broken build or collision in `billing` never stalls `auth` or `analytics`.
- **Coupled breaking changes land atomically:** If Patch A changes `chargeCard`'s signature and Patch B updates its caller while listing Patch A in `parents`, the solver groups them into one connected component and lands both together so the Frontier is never broken even for an instant.
- **Whole-candidate safety:** Before committing any subset of patches, the solver validates the complete candidate (including namespace uniqueness, dangling-edge checks, and all assumptions promised by surviving patches) and re-validates after any removal so partial advances can never commit broken references.

## 6. Performance at Scale (100k–1M Nodes)

Under the hood, `SemanticGraph` is backed by a **persistent Merkle radix trie** (`MerkleNodeMap` in `crates/ket-core/src/merkle.rs`) and persistent structural-sharing indexes:

- **O(1) snapshot cloning:** Cloning a 1,000,000-node graph to test a candidate patch copies only the root pointer (microseconds, not seconds).
- **O(k log N) diffing:** Finding what changed between two Frontiers skips every subtree whose Merkle hash matches, inspecting only the `k` edited nodes.
- **Low-allocation multi-agent solving:** Partitioning and index updates use compact inline writer tables and structural sharing to keep solve tail latency low even at 100k–1M nodes.
- **Delta-packed checkpoints:** Snapshots on disk write only the `k` changed nodes on top of a recent base checkpoint (compacting automatically when a delta chain gets too long), keeping commits fast and storage compact.
