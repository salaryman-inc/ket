# Ket correctness review

Reviewed the Rust implementation at `b3cb307`, the [project goals](../README.md#why-git-hurts-with-coding-agents--and-how-ket-solves-it), and the Lean specification. The tests use small local fixtures, the bundled TypeScript sample, and the same in-process workspace calls used by the daemon. No production files were changed for this review.

**Keep a separate authoritative copy of the repository for now.** Ket can lose behavior on a checkout with zero edits, silently replace a concurrent edit, and reconstruct a different state after a restart. The most valuable part of the design is the ability to propose merges using stable references. That can be preserved while fixing the guarantees below.

## The central counterexample

Start with this program.

```ts
export const tax = 1;
export function price() { return tax; }
```

Agent A renames the constant to `fee`. Agent B adds a parameter and returns `tax + fee`. Both start from the same version. A renaming refactor should preserve the identity of every use of the constant.

| Version | Body of price | Node result for price() |
| --- | --- | ---: |
| Base | `return tax` | 1 |
| A alone | `return fee` | 1 |
| B alone, with parameter `fee = 2` | `return tax + fee` | 3 |
| Ket merged, with parameter `fee = 2` | `return fee + fee` | **4** |

[The executable proof](counterexamples.rs#L460) checks all four results, checks that every cross-patch operation pair is classified as commuting, and type-checks the merge under strict TypeScript. Both patches land. The parameter captures the reference to the constant. [A rename alone](counterexamples.rs#L379) also causes this failure when the parameter is already present.

This separates three properties. Two operations can produce the same graph in either order. The emitted program can compile. Both can be true while the emitted use of a symbol refers to the wrong declaration. [The binder](../crates/ket-lang/src/ts.rs#L422) scans words and [the renderer](../crates/ket-core/src/graph.rs#L95) substitutes names. Neither establishes the lexical identity of references in the output.

**Required invariant** — For each surviving reference, resolving the emitted source in the language compiler must recover the intended declaration. Use scope-aware binding, generate a fresh local name or alias when safe, and hold a merge when identity cannot be preserved. This example should yield 3 or a specific capture conflict. A compiler check alone will still admit 4.

## What must hold before Ket is the only copy

### 1. A checkout must preserve the program

- [Bundled sample](counterexamples.rs#L522) — `sample-messy-app/src` type-checks. With zero edits, `ket export` emits three of four files. [index.ts](../sample-messy-app/src/index.ts) contains only re-exports, so it disappears and [service.ts](../sample-messy-app/src/service.ts) fails with TS2307. As a control, the regular sample type-checked before and after export with Node type definitions available.
- [Initialization](counterexamples.rs#L370) — `export let counter = 0; counter += 1;` evaluates to 1 before opening and 0 after. Top-level executable statements fall through the [declaration extractor](../crates/ket-lang/src/ts.rs#L294). This is observable even when the result compiles.
- [Move](counterexamples.rs#L503) — Move `g` out of `m.ts` to a new module `n`. The graph has both modules. The export contains only `m.ts` with `g`, losing `f`. [MoveNode](../crates/ket-core/src/graph.rs#L523) changes module membership, while the [projector](../crates/ket-lang/src/ts.rs#L904) still chooses the old path. [Writes](../crates/ket-lang/src/ts.rs#L988) overwrite one another.

**Fix first** — Keep the original file tree, exact bytes and ordered syntax spans. Use the graph as an index for edits. Preserve unsupported syntax as opaque ordered spans or an opaque file. Require a byte-identical no-op checkout. Give each module one canonical output path, plan the whole output tree, reject duplicate destinations before writing, and stage export to a fresh directory.

### 2. A node must outlive its name

[Create g, rename it h, then create a new g](counterexamples.rs#L539). All three operations succeed. The second `g` receives the first one's ID and `h` disappears. [New TypeScript IDs](../crates/ket-lang/src/ts.rs#L751) derive from module and name. [AddNode](../crates/ket-core/src/graph.rs#L473) replaces existing entries. This is deterministic reuse of the exact same input.

**Fix** — Allocate an immutable ID per creation event, preserve the mapping across re-ingestion and reserve removed IDs. Require absence on creation. A repeated creation event can be idempotent only if identity and payload match. Use separate language-aware namespace checks. The example must end with distinct live `g` and `h`.

### 3. The system must know which version an author saw

[Two agents read F0](counterexamples.rs#L223). A returns 1 and lands. B returns 2 from the old snapshot. Both receive `collapsed`. B is recorded against F1 without having read it. [Read tracking](../crates/ket-daemon/src/workspace.rs#L403) stores a node ID, and [submission](../crates/ket-daemon/src/workspace.rs#L508) assigns the current frontier. The default immediate solve sees each write separately.

There is an information problem here. Compare B editing a stale F0 copy with B deliberately replacing A after reading F1. If the node ID, submitted text and current head are identical, those inputs cannot tell the cases apart. Any rule using only those inputs makes the same decision in both histories. Preserving the author's base is necessary.

[The IDE path](counterexamples.rs#L326) makes this worse. Open a file with `f = 0` and `g = 0`. An agent changes `f` to 1. The human changes only `g` to 2. Landing the file leaves `f = 0, g = 2`. [The manifest](../crates/ket-daemon/src/workspace.rs#L929) records a base, but landing resubmits whole changed files. New files are outside the manifest loop, and removed files are skipped.

**Fix** — Return a snapshot token with each read and require it on writes. Retain the original node versions, including negative lookups. Compute base-to-local operations, then three-way merge against the current head. Recheck the head atomically before publishing. Hold incompatible same-node writes and preserve unchanged siblings. Test stale and deliberate replacements separately.

### 4. Restart, promotion and replay must agree with the live history

- [Ordered edits](counterexamples.rs#L250) — A lands F1. B reads F1, then lands F2. Both entries are logged. Without an intervening checkpoint, reopening returns F0 with both edits in conflict. The live `dev` history also fails to materialize. [Recovery](../crates/ket-daemon/src/workspace.rs#L271) submits the entire suffix to one solve. [Environment materialization](../crates/ket-core/src/environments.rs#L182) also treats history as one concurrent set.
- [Mixed queue and immediate solve](counterexamples.rs#L291) — Queue an edit to `f`, then immediately land an independent `g`. Both advance in memory. Only `g` reaches the log, and the edit to `f` vanishes on restart. [Immediate land](../crates/ket-daemon/src/workspace.rs#L579) logs only the triggering patch. A better replay algorithm cannot restore events that were never recorded.
- [Checkpoint isolation](counterexamples.rs#L270) — Make a dev-only edit. Production has an empty patch list before and after `persist_all` and reopen. Before restart its materialized graph is the original. Afterwards it includes the dev edit. [Initialization](../crates/ket-daemon/src/workspace.rs#L114) uses the latest workspace checkpoint as the base for every environment. This proves an incorrect materialized production graph. No real deployment was attempted.

**Fix** — Persist a single commit record per successful solve with parent roots, ordered accepted operations, explicit supersession outcomes, resulting root and environment updates. Acknowledge only after durable publication. Share this path across immediate, queued and resolution modes. Replay committed decisions in causal order. Keep independent environment head references. Checkpoints should accelerate reconstruction of a specific history prefix. For every split of a history, compare live, full replay and checkpoint-plus-suffix roots for every environment. Include interrupted writes and multiple patches per frontier.

### 5. Resolving a conflict must conserve every edit

[Order counterexample](counterexamples.rs#L58) — A and B propose different bodies for `x`. R resolves both to 3. C independently proposes 4. [Rust classifies R and C as commuting](../crates/ket-core/src/algebra.rs#L36). They both [replace the body](../crates/ket-core/src/graph.rs#L535). Solving A, B, R, C yields 4. Solving A, B, C, R yields 3. All four IDs advance in both orders. This directly falsifies the Rust commutation claim. The test exercises the core API.

[Conservation counterexample](counterexamples.rs#L77) — A also changes `y` from 0 to 9. B edits only `x`. Resolving `x` lists A, B and R as advanced while `y` remains 0. [Supersession filters entire patches](../crates/ket-core/src/algebra.rs#L82), then [the solver credits the entire component](../crates/ket-core/src/solver.rs#L267).

**Fix** — Give the conflict an immutable identity including node, base and exact variant operation IDs. Require the resolution to match the current set. Treat a fresh same-node write as a new conflict. Retain unrelated operations, or hold the whole original transaction for explicit reconstruction if atomicity requires it. Distinguish applied, superseded and held work. Sorting by patch ID would make the winner predictable while still dropping an edit.

### 6. Every published subset needs independent validation

[Three-patch proof](counterexamples.rs#L91) — Initially `y` calls `z`. A changes the contract of `x`. B depends on the old contract of `x` and removes the call from `y`. C assumes the unchanged contract of `y` and deletes `z`. All three together leave no dangling reference, but B's assumption fails. Removing B restores the call to `z`. The core correctly flags A+C as structurally invalid when applied directly. [Partial advancement](../crates/ket-core/src/solver.rs#L184) recomputes that result, ignores its conflicts and commits it with the daemon's default verifier setting. Rendering `y` then fails.

[Duplicate name](counterexamples.rs#L127) — Two additions with different IDs but the same module and name conflict in one batch. The solver separates them and accepts both. [Query membership](counterexamples.rs#L147) — A relies on module `m` being empty while B adds its first node. A then B both land in one frontier with A's assumption false. B then A holds A. [Partitioning](../crates/ket-core/src/solver.rs#L72) tracks node IDs and synthetic query keys, missing writers that affect the query and shared namespace.

**Fix** — Initially validate the complete candidate in one pass before publication, including all assumptions promised to hold at that frontier. Revalidate from the original base after each removal until stable, or hold the entire component. Add namespace slots, predicate reads, reference edges, output paths and other shared constraints to the partitioner. Require optimized and whole-batch validation to agree about safety. Keep independent scheduling as a performance optimization.

### 7. A contract must describe the interface, and verification must actually run

[The README's new-caller example fails](counterexamples.rs#L427). Put the parameter on line two of `function f(` and change its type from `number` to `string`. Concurrently add `g()` calling `f(42)`. Each change alone passes strict TypeScript. Ket records the caller assumption, accepts it after the change and lands both. TypeScript rejects the result with TS2345. [The signature is the first line of the template](../crates/ket-lang/src/ts.rs#L812), which never changed.

The reverse error also occurs. [Queue a pure rename, then submit a body fix](counterexamples.rs#L236). This produces a superposition via the TypeScript adapter. [The existing core test](../crates/ket-core/src/lib.rs#L80) constructs a pure rename directly. [Binding](../crates/ket-lang/src/ts.rs#L819) also emits a body or contract write for the declaration, defeating that example.

[Check](../crates/ket-daemon/src/workspace.rs#L419) reports binding results. [Land](../crates/ket-daemon/src/workspace.rs#L580), [solve](../crates/ket-daemon/src/workspace.rs#L615) and [resolve](../crates/ket-daemon/src/workspace.rs#L707) pass no verifier. The [TypeScript verifier](../crates/ket-lang/src/ts.rs#L1010) ignores its witness argument. I found no background probe loop wired to these paths.

**Fix** — Use the compiler's normalized public interface, including inferred return types and overloads. Derive minimal changes against the author's base. Skip unchanged bodies. Distinguish bound, merged, type-checked and tested outcomes. Require compiler success and applicable tests on the exact candidate before a verified promotion. Missing tooling or incomplete binding should produce an explicit unverified result. Track what the checks covered. Finite tests alone cannot establish preservation of arbitrary behavior.

### 8. Excision must change what users can check out

[Excision proof](counterexamples.rs#L313) — Land a change from 0 to 1. Excise the only author. The result reports success and identifies the patch. Reading the function still returns 1, and dev still lists the patch. [The handler](../crates/ket-daemon/src/workspace.rs#L794) calls [a record update](../crates/ket-core/src/finality.rs#L44). It never reconstructs the graph.

**Fix** — Separate a proposed removal plan from an applied removal. Build a replacement frontier from a known clean ancestor, reapply surviving changes, revalidate dependencies, and publish affected head updates together. Keep the audit history. Test that the projected code actually reverts and stays reverted across restarts while an unrelated edit survives.

## Scope of the proofs and scaling claims

The Lean build passes. I found no contradiction in [applyOp_commutes](../spec/KetSpec/Algebra.lean#L154). Its conclusion is equality of modeled graph updates. [The model](../spec/KetSpec/Model.lean#L91) has six operations. Rust's seventh, resolution, is absent. [The coverage theorem](../spec/KetSpec/Algebra.lean#L253) assumes every variant ID is listed and proves membership. It permits extra IDs and says nothing about retaining other operations in a superseded patch. The [500-case differential test](../crates/ket-core/src/lib.rs#L264) compares 300 classification results, 100 migration cases and 100 subgraph checks. It does not execute 500 complete merge and recovery histories.

Extend the executable specification with resolution, causal order, validity of published subsets and replay. Compare outcomes, final graphs, retained operations and pending conflicts across permutations and restart points. Keep compiler-level binding and round-trip tests independent of the graph model so both implementations cannot agree on the same lossy abstraction undetected.

[The twentieth probe](counterexamples.rs#L579) finds a lower-priority precision issue. Adding `y` in a second module reports unchanged `x` and its module as dirty too. [Leaf versus branch diff](../crates/ket-core/src/merkle.rs#L290) collects both key sets. Filter candidates by value equality or document a conservative superset. This example causes extra work, with no demonstrated loss of data.

Two costs follow directly from the loops. [Checkpoint hydration](../crates/ket-daemon/src/object_store.rs#L169) reads every node blob, so cold startup takes at least linear work in the number of nodes. [Index updates](../crates/ket-core/src/graph.rs#L123) clone a whole membership set and [digest each member](../crates/ket-core/src/merkle.rs#L22). Inserting N nodes into a single module visits at least 1 + 2 + … + N members, quadratic total work. Structural sharing still makes snapshot cloning cheap. Benchmark cold opens, large individual modules and popular dependencies separately. Use persistent sets or batched index construction if these costs dominate.

## Recommended order of work

1. **Stop silent loss.** Preserve source bytes, reject output collisions and duplicate IDs, require author bases, and block invalid partial advances. Keep experimental exports isolated from the source of record.
2. **Make history reproducible.** Establish atomic commit records and per-environment roots. Require replay equality before promoting a frontier. Build excision on the same mechanism.
3. **Strengthen semantic merging.** Enforce binding preservation, minimal operations, exact conflict coverage and compiler checks. Begin with one language and run the five-agent README scenario through real adapters, then reopen, export, compile and execute it.
4. **Measure the intended benefit.** Replay a corpus of real concurrent changes against a text merge baseline. Count silent wrong merges, lost edits, false conflicts and time to verified checkout separately. A low conflict count can also mean one writer silently won. These counterexamples disprove general guarantees. They do not estimate how often failures occur or establish comparative performance.

## Reproduction

[Counterexamples](counterexamples.rs) and [runner](run.py) are separate from the normal test suite. **A passing probe reproduces a failure.** When fixing a defect, convert the corresponding example into a permanent test asserting the desired invariant. The runner copies the current Rust sources, lockfile and sample into a temporary workspace and reuses Cargo's build cache. The Node evaluations run the small fixtures in this file.

From the repository root with Cargo, Python 3, Node and TypeScript on PATH, run `python review/run.py --nocapture`. To run one case, use a substring such as `python review/run.py partial_advance`. Alternatively set `TSC_JS` to the absolute path of TypeScript's `bin/tsc`. On this Windows machine I also verified the following using the cached compiler.

```powershell
npm.cmd exec --offline --yes --package=typescript@5.9.3 -- python review/run.py --nocapture
```

Observed with Cargo 1.97.0, Node 24.15.0 and TypeScript 5.9.3. All 20 probes reproduced. The Lean build succeeded and all 14 existing tests passed with `cargo test --workspace --locked`. Coverage is strongest for the core, TypeScript adapter and daemon. No claim about the frequency of defects, other language adapters, cryptographic primitives or production deployments follows from these tests.
