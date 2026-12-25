# ket

**Version control for coding agents working on the same code at the same time.**

ket tracks functions, types, and the code that uses them. One agent can rename a function while another fixes a bug inside it. ket can combine both edits, update callers, and run checks on the result.

When two edits disagree, ket keeps both versions side by side for review. Unrelated changes can still go through.

**Why "ket"?** In quantum physics, a *ket* (`|ψ⟩`) describes a state that can hold multiple possibilities at once until you measure it. In the same way, ket lets competing edits coexist safely until tests and review collapse them into one verified version.

> **Active prototype.** We’re using ket on its own codebase. Start with the included examples.

## Five agents, one payments module

Imagine five agents starting from the same version of a checkout app.

- One renames `processPayment` to `authorizePayment`. Another adds a $10,000 limit inside that function.
- A third moves `calculateFee` into the pricing module. A fourth adds `estimateTotal`, which calls it.
- The fifth adds `refundPayment` at the end of the same file.

With Git, two additions at the same spot can cause a merge conflict. Even a clean merge can leave the new fee calculation calling a function that moved.

In [the payments demo](src/demos/scenario-1-commuting-swarm.ts), ket combines all five edits in one pass. Checkout calls `authorizePayment` with the new limit in place, and the payments module imports `calculateFee` from its new home.

## Why Git hurts with coding agents — and how ket solves it

| Git pain point with coding agents | How ket handles it |
| --- | --- |
| **False conflicts on lines and imports** — Two agents adding functions or imports to the same file collide even when their work is unrelated. | **Function-level tracking.** Code is stored by stable function/type ID rather than line numbers, and imports are generated automatically from references. |
| **Silent broken merges** — Agent A changes a function's contract while Agent B writes a new caller against the old version; Git merges both files cleanly and breaks the build. | **Assumption tracking.** Every edit records the signatures and behavior it relied on, flagging contract breaks automatically before bad code lands. |
| **Conflicts stall the queue** — `<<<<<<<` markers halt rebases and force a serial merge queue while dozens of agents wait. | **Side-by-side conflicts.** True same-function collisions stay isolated for review while all unrelated edits keep landing; merged fixes are verified against both sides' tests. |
| **Silent logic regressions** — An edit compiles and passes a weak test, but subtly breaks edge-case behavior. | **Sandboxed tests + background fuzzing.** New tests are checked to ensure they fail before the edit, and background probes auto-rollback tentative edits that introduce unexpected behavior drift. |
| **Stale branches and preview deploys** — Open PRs and preview URLs drift out of date every time `main` moves, and testing two PRs together requires a throwaway branch. | **Live auto-rebasing previews.** Previews re-evaluate automatically whenever production changes, can be combined to test features together, and promote straight to `prod`. |
| **Coarse agent permissions and messy reverts** — Git guards whole repos/branches and spoofs author names easily; reverting one compromised agent causes conflict cascades. | **Scoped agent keys + surgical removal.** Every change is signed client-side, checked against module/effect permissions, and a bad actor's changes (and anything tainted by them) can be excised cleanly without disturbing unrelated work. |

## Quick start

Use **Node.js 24.15 or later** and npm. From the repository root, install the dependencies and run the demo.

```sh
npm install
npm run demo:1
```

Look for **`Advanced (5/5)`** and **`Result: PASS`**. The demo prints the updated imports and checkout call so you can inspect the result.

If the demo exits silently, its entry point may have missed your file path. Run it directly with this command.

```sh
node --input-type=module -e "import { runScenario1 } from './src/demos/scenario-1-commuting-swarm.ts'; await runScenario1()"
```

### Explore the sample app

```sh
npm run ket:ingest
npm run ket:serve-http
```

The first command reads [sample-app/src](sample-app/src), rebuilds the TypeScript from ket’s representation, and type-checks it. Look for `roundTrip tsc OK: true`.

The second starts a local server. Open [127.0.0.1:4173](http://127.0.0.1:4173/) to explore the change history, diffs, and previews. Press Ctrl+C in the terminal to stop it.

To check your own TypeScript source, replace `sample-app/src` with your source directory.

```sh
node src/cli/ket.ts ingest sample-app/src
```

## Working with ket

- **Connect an agent.** Use `npm run ket:serve` for a Model Context Protocol (MCP) server over standard input and output. Multiple agents can share the HTTP server through `POST /rpc`.
- **Check behavior.** Agents can include small TypeScript tests with an edit. ket runs them in a separate Node process with restricted permissions. Background checks can also try generated inputs and automatically remove a tentative change if they detect a regression.
- **Review changes together.** Combine previews to see how features interact. Promote approved changes from `dev` through `staging` to `prod`. Open previews refresh automatically when production changes.
- **Work with Git.** The [Git bridge](src/core/git-bridge.ts) can export a ket workspace as a Git commit and bring changes from a human-authored commit back into ket.

## Repository map

| Path | What you’ll find |
| --- | --- |
| [src/demos/](src/demos/) | Runnable examples of concurrent edits, conflicts, and recovery |
| [src/cli/ket.ts](src/cli/ket.ts) | Commands for reading, exporting, and serving TypeScript projects |
| [src/core/](src/core/) | Code analysis, merging, verification, and previews |
| [src/mcp/](src/mcp/) | Agent tools, HTTP server, and browser interface |
| [src/tests/engine.test.ts](src/tests/engine.test.ts) | Integration tests |
| [spec/KetSpec/](spec/KetSpec/) | Lean 4 models and proofs |

## Under the hood

- The [TypeScript binder](src/core/binder.ts) uses `ts.TypeChecker` to connect references to declarations. Stable IDs let ket follow them through renames and moves.
- The separate [Python frontend](src/core/python-frontend.ts) uses Python’s `ast` module. The [migration demo](src/demos/scenario-11-cross-language-migration.ts) compares TypeScript and Python 3.14 implementations on the same inputs.
- ket uses [ML-DSA-87 signatures](src/core/security.ts) to verify signed changes and [SHA-512 hashes](src/core/store.ts) to link consecutive log entries.
- The Lean 4 proofs cover rules for combining edits, checking permissions, and removing failed changes. Integration tests compare the TypeScript implementation with a compiled version of the model.

### Development checks

Run `npm run typecheck` to check the TypeScript code.

The full test suite also needs Git, Python available as `python`, and the Lean 4 toolchain with Lake. The tests currently expect the Windows executable at `spec/.lake/build/bin/spec-oracle.exe`. On Windows, build it before running the tests.

```sh
npm run spec:build
npm test
```

## License & Availability

**Source Available — No License Granted (All Rights Reserved).**

This repository is currently shared as source-available while in active prototyping and dogfooding. No open-source license is granted at this time; a formal license will be chosen before public release.
