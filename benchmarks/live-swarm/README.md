# Suite C live swarm

Run from the repository root on Linux or macOS with Git 2.38+, Node 24+, npm, Rust and the normal Ket sandbox (bubblewrap with user namespaces or Seatbelt). Use an idle machine. Bootstrap once, then the mock and tests run offline.

```sh
cargo build --locked -p ket-cli
npm ci --prefix sdk/typescript --ignore-scripts
node --test benchmarks/live-swarm/suite.test.mjs
node benchmarks/live-swarm/run.mjs --mock
node benchmarks/live-swarm/verify.mjs
```

`--mock` and `--dry-run` run all 15 combinations plus Proposal gates at N=3 by default. They script only the model decisions, use no provider credentials and incur zero model tokens and dollars. Timings, scheduling, cache behavior and footprint vary. Set `KET_BIN` to use a different matching CLI. For example, build with `cargo build --release --locked -p ket-cli` and set `KET_BIN=target/release/ket` for performance runs.

## Live runs

Live mode sends requests and may incur charges. Set the chosen provider's key in the coordinator environment. The supported pairs are `openai` / `OPENAI_API_KEY`, `anthropic` / `ANTHROPIC_API_KEY` and `gemini` / `GEMINI_API_KEY`. Choose a tool-calling model and supply its input and output USD rates per million tokens. No price lookup is performed.

```sh
node benchmarks/live-swarm/run.mjs --provider openai --model "$MODEL" \
  --input "$INPUT_PER_MILLION" --output "$OUTPUT_PER_MILLION" \
  --agents 5,10,20 --runs 3 --out target/live-swarm
```

The live default is one run each at 5, 10 and 20 workers. Each count must be at least three to include the move, fix and caller. Each repetition rotates arm order. Keep the commit, toolchain, machine, model version and rates fixed. The runner replaces `bench-live.json` and `bench-live.md` in the output directory after each complete size/repetition. The offline verifier takes the directory as an optional positional argument.

## Comparison protocol

The coordinator creates one TypeScript fixture and job list per workload and size. Every arm starts in a fresh temporary directory with the same source bytes, declaration reads, initial task, tool schema and model. All workers plan concurrently before any integration. Each model request is stateless and uses the [swarm provider adapter](../../examples/pure-agent-swarm/model.mjs). Rework includes the prior edit plus observed conflict markers, variants, diagnostics or current contract. A single arm can need more turns than another.

* **Git** creates a private repository with a main branch and one real worktree and branch per worker. Workers commit locally. The queue rebases each onto main, presents unmerged files for repair, continues rebase, typechecks the result and requests a build fix if needed before fast-forwarding main.
* **Disk lenses** provision scoped actors with `ket lens spawn`, edit files and run `ket land --json` against a shared daemon. Workers inspect variants with `ket diff` and resolve with a unified definition. A follow-up edit uses a fresh lens to avoid resubmitting stale dirty files.
* **Pure MCP** connects a scoped signing proxy per worker to one warm daemon. Workers have no checkout. They read declarations and send signed single or batched changes and resolutions. If concurrent Frontier changes invalidate a prepared client signature, the coordinator retries once serially through the proxy. No signature checks are disabled.

The Ket arms release independent writes concurrently. The move precedes the fix, the signature precedes the stale caller, and the doubling edit precedes the offset so collision ownership is repeatable. An observer lens materializes the actual integrated Frontier only for final verification.

| Workload | Concurrent requirements |
| --- | --- |
| shared | Adjacent stubs in one module gain a nested function, imported type alias and public offset check per feature. |
| refactor | Move a calculation to a helper, fix subtraction to addition and add callers. |
| contract | Require a multiplier argument while a sibling adds a caller using the old signature. Other workers add independent functions. |
| collision | Double the input and add an offset in two competing versions of the same function. Other workers add features. |
| control | One independent module per worker. This exposes setup, signing and parsing costs without overlapping edits. |

The harness measures constrained programming tasks. The host supplies signatures and scaffolding and accepts only bounded arithmetic expressions checked against an AST allowlist. Models never receive a shell, paths to signing keys, the hidden oracle or the answer fixtures. Disk workers have complete source trees and use host-mediated file and build operations. This is narrower than open-ended coding with arbitrary commands. The coordinator gives children a clean environment, fresh home and ephemeral identities. Only trusted fixed commands run as project probes. Hidden acceptance typechecks the final files and runs generated arithmetic in a separate Node permission-mode process with empty environment, heap limit and timeout. The parent compares scalar results against private inputs and expectations. Hidden failures never become repair prompts. The oracle is public in the repository and withheld from workers during the run.

## Reading results

JSON includes raw observations and grouped summaries. Markdown uses linear interpolation at p50, p90 and p95. Missing samples are null or a dash. Pass rate is the fraction of runs that accepted all edits and passed the private suite. Failed runs contribute to elapsed time but have no time to green.

* Wall time starts before workspace creation and ends after hidden acceptance. Setup includes provisioning. Coding includes initial requests and Git commits. Integration includes queueing, repairs, public checks and signing retries. Verification includes the final projection. Cleanup and report generation are excluded.
* Productive usage counts initial calls. Rework counts model calls after feedback. Tokens come from provider usage and dollars use the supplied flat rates, without discounts or special billing tiers. Reviewer usage is separate. Invalid model expressions count as failures. Provider transport and infrastructure errors stop the experiment.
* Conflict counts use Git unmerged paths, Ket superpositions and causally held submissions. Retries count Git rebase continuations. Signature retries are separate. Feedback seconds run from a worker's completed edit to delivery of conflict evidence to the repair step, including queue time. JSON preserves individual samples.
* Clean integrations count successful first-pass rebases or landings. A clean rebase followed by a compiler failure is an escape even when repaired. A failing final acceptance suite adds one escape only when all jobs integrated cleanly and no compiler escape was counted. The escape rate divides escapes by clean integrations. A failed mixed trial cannot reliably attribute a hidden failure to an individual edit.
* Disk is allocated KiB from `du -sk` at the end, including stores, temporary credentials and observer projection. Peak RSS is the largest observed sum in KiB from `ps` for the coordinator, descendants and managed daemon, sampled every 150 ms and at completion. Short processes can be missed, shared pages can be counted twice, and the coordinator includes warmed compiler state. These are comparative process measurements.

## Proposal experiment

Each run and size uses a separate signed workspace. A required public probe fails on a missing offset. The submitter lands the correction and revises the same Proposal. The same price patch then goes through an approval-free Track, review before verification and verification before review. The independent reviewer checks the actual range and source, asks the live model for a vote in live mode and binds its signature to the reviewed endpoint. A trusted probe opens a review window of 3.5 seconds in mock mode or 48 seconds live on the initial price change. This deliberate wait is included in verification timing. Gate order is checked against daemon timestamps.

A further race on an optionally reviewed Track attempts a conflicting direct write during protection and streams N compatible writes. The report separates total accepted updates from those acknowledged before integration and counts actual refresh events. A separate stream withholds integration authority from the submitter until the reviewer approves. It keeps the Proposal open for all N compatible destination changes and records repeated verification across Frontier refreshes. Finally N independent selective Proposals compete for one destination. Throughput divides completed independent integrations by wall seconds from concurrent submission through observation, excluding preparation. Independent gate distributions pool individual submissions across repeats.

Gate times in milliseconds use durable submission, approval, verification and integration timestamps, plus measured reviewer start and duration. Review includes evidence collection and decision time, excluding signing. It can overlap verification. Last-gate delay runs from the later observed verification or approval to integration, including optional approval that supplies missing authority. Raw daemon timings are retained. Verification sums completed event durations and cache hits come from the verifier. Failure feedback measures the first recorded failed check through observation by the coordinator polling at 25 ms intervals. Repair time includes the original failed submission. Extra verification events for the same revision and Frontier are counted as unnecessary reruns. Repeat approvals for an unchanged revision are counted separately. Contention counts observed protection rejections. Starvation flags submissions still open without a check failure at the 120-second observation limit. Seconds to minutes is a target for automation. Actual times depend on the runner and review policy.
