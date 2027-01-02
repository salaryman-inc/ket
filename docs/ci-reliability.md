# Reproducing CI reliability failures

Run `cargo nextest run --locked --profile ci --workspace --no-fail-fast` after building the eight standalone language and resource workers listed in the CI workflow. Set `KET_CI_DIAGNOSTICS=1` to include Git stage and exit status or OS error kind, and Windows witness setup, execution and cleanup times on timeout. These diagnostics omit repository paths, command arguments and worker output. The public scan error remains `git_unavailable`.

## PR and nightly selection

The CI profile excludes dedicated performance and stress cases from pull requests and pushes to main. The exact list lives in `.config/nextest.toml`. Correctness checks for CLI options, lens edits, plugin recovery, sandboxing, and the JavaScript harnesses still run on PRs. Timeouts that detect hangs or enforce security policy remain active.

Nightly uses the same profile with `--ignore-default-filter` on all four platforms. This restores the excluded cases while leaving explicitly ignored manual benchmarks alone. Use TypeScript 5.9.3 on the executable path, as in CI. To exercise only the moved Rust tests locally with the benchmark compiler, run the following commands.

```sh
npm ci --prefix benchmarks --ignore-scripts
export PATH="$PWD/benchmarks/node_modules/.bin:$PATH"
cargo nextest run --locked --workspace --profile ci --ignore-default-filter -E 'not default()'
```

The nightly Linux x86-64 job also runs the mock MCP swarm, offline Suite C matrix and MCP latency replay once each. These use the SDK source and benchmark dependencies and use no live model credentials.

The CI profile disables retries. The 2,000-entry incremental push benchmark reserves every Nextest test slot. Its five automatic pushes include a post-bootstrap push and an explicit cache eviction. Both remain checked for correctness and are excluded from warm timings. Three warm pushes and three interleaved forced replays must preserve frontier and entry counts and achieve a median speedup above 5×. A separate one-slot test group serializes OS sandbox suites, the large workspace persistence case, the Windows installer and short-lived credential tests against each other. Unrelated tests can still run in parallel.

## Compare runs

CI and nightly jobs retain a test-history artifact per platform and run attempt for 30 days. Download the artifacts into separate directories and run the following command from the checkout.

```sh
python3 .github/test_history.py history/*/test-history.json
```

Pass each report once. Rows group by OS, architecture and fully qualified test name. The first column counts distinct commits with both passing and failing observations on that platform. A mixed result is a lead for investigation. Compare the workflow, environment and logs before attributing a cause. The remaining columns show failures, median and maximum elapsed seconds, observations and test identity. Skipped tests are excluded. Jobs that fail before producing Nextest XML have no timing report.

For a single local run, use `python3 .github/test_history.py` without arguments. It reads `target/nextest/ci/junit.xml` and saves a JSON file beside it. The JSON contains test identifiers, durations, outcomes and run metadata. Raw stdout, stderr and failure messages stay out of the artifact.

## Change-aware development checks

From the repository root, use Python 3.10+, the workspace Rust toolchain and
cargo-nextest. Use the same external tools as CI for the tests you run (including
Lean for the oracle and bubblewrap for Linux sandbox checks).

```sh
python3 -B .github/verify.py plan --base origin/main
python3 -B .github/verify.py test
python3 -B .github/verify.py check
python3 -B .github/verify.py full
python3 -B .github/verify.py exhaustive
```

The plan includes the merge base, HEAD, paths, predicted targets by platform,
setup and decision reasons. Local inputs combine the committed branch diff,
index, working tree and non-ignored untracked files. Use `--base` for another
upstream. Fetch history if the plan reports a missing base. An empty diff
requests full coverage. Local test runs use the workspace suite even on a Mac
or Windows host so that Linux-only CI selection does not hide portable tests.

`test` builds workers and runs nextest. `check` adds workspace Clippy and
doctests. `full` forces those Rust checks with the entire CI profile.
`exhaustive` also removes the profile's default filter. These local commands
do not install tools, sign release artifacts or replace platform CI.

## Rollout for issue #596

The workflow reads the planner from the tested merge's first parent, checks
both parents against the event and plans before running candidate tests.
Main and revisions without trusted policy retain the original full jobs.
Review workflow edits as privileged changes under CODEOWNERS. Branch rules
outside the repository must protect the workflow definition itself.

* By default eligible changes run in shadow. All five required checks retain
  their existing names. Full runs remain authoritative. Review per-OS summaries
  and downloaded history, including failures and reruns at the same merge SHA.
* Before promoting **each** category, replay historical failures and inject
  failures in the affected target and its runtime consumers. Require matching
  inventories, passing smoke tests, confirmed Cargo feature parity and zero
  missed attributable failures in shadow. Collect representative localized
  runs on all platforms with comparable cache conditions. A full fallback
  or a sample containing only green tests does not establish coverage.
* After review, set repository Actions variable `KET_VERIFY_STAGE` to
  `isolated` for single integration targets, then `packages` to also enable
  package closures. A deterministic 10% sample of merge SHAs stays in shadow.
  Timing data never enters the selection policy. Platform checks retain
  their native test boundaries, the standalone CLI smoke suite and the
  separate signed package round trip. Linux keeps the workspace feature set.
* For a suspected miss, set `KET_VERIFY_FULL=1` immediately and re-run
  affected PRs with fresh events. Remove the stage variable to resume shadow
  only after fixing the mapping and adding a regression test. Any nonempty
  kill switch forces full verification. To widen one PR apply `verify-full`
  before the next synchronize event. Locally use `--full`.
* Nightly and release verification use the exhaustive matrix. Release
  publishing depends on its success. PRs restore Cargo dependencies but
  only main saves the trusted CI cache.

For performance comparisons, report median wall time and summed runner
minutes by category and cache state, including setup, compilation and bundle
work. The targets are under 10 seconds planning, 50% less localized wall time
and 60% fewer runner minutes. Summed test seconds are only an estimate of
work avoided. Parallelism and fixed costs prevent converting them directly
to runner savings.

The comparison step publishes a `verification-miss` alarm artifact on failure.
With selection enabled the next plan checks for that artifact before executing
candidate code. An alarm or an unavailable artifact index forces full runs.
Set the kill switch for persistent suspension since artifacts expire. Remove
the alarm only after review and a successful replay.

### Initial verification evidence

The initial replay examined 38 retained reports (10 Linux, 14 macOS, 14
Windows), covering 20,081 test observations. Three reports had failures.
The tested revisions below each added files outside documentation, so the
planner widened coverage before package selection.

| Run | Revision | OS | Failures covered | Missed |
| --- | --- | --- | ---: | ---: |
| 53254314709 | 6751bd37f847 | Linux | 1 | 0 |
| 53259359624 | 82c0716bfc9b | Windows | 4 | 0 |
| 53266708242 | cb92a2764e01 | Windows | 1 | 0 |

To replay archived reports for one merge candidate, save the JSON plan from
the verification step and run `python3 -B .github/test_history.py replay PLAN.json REPORT.json`.
Pass additional reports for the same revision as extra arguments. A revision
mismatch or a missed failure fails the command.

Replay compares observed failures only. One Windows report contained only
55 test observations. It cannot establish complete coverage. The local
Linux selection trial for `ket-cli::packaging_and_ci` and the two smoke
binaries matched all 14 names in nextest's inventory against JUnit and
passed in 19.77 seconds of test time. Neither trial measures hosted savings.
