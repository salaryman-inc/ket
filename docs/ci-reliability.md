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
