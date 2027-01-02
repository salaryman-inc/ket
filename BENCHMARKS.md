# Running and interpreting ket benchmarks

See the [locked v1 resource budgets and measurement protocol](benchmarks/resources/README.md), [reference report](benchmarks/resources/BASELINE.md), [fresh streaming ingestion benchmark & report (#382)](docs/fresh-ingestion-streaming.md) ([runner](benchmarks/fresh-streaming/README.md)), [proposed per-user service resource budgets (#423)](benchmarks/service-budgets/README.md) ([contract](benchmarks/service-budgets/service-v1.json), [local observational report](benchmarks/service-budgets/BASELINE.md)), and [CLI startup, workspace open & process lifetime baseline (#397)](benchmarks/startup-baseline/README.md) ([current](benchmarks/startup-baseline/BASELINE.md), [pre-change](benchmarks/startup-baseline/PRE-CHANGE-c57dd8f.md)).

Use a release build, Git 2.38+ and a working Rust toolchain with a linker on PATH. Fixtures live in disposable directories. No project sources or existing branches are used.

```sh
cargo build --release --locked -p ket-cli
target/release/ket bench --out target/bench
target/release/ket bench --suite a --jj --out target/agents
target/release/ket bench --suite b --max-nodes 1000000 --max-patches 100000 --samples 100 --out target/scale
cargo test --release --locked -p ket-cli --test bench -- --nocapture
```

The default CLI invocation runs Suites A and B with Git, up to 100,000 nodes and 10,000 patches. The release comparison test prints both formats. For a quick systems check use `--suite b --max-nodes 1000 --max-patches 10 --samples 3`. Reserve several GiB for the full ladder. Suite A launches hundreds of local processes and can take several minutes.

`--out DIR` writes or replaces `bench.json` and `bench.md` from the same observations. Stdout defaults to Markdown. Use `--json` for machine-readable stdout. JSON schema 1 includes options, environment, and rows keyed by suite, workload, size and system. Times are wall-clock microseconds, sizes are bytes and percentages use a 0–100 scale. A dash in Markdown or a missing/null JSON metric means unavailable or inapplicable. Tool failures and invalid results fail the command. The optional `--jj` comparison requires jj with the built-in Mergiraf configuration and a separate `mergiraf` executable (tested with jj 0.48 and Mergiraf 0.20).

Use the same commit, machine, power settings, tool versions and options for repeat runs. Record the git revision alongside the output and run on an idle machine. Fixtures have fixed order, identities, values and edit sets. Timings, process memory and compressed sizes can vary. Use several independent runs before drawing conclusions. The tests check results and counts without setting wall-clock thresholds.

## Suite C

[Live swarm instructions and metric definitions](benchmarks/live-swarm/README.md) cover the separate Node runner for Git worktrees, disk lenses and signed MCP workers. To exercise the entire comparison offline after installing the SDK dependencies and building the debug CLI, run `node benchmarks/live-swarm/run.mjs --mock` followed by `node benchmarks/live-swarm/verify.mjs`. The runner includes a disjoint control, a private acceptance oracle and a separate automatic Proposal gate experiment. Mock results measure orchestration only.

## Suite MCP (Authenticated MCP Latency & Fixed-Task Replay)

[Authenticated MCP latency study and recommendations](docs/mcp-latency-benchmark.md) and [fixed-task replay runner docs](benchmarks/mcp-latency/README.md) cover the reproducible release-mode comparison of direct `stdio`, persistent loopback Streamable HTTP, authenticated `ket agent-proxy`, Rust `ket-agent` (`AgentClient`), and TypeScript `@ket/agent` across the 1k–1M node scale ladder, controlled loopback-only latency injection (`0/10/50 ms`), separated phase timings, errors/timeouts, and fine-grained vs grouped tool workflows.

Release builds pin standalone language workers at compile time:

```sh
CARGO_INCREMENTAL=0 cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(shasum -a 512 "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli

# Small deterministic CI fixture
target/release/ket bench --suite mcp --ci-fixture --out target/mcp-ci

# Scale ladder (1k–1M) with controlled loopback RTT injection
target/release/ket bench --suite mcp --tiers 1000,10000,50000,100000 --samples 5 \
  --latency-ms 0,10,50 --concurrency 4,8 --out target/mcp-ladder
target/release/ket bench --suite mcp --tiers 1000000 --samples 3 \
  --latency-ms 0,10 --concurrency 4 --out target/mcp-1m

# Fixed-task fine-grained vs grouped replay and @ket/agent microbenchmarks
KET_BIN=target/release/ket node benchmarks/mcp-latency/run.mjs --mock --latency 0,10,50 --samples 5 --runs 3 --out target/mcp-task
node benchmarks/mcp-latency/verify.mjs target/mcp-task

# Resumable scoped subscriptions vs full-reload benchmark (#303, zero paid calls)
KET_BIN=target/release/ket node benchmarks/mcp-latency/resumable.mjs --mock --latency 0,10,50 --runs 3 --out target/mcp-resumable

# Single-client agent-proxy bounded concurrent reads sweep (c=1 serialized vs c=2,4,8)
target/release/ket bench --suite proxy-concurrency --tiers 1000,10000 --samples 5 \
  --latency-ms 0,10,50 --concurrency 1,2,4,8 --out target/release-proxy-concurrency
```

## Suite Proposals (Live Proposal Auto-Rebase Scale Ladder)

[Live Proposal auto-rebase scale and latency study](docs/proposal-refresh-benchmark.md) benchmarks `TrackManager::refresh_all_proposals` and hosted cold-hydration refresh across `10`, `100`, `1,000`, and `10,000` active Proposals, single and multi-Track (`4` Tracks) topologies, disjoint/mixed/overlapping changes, verification cache reuse (`#98`), speculative previews vs confirmed state, and provisional local (`50 ms`) and hosted (`100 ms`) engine p95 goals:

```sh
# Deterministic CI smoke fixture (10 & 100 Proposals)
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --locked -p ket-cli --test bench_proposals

# Full 10 / 100 / 1,000 / 10,000 Proposal release ladder
target/release/ket bench --suite proposals --samples 7 --out target/release-proposals
```

## Suite Projection (Targeted Rust & TypeScript Projection Guard)

[Targeted Rust & TypeScript projection performance guard](docs/projection-performance-benchmark.md) and [projection benchmark runner docs](benchmarks/projection/README.md) guard `bind_edit`, `apply_patch_set`, targeted `project_modules` vs full `project`, `RemoveNode` restoration, and representative cross-file changes (rename, dependency addition, move) across `40`, `120`, and `400` modules with pinned release workers and stable relative regression detection (nightly / manual only; kept off PR CI):

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-lang --test projection_guard_invariants
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test bench_projection
node --test benchmarks/projection/suite.test.mjs

# Pinned release workers + nightly/manual multi-size benchmark
CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-lang-rust -p ket-lang-ts
KET_BUNDLED_LANGUAGE_DIGESTS="rust=$(shasum -a 512 target/release/ket-lang-rust | awk '{print $1}') ts=$(shasum -a 512 target/release/ket-lang-ts | awk '{print $1}')" \
  CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
target/release/ket bench --suite projection --samples 5 --out target/projection-bench --check-regressions
node benchmarks/projection/verify.mjs target/projection-bench/bench.json --require-release-pinned
```

## Suite History (History Storage Growth vs Packed Git)

[History storage growth study and breakdown](docs/history-storage-benchmark.md) compares Ket pre- and post-maintenance (`ket gc --compact --grace-secs 0`) logical repository bytes and bytes per edit against repacked Git (`git config gc.auto 0`, `git repack -ad` at endpoints) across `20`, `100`, and `1,000` edits, single- and multi-file workloads, Rust and TypeScript, and a self-contained representative real-history workload with full compiler verification retained:

```sh
# Fast deterministic PR CI smoke test
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test history_storage_invariants
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test bench_history

# Manual / nightly full 20 / 100 / 1,000 edit ladder (release build)
target/release/ket bench --suite history --edits 20,100,1000 --out target/history-bench --check-regressions
```

## Suite Change-Set Signing (`#388`)

[Change-set signing savings study and `#387` alignment notes](docs/change-set-signing-benchmark.md) and [change-set signing harness docs](benchmarks/change-set-signing/README.md) compare identical retained histories under current per-patch `ML-DSA-87` signing vs `#387` (`ket-change-set-v1`, `d6848f3`) single-author signed change sets — accounting for Base64 wire/JSONL vs compacted raw-signature `KETL2` storage — across `1, 5, 10, 20, 100` patch landings, five separate agent workflows (`pure-mcp-batched`, `pure-mcp-fine-grained`, `filesystem-lens`, `mixed-agent-handoff`, `review-correction`), and `standalone`/`foreground_mcp`/`service` execution modes with `#402` evidence reuse isolated independently and `benchmarks/resources/v1.json` preserved untouched:

```sh
# Fast deterministic PR CI accounting and invariant checks
python3 -B -m unittest discover -s benchmarks/change-set-signing
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-cli --test bench_change_set_signing

# Manual / nightly isolated release run (idle host, pinned workers)
python3 -B benchmarks/change-set-signing/run.py \
  --ket-bin target/release/ket \
  --patch-counts 1,5,10,20,100 \
  --landings 10 \
  --workflow-rounds 5 \
  --require-release-pinned \
  --out target/bench-388-release
```

## Suite Cache Memory (Bounded Workspace Caches & Concurrent Churn, `#349`)

[Workspace cache bounds and concurrent memory benchmark study](docs/cache-bounds-and-memory-benchmark.md) and [cache-memory runner docs](benchmarks/cache-memory/README.md) measure baseline-vs-evictable cache attribution, separate main-process vs language-worker RSS, peak/idle RSS vs live attributed allocations, warm search latency (`< 1 ms` median goal), and multi-workspace concurrent hot/cold churn plateaus across configurable byte budgets (`KET_WORKSPACE_CACHE_BUDGET_BYTES` / `--cache-budget-bytes`) on pinned release workers (`rust-lang/rust`, `elastic/kibana`, `rs0`, `ts0`):

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test workspace_cache_bounds
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-server --test cache_bounds_and_isolation

# Manual / nightly budget sweep on disposable APFS clones
python3 benchmarks/cache-memory/run.py \
  --ket-bin target/release/ket \
  --rust-ws target/bench-349/rust-ws \
  --kibana-ws target/bench-349/kibana-ws \
  --rs0-ws target/bench-349/rs0-ws \
  --ts0-ws target/bench-349/ts0-ws \
  --budgets 4MiB,16MiB,64MiB,default \
  --rounds 6 --idle-secs 15 \
  --out target/bench-349/after-sweep.json
```

## Suite Asset Context (Bounded Asset Context Reads, `#379`)

[Bounded asset context read study](docs/asset-context-benchmark.md) and [asset-context runner docs](benchmarks/asset-context/README.md) repeat the `rustdoc.md` (`rust-lang/rust`) and `button_links.md` (`elastic/kibana`) `ket_read` probes at default workspace cache budgets across plain reads, cold context reads, and 100-sample warm context reads while comparing returned relationships, peak RSS, and `graph_meta_blocks` cache evictions:

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-core asset_context
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-lang --test asset_context_plugins
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test asset_context_bounds

# Manual / nightly before/after probes on pinned Rust and Kibana workspaces
python3 benchmarks/asset-context/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --rust-ws /path/to/rust-workspace \
  --kibana-ws /path/to/kibana-workspace \
  --samples 100 \
  --out target/bench-379/results.json
```

## Suite Search Partition (Partitioned File & Module Search Indexes, `#380`)

[Partitioned file and module search index study](docs/search-partition-benchmark.md) and [search-partition runner docs](benchmarks/search-partition/README.md) compare cold and 100-sample warm file-filtered, module-filtered, and unfiltered `ket_search` latencies, nearest-rank `p95`, peak RSS, `search_buckets` cache metrics, `searchIndexTelemetry` block/byte/reload/bypass counters, and `.ket/search/` on-disk sizes across `8 MiB`, `16 MiB`, `32 MiB` `KET_CACHE_SEARCH_BUCKET_BYTES` budgets and the default total workspace cache budget on disposable copies of pinned `rust-lang/rust` and `elastic/kibana` corpora:

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-workspace --lib search_index
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test search_partition_bounds

# Manual / nightly before/after budget sweep on pinned Rust and Kibana workspaces
python3 -B benchmarks/search-partition/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --before-rust-ws /path/to/before-rust-ws \
  --after-rust-ws /path/to/after-rust-ws \
  --before-kibana-ws /path/to/before-kibana-ws \
  --after-kibana-ws /path/to/after-kibana-ws \
  --budgets default,8MiB,16MiB,32MiB \
  --samples 100 \
  --out target/bench-380/results.json
```

## Suite Cache Sharing (Shared Workspace Cache Capacity & Adaptive Borrowing, `#381`)

[Shared workspace cache capacity study](docs/shared-workspace-cache-benchmark.md) and [cache-sharing runner docs](benchmarks/cache-sharing/README.md) compare `KET_WORKSPACE_CACHE_MODE=static` against `KET_WORKSPACE_CACHE_MODE=adaptive` on top of the compacted `#380`/`#383` derived indexes across standalone budgets (`4 MiB`, `16 MiB`, `64 MiB`, `80 MiB`, and locked host-tier defaults `48/80/128 MiB`), pooled per-user `ket service` execution (`128 MiB` aggregate cap), and tight multi-workspace pressure (`32 MiB` aggregate cap), verifying exact result parity while reporting reloads, reload time, evictions, bypasses, borrowed/lent bytes, retained overhead, pressure levels, RSS/PSS, and nearest-rank `p95` latency:

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-core --lib cache
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test workspace_cache_sharing
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-workspace-host --test aggregate_scheduler_invariants --test workspace_host_invariants
python3 -B -m unittest discover -s benchmarks/cache-sharing

# Manual / nightly static-vs-adaptive sweep on disposable Rust & Kibana stores
python3 -B benchmarks/cache-sharing/run.py \
  --ket-bin target/release/ket \
  --rust-src /path/to/rust-archive \
  --rust-store /path/to/disposable-rust-store \
  --kibana-src /path/to/kibana-archive \
  --kibana-store /path/to/disposable-kibana-store \
  --budgets 4MiB,16MiB,64MiB,80MiB,default \
  --samples 100 --read-samples 24 --repeats 3 \
  --pooled-aggregate-caps 128MiB,32MiB --pooled-samples 30 \
  --out target/bench-381/results.json
```

## Suite Index Compaction (Derived Graph, Search & Witness Index Compaction, `#383`)

[Derived index compaction study and component benchmarks](docs/index-compaction-benchmark.md) and [index-compaction runner docs](benchmarks/index-compaction/README.md) compare before/after logical and allocated bytes total, authoritative (`.ket/objects/`, `.ket/checkpoints/`, `.ket/log*` vs matching single-snapshot packed Git), and derived (`.kgraph` v3 -> v4, search `seg-*.v4.bin` -> `seg-*.v5.bin`, `witness-index.bin` v3 -> v4) alongside per-section breakdowns, independent rebuild time and peak RSS, reopen latency, and 100-sample cold/warm reads with strict result parity on disposable copies of pinned `rust-lang/rust` and `elastic/kibana` corpora:

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-lang --lib suites::index
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-workspace --lib graph_store
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-workspace --lib search_index
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test derived_index_compaction
python3 -B -m unittest discover -s benchmarks/index-compaction

# Manual / nightly before/after component benchmark on pinned Rust and Kibana workspaces
python3 -B benchmarks/index-compaction/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --rust-ws /path/to/disposable-rust-ws \
  --kibana-ws /path/to/disposable-kibana-ws \
  --samples 100 \
  --out target/bench-383/results.json
```

## Suite Managed Lifecycle (Managed Daemon Idle Release & On-Demand Wake, `#351`)

[Managed workspace idle release and wake study](docs/managed-workspace-lifecycle.md) and [managed-lifecycle runner docs](benchmarks/managed-lifecycle/README.md) evaluate exit/restart vs in-process workspace unloading behind a lightweight listener and measure actual managed-daemon (`ket daemon start`) idle release, `#349` memory-pressure acceleration, language-worker retirement (`ket-lang-rust`), first-response wake latency, warm search median (`< 1 ms` goal) and p95, and concurrent multi-repository behavior on disposable APFS clones of `rust-lang/rust`, `elastic/kibana`, `rs0`, and `ts0`:

```sh
# Fast deterministic controllable-clock PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-daemon --test managed_workspace_lifecycle
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test daemon

# Manual / nightly managed-daemon benchmark on disposable APFS clones
python3 benchmarks/managed-lifecycle/run.py \
  --before-bin target/bench-351/ket-before \
  --after-bin target/bench-351/ket-after \
  --rust-ws target/bench-351/rust-ws \
  --kibana-ws target/bench-351/kibana-ws \
  --rs0-ws target/bench-351/rs0-ws \
  --ts0-ws target/bench-351/ts0-ws \
  --idle-secs 15 \
  --out target/bench-351/results.json
```

## Suite Fresh Retention (Foreground MCP & Persistent Host Fresh Ingestion Isolation, `#378`)

[Fresh ingestion memory release study](docs/fresh-ingestion-retention.md) and [fresh-retention runner docs](benchmarks/fresh-retention/README.md) measure fresh vs. reopened foreground MCP (`ket serve`) retention after 15 s idle (main RSS, Linux PSS/Private_Dirty/Anonymous, live attributed allocations, process-tree peak) alongside standalone CLI natural exit (`ket ingest`) on disposable disk-backed copies of pinned `rust-lang/rust` and `elastic/kibana` archives:

```sh
# Fast deterministic PR CI tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-workspace --lib workspace::genesis_worker::tests
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test fresh_ingestion_isolation

# Manual / nightly fresh vs. reopened foreground MCP benchmark
python3 benchmarks/fresh-retention/run.py \
  --binary target/release/ket \
  --scratch-dir target/scratch-378 \
  --rust-src /path/to/rust-archive \
  --kibana-src /path/to/kibana-archive \
  --profile full --idle-secs 15 \
  --out target/fresh-retention-after.json
```

## Suite A

An agent is an independent edit from a common base. This models concurrency by history, without scheduling agent processes or timing an LLM. Git and jj receive the same projected Rust definitions through Git fast-import. In the swarm queue Git uses `cherry-pick --no-commit` and jj uses `rebase` to replay each one-commit sibling in agent order. The stale caller and combined proposals use merge commits. jj invokes `jj resolve --tool mergiraf` on conflicts. Ket submits a batch to the in-process solver. These are whole local workflows with different process, storage and batching costs. They exclude authentication, network and deployment.

| Workload | Interpretation |
| --- | --- |
| Concurrent agents | At each of 5, 20 and 50 agents, one batch cycles through additions, renames, helper moves and body edits in the same module. A second batch edits disjoint bodies. All operations commute. A blocked batch requires at least one manual intervention. Each unresolved incoming merge or held ket patch counts once. The harness performs those interventions using the known sequential result. |
| Verified land | The same two batches measure mean time from generating edits through integration, resolution, comparison of all definitions, compilation, one Rust test per edited symbol and final commit or ket checkpoint. The timer includes temporary history setup and excludes teardown and human think time. Rebase amplification counts reapplications onto a changed head per submitted edit. Each incoming sibling after the first needs one integration in this serial queue. Ket counts explicit retries of held patches. |
| Stale caller | A function gains a required argument while a new caller in another module uses the old signature. The negative control must fail with rustc E0061. An escape requires a clean merge and the same compiler failure. Ket records an explicit contract assumption. A catch requires a causal conflict for the held caller. There is one broken case, so percentages are binary. |
| Actor excision | One compromised edit, five transitive reads and 50 independent edits. Ket partitions by actor and replays clean patches. Git reverts and jj abandons the known six-commit range. Their timers exclude finding the range. Count a manual intervention if that operation leaves conflicts, restore the known clean-only definitions if necessary, and verify all 50 edits. |
| Proposal drift | Ten disjoint proposals track twenty successive production revisions. Report mean elapsed time per production update across all proposals. Ket lands and refreshes, Git computes candidate merge trees with `merge-tree --write-tree`, and jj rebases all ten bookmarks. Git and jj start with production commits already built. A separate timer measures combining all ten proposals at the last revision. |

These are deterministic regression cases. The conflict and escape percentages describe these fixtures only.

## Suite B

The node ladder visits 1k, 10k, 100k and 1M up to the requested ceiling, then includes the exact ceiling if needed. Histories independently visit 10k, 100k and the requested patch ceiling. All limits must be positive.

- **Nodes.** Each 50-function Rust module is a call chain. Time construction once, then take nearest-rank p50 and p99 from `--samples` measurements (default 100). Clone a shared snapshot. Apply five independent changes in separate modules, or one per available module on tiny tiers. Solve one and all changes separately with fresh repositories. Timers exclude repository setup and external verification. Compare the single and multi-agent latencies across sizes against the 1 ms goal and snapshot clones against 10 µs.
- **Diff and projection.** Count actual nonempty trie comparisons, including pruned shared roots and nodes enumerated in one-sided subtrees. Validate the exact changed keys. Time one dirty export including filesystem writes and check the paths. Compare visit growth at fixed edit count against logarithmic growth. A finite ladder cannot prove an asymptotic bound.
- **Dirty cone.** Put a witness on the last function of every module and edit the first. Measure selection separately. A verifier on the real solver checks each selected module's edited root and records execution IDs. The run rejects missing, duplicate or extraneous executions.
- **Memory.** Sample resident process bytes after graph construction and timing, using Linux procfs, Windows working set or `ps` where available. This includes allocator retention and the harness. The sample does not isolate graph allocations or measure the peak.
- **History.** Use a fixed one-function working set with a new value per revision to isolate history length. Apply each patch and stage its hash-chained entry, persist the whole workspace, drop the server and time reopening it. Check the root, frontier and checkpoint prefix. The synthetic entries are hash-chained and unsigned. This measures hash-chain validation and DAG restoration. It excludes signature verification and the separate offline integrity audit. It avoids replay from genesis but makes no attempt to evict the OS file cache.
- **Storage.** Compare the actual ket objects, checkpoints and complete store (including log) with a matching Git history after repacking. Git pack bytes include the pack directory's indexes. Store totals sum regular file lengths below `.ket` or `.git`, excluding the working tree. The measured fixture has one final ket checkpoint and an empty genesis.
