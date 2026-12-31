# Resource budgets for Ket 1.0 · locked v1

[Contract](v1.json) · [Historical report](BASELINE.md) · [Issue 377](https://github.com/salaryman-inc/ket/issues/377)

## Operating goals

1. **Protect interactive work first.** Aim for 0.5 ms median and 1 ms p95 for warm search and plain source reads, 2 ms p95 for filtered search and 5 ms for asset context. Allow 100 ms p95 for the first source context. Measure transport separately. Preserve useful relationships, visibility, signed history, verification and exact output at every tier.
2. **Size for a 8 GiB developer laptop with 256 GB storage.** A large active workspace gets 128 MiB target and 256 MiB ceiling. Ten at ceiling consume 2.5 GiB before compilers and editors. Serialize large imports on constrained hosts. Measure peak and retention separately. Both fresh and reopened servers should settle below 128 MiB by 15 seconds. Fully inactive means zero dedicated resident bytes.
3. **Pay for disk where it saves RAM and wake time.** At 850 MB per initial Kibana store, 100 repositories need 85 GB before checkouts and history. Cap rebuildable indexes at 600 B/node and initial authoritative data at twice matching packed Git. Apply both component and total budgets. Avoid broad cache increases. A 32–64 GiB agent host needs admission control for concurrent imports. At 1,000 dormant repositories even 16 MiB listeners cost 15.625 GiB. Prefer shared routing and full exit for cold repositories.
4. **Retain every signature.** At 4,627 B per ML-DSA-87 signature, 5 KiB leaves 493 B for other data. Track payload and total independently. Retain all committed history. The unsigned Git comparison quantifies storage, without implying equivalent authentication.

The v1 contract is frozen. Any threshold, fixture, sampling or unit change requires a reviewed version with rationale, equivalent before/after runs, hardware cost and migration notes. Retain the old contract and evidence. Never learn limits from observed results. Track existing breaches in #378–#386. An insufficient series is unresolved even if its median looks good.

## Hardware profiles

| Reference | RAM | SSD | CPU cores | Concurrent Ket sessions |
|---|---:|---:|---:|---:|
| Budget laptop | 8 GiB | 256 GB | 4 | 1–3 |
| Standard laptop | 16 GiB | 512 GB | 8 | 3–10 |
| Agent host | 64 GiB | 2 TB | 16+ | 10–100 |

| Host RAM | Fresh import ceiling | Default cache per workspace | Concurrent large imports |
|---|---:|---:|---:|
| 8 to <16 GiB | 1.5 GiB | 48 MiB | 1 |
| 16 to <32 GiB | 3 GiB | 80 MiB | 1 |
| 32 GiB and above | 6 GiB | 128 MiB | 2+ when capacity allows |

Apply the host ceiling across Rust, Kibana and the million-node workload. Include Ket workers. Measure external compiler, application and model costs separately. Use effective RAM available to the host or container in bytes in the bundle's ram field. Below 8 GiB no reference profile is defined. Under pressure, reduce concurrency, queue depth and cache usage and spill to temporary storage within budget. These are benchmark requirements. Runtime adaptation belongs to #381 and #382.

For agents on the same workspace, measure incremental resident MiB per additional connected session (additional_agent) at comparable steady load against a single-session baseline. Target 16 MiB with a 32 MiB ceiling. Keep session counts separate from the independent workspace fleet model.

## Enforcement and history

Track target misses. Investigate ceiling breaches as regressions or existing optimization work. Missing or insufficient samples remain unresolved. A correctness failure blocks release regardless of performance. Require 100% authenticated accepted patches and historical checkout fidelity, exact source round trips, authorization, tenant isolation, verification, crash recovery, durability and selective revert and excision.

Continue scoring signed history at 5/6 KiB per patch until #388 validates #387. The locked successor budget is 5/6 KiB per signed change-set envelope plus 512 B/1 KiB per small patch excluding shared bytes. Keep the envelope separate from member payload measurements and preserve mandatory ML-DSA-87. The history adapter evaluates the current format only.

## Manual reference run

Use macOS arm64 M4 Max 64 GiB, Python 3.11+, AC power and an otherwise idle host. Repeat independently on 8 GiB and 16 GiB developer machines and a constrained multi-tenant host, recording resource limits and competing processes. Never pool hosts. Build with the [locked worker digest procedure](../managed-lifecycle/README.md#prerequisites). Archive the git revision, build log, environment overrides, binary digests and JSON together. Run from the repository root. The driver copies trusted unpacked GitHub source archives into temporary directories. Use the exact revisions in v1.json, strip the outer directory and preserve symlinks. Source fingerprinting warms the filesystem. Exclude network and copy time.

```sh
b=benchmarks/resources
python3 -B "$b/run.py" rust "$RUST_ARCHIVE_DIR" target/ref-rust.json --runs 1 --reference-latency
python3 -B "$b/run.py" kibana "$KIBANA_ARCHIVE_DIR" target/ref-kibana.json --runs 1 --reference-latency
for i in 0 1 2; do
  python3 -B "$b/run.py" rs$i "$RUST_ARCHIVE_DIR" target/rs$i.json --reference-latency
  python3 -B "$b/run.py" ts$i "$KIBANA_ARCHIVE_DIR" target/ts$i.json --reference-latency
done
python3 -B "$b/report.py" target/ref-rust.json --dormant 1000 --ram 0 --disk 0
python3 -B "$b/report.py" "$b/baseline.json" > target/reference.md
python3 -B -m unittest discover -s "$b"
```

Omit --reference-latency outside controlled M4 Max runs. The report treats latency as observational unless reference_latency is explicitly true. Establish separate laptop latency expectations after collecting hardware data. Use new output paths and 100 independent runs per workload for launch, first context and 400-file tail estimates. A single run is a smoke test. Each warm operation gets one priming call then 100 timed calls per session. Report median and nearest-rank p95 (rank ceil(0.95 N)). Warm samples characterize within-session jitter. Repeat across sessions to study host variance. The maximum observed resource sample applies to both target and ceiling. Use decimal MB and binary MiB. Cost inputs share one currency and period per GiB, with zero suppressing that cost. The model excludes source, history, shared services, redundancy and build jobs.

The bundle contains version, description and series keyed by workload then metric, each with raw nonnegative values in contract units. Keep distinct workloads separate. Optional --fail-on-ceiling returns failure on observed breaches only. Missing and undersampled probes never certify readiness. CI exercises the evaluator, manifests and synthetic regressions. Existing workspace tests cover persistence, history, ACLs, fidelity and bounded caches. Keep large measurements off PR runners.

## Measurement boundaries

- Start immediately before spawning foreground agent stdio and stop after parsing a successful get search with limit 5. Fresh starts without .ket, reopen starts a new process against the published store. After the fresh peak window, run 100 further get calls and plain and contextual source reads before measuring retention. Reopen includes repeated get, a pinned file filter, plain source read, first contextual source read and contextual Markdown in that order. Both sessions idle 15 s. Check graph counts against 260,548 Rust and 442,527 Kibana. Investigate any delta before comparing timings.
- Sample ps RSS at about 100 ms plus collection overhead, summing simultaneous descendants in an isolated run. Main peak and worker split at aggregate peak are separate. Shared pages may count twice and short spikes may escape sampling. The separate standalone ingest uses macOS time -l for main peak footprint and RSS. Preserve live heap profiles and external compiler traces separately when available. Cache attribution is a subset of live allocations. Do not substitute RSS for heap. Record uninstrumented counters as unavailable.
- Disk measures logical file bytes after fresh shutdown, with allocated bytes by component in JSON. Graph, search and witness form the derived numerator. Compare objects, required checkpoints and durable logs to an identical packed Git snapshot without checkout or caches. Report additional peak temporary bytes divided by final size. Do not count hard-linked copies twice within a store. Avoid inferring physical APFS savings from allocated sizes.
- The six explicit manifests pin 400 paths each relative to compiler or src. Hash paths and contents, time CLI ingest and export independently and compare every output byte. Never discard failures.

## Companion probes

Use the following existing drivers separately. Preserve raw outputs alongside the foreground bundle. The foreground driver does not automatically import these results.

- [Managed lifecycle](../managed-lifecycle/README.md) measures dormant listener, HTTP wake and full restart separately. [Cache sweeps](../cache-memory/README.md) cover live attribution, the ordered 24-query churn mix, four concurrent workspaces, six rounds and 4/16/64 MiB/default budgets. Keep these separate from foreground latency.
- [Scale and projection](../../BENCHMARKS.md) use suite b with 1,000,000 nodes, 100,000 patches and 100 samples, and targeted projection on the release fixture. Keep synthetic scale costs separate from real repo measurements. Collect memory alongside the relevant operation.
- [History](../../docs/history-storage-benchmark.md) requires verified Rust and TypeScript edits. Compare compacted 20 and 100 edit endpoints at equal retention, with unsigned Git repacked at both endpoints. Divide the difference by 80. The adapter rejects failed verification, checkout, parity or retention.

```sh
target/release/ket bench --suite history --edits 20,100 --workloads rs-single,ts-single --files 40 --out target/history-v1
python3 -B benchmarks/resources/history.py target/history-v1/bench.json > target/history-series.json
python3 -B benchmarks/resources/report.py target/history-series.json
```
