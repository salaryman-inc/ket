# Asset Context Read Benchmark Harness (`#379`)

Manual/nightly benchmark driver that repeats the `rustdoc.md` (`rust-lang/rust`) and `button_links.md` (`elastic/kibana`) `ket_read` probes at **default** workspace cache budgets (`KET_CACHE_*` and `KET_WORKSPACE_CACHE_BUDGET_BYTES` unset).

## Usage

```sh
python3 benchmarks/asset-context/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --rust-ws /path/to/rust-workspace \
  --kibana-ws /path/to/kibana-workspace \
  --samples 100 \
  --out target/bench-379/results.json
```

Each probe runs in an isolated reopened `ket serve <ws> --profile agent` session (separate sessions for `includeContext=false` plain reads and `includeContext=true` context reads) and records:

- Cold context read latency (target `< 25 ms`)
- 100-sample warm context median (target `<= 2 ms`) and nearest-rank p95 (target `<= 5 ms`)
- Plain read (`includeContext=false`) baseline latency
- Peak session RSS and `graph_meta_blocks` cache metrics from `ket_metrics`
- Returned relationship counts/samples vs legacy `__assets__` sibling-scan internal imports

Keep large external repository measurements manual/nightly; fast deterministic regression and bounded-counter scaling tests live in PR CI (`crates/ket-core/src/asset_context.rs`, `crates/ket-lang/tests/asset_context_plugins.rs`, and `crates/ket-daemon/tests/asset_context_bounds.rs`).
