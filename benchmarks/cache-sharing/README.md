# Shared Workspace Cache Capacity Benchmark (`#381`)

Manual / nightly benchmark harness comparing `KET_WORKSPACE_CACHE_MODE=static` (fixed per-cache partitions) against `KET_WORKSPACE_CACHE_MODE=adaptive` (reuse-, reload-cost-, and pressure-aware borrowing within the locked `#377` shared workspace budget) on top of the `#380` partitioned v4 search index.

> Keep large corpus benchmarks manual or nightly. Deterministic PR CI checks live in `ket-core` (`cache::`, `cache_pool::`), `ket-daemon` (`workspace_cache_sharing`, `workspace_cache_bounds`, `search_partition_bounds`), `ket-workspace-host`, `ket-server` (`cache_bounds_and_isolation`), and `benchmarks/cache-sharing/test_cache_sharing.py`.

## Usage

```sh
# Deterministic PR CI harness self-tests
python3 -B -m unittest discover -s benchmarks/cache-sharing

# Manual / nightly standalone + pooled static-vs-adaptive comparison on disposable copies
python3 -B benchmarks/cache-sharing/run.py \
  --ket-bin target/release/ket \
  --rust-src /path/to/rust-src --rust-store /path/to/disposable-rust-store \
  --kibana-src /path/to/kibana-src --kibana-store /path/to/disposable-kibana-store \
  --budgets 4MiB,16MiB,64MiB,80MiB,default \
  --samples 100 --read-samples 24 --repeats 3 \
  --pooled-aggregate-caps 128MiB,32MiB --pooled-samples 30 \
  --out target/bench-381/results.json
```

See [docs/shared-workspace-cache-benchmark.md](../../docs/shared-workspace-cache-benchmark.md) for architecture, lock ordering, reproducible results, tradeoffs, and remaining budget misses.
