# Workspace Cache Bounds & Concurrent Memory Benchmark (`#349`)

Manual / nightly measurement harness for evaluating bounded evictable workspace caches, baseline-vs-cache attribution, concurrent multi-workspace hot/cold churn, and budget sweeps.

> Kept off PR CI by design. Run deterministic correctness, eviction, concurrency, invalidation, and tenant-isolation checks in PR CI via `cargo test --locked -p ket-daemon --test workspace_cache_bounds` and `cargo test --locked -p ket-server --test cache_bounds_and_isolation`.

## Prerequisites

1. Build pinned release language workers and `ket`:
   ```sh
   CARGO_INCREMENTAL=0 cargo build --release --locked \
     -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
   KET_BUNDLED_LANGUAGE_DIGESTS="$(
     for name in python ts svelte rust; do
       printf '%s=%s ' "$name" "$(shasum -a 512 "target/release/ket-lang-$name" | awk '{print $1}')"
     done
   )" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
   ```
2. Prepare disposable APFS clones (never mutate reference trees) of:
   - `rust-lang/rust@4b4d4d6630cb999974c5479934ccf4a291f4831f`
   - `elastic/kibana@ad7284e42fe7346053520a8269a0c30cc9cfdb9b`
   - 400-file samples `rs0` and `ts0`
   Initialize each clone once via `target/release/ket serve <dir> --profile agent` with a single `ket_search` RPC so `.ket/` holds `.kpack`, `.kgraph`, search v3, and witness v3 files.

## Running

```sh
python3 benchmarks/cache-memory/run.py \
  --ket-bin target/release/ket \
  --rust-ws target/bench-349/rust-ws \
  --kibana-ws target/bench-349/kibana-ws \
  --rs0-ws target/bench-349/rs0-ws \
  --ts0-ws target/bench-349/ts0-ws \
  --budgets 4MiB,16MiB,64MiB,default \
  --rounds 6 \
  --idle-secs 15 \
  --out target/bench-349/after-sweep.json
```

See [docs/cache-bounds-and-memory-benchmark.md](../../docs/cache-bounds-and-memory-benchmark.md) for methodology, reference results, and host-coordination limits.
