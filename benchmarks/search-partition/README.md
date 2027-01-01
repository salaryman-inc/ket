# Partitioned File & Module Search Index Benchmark (`#380`)

Manual / nightly measurement harness comparing before/after release binaries across
`8 MiB`, `16 MiB`, `32 MiB` `KET_CACHE_SEARCH_BUCKET_BYTES` budgets and the default
total workspace cache budget on disposable copies of pinned `rust-lang/rust` and
`elastic/kibana` corpora.

> Kept off PR CI by design. Run deterministic correctness, corruption, Unicode,
> oversized posting list, eviction, edit, and bounded-work assertions in PR CI via
> `cargo test --locked -p ket-workspace search_index` and
> `cargo test --locked -p ket-daemon --test search_partition_bounds`.

## Prerequisites

1. Build pinned release language workers and `ket` binaries (before and after):
   ```sh
   CARGO_INCREMENTAL=0 cargo build --release --locked \
     -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
   KET_BUNDLED_LANGUAGE_DIGESTS="$(
     for name in python ts svelte rust; do
       printf '%s=%s ' "$name" "$(sha512sum "target/release/ket-lang-$name" | awk '{print $1}')"
     done
   )" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
   ```
2. Prepare disposable copies of the pinned `rust-lang/rust` and `elastic/kibana`
   archives (`benchmarks/resources/v1.json`) and initialize each workspace with its
   corresponding binary (`before` writes v3 `seg-*.v3.bin`; `after` writes v4
   `seg-*.v4.bin`).

## Running

```sh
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

The runner asserts exact result parity (`totalMatching`, `count`, `filtered`,
`symbols`, `nodeIds`) between before and after binaries across every probe and
records cold/warm latencies, nearest-rank `p95`, peak RSS, `search_buckets` cache
metrics, `searchIndexTelemetry` block/byte counters, and `.ket/search/` disk bytes.
