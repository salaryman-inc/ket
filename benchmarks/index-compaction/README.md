# Derived Index Compaction Benchmark (`#383`)

Manual / nightly measurement harness comparing before/after release binaries on
disposable copies of pinned `rust-lang/rust` and `elastic/kibana` corpora
(`benchmarks/resources/v1.json`) across:

- Logical and allocated bytes total, authoritative (`.ket/objects/`,
  `.ket/checkpoints/`, `.ket/log*`), and derived (`.ket/graph/*.kgraph`,
  `.ket/search/`, `.ket/witness-index.bin`), plus exact per-section breakdowns.
- Independent derived-index rebuild time and peak RSS (after deleting
  `.ket/graph/`, `.ket/search/`, and `.ket/witness-index.bin`).
- Reopen, cold, and warm random-access latencies (`p50` / `p95`), peak RSS,
  in-memory directory sizes, and strict result parity across unfiltered,
  file-filtered, module-filtered searches and plain/contextual/asset reads.

> Kept off PR CI by design. Run fast deterministic correctness, versioning,
> backward-compatibility, corruption, interruption, rebuild, and signed-history
> tests in PR CI via:
> - `cargo test --locked -p ket-lang --lib suites::index`
> - `cargo test --locked -p ket-workspace --lib graph_store`
> - `cargo test --locked -p ket-workspace --lib search_index`
> - `cargo test --locked -p ket-daemon --test derived_index_compaction`
> - `python3 -B -m unittest discover -s benchmarks/index-compaction`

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
2. Prepare disposable workspaces initialized with the `before` binary from the
   pinned `rust-lang/rust` and `elastic/kibana` archives.

## Running

```sh
python3 -B benchmarks/index-compaction/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --rust-ws /path/to/disposable-rust-ws \
  --kibana-ws /path/to/disposable-kibana-ws \
  --samples 100 \
  --out target/bench-383/results.json
```

The runner measures the `before` workspace first, deletes `.ket/graph/`,
`.ket/search/`, and `.ket/witness-index.bin` to benchmark an independent
derived-index rebuild using `--after-bin` on the exact same authoritative
`.ket/objects/` and `.ket/checkpoints/`, and asserts zero result parity
mismatches between before and after across every probe.
