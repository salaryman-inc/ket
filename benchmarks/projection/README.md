# Targeted Rust & TypeScript Projection Guard Benchmark (Issue #334)

Reproducible nightly and manual release benchmark guarding single-module and cross-file incremental projection latency, byte parity, untouched-module preservation, and restoration for `ket-lang-rust` and `ket-lang-ts`.

## Building pinned release workers

Release builds enforce compile-time SHA-512 worker pinning (`KET_BUNDLED_LANGUAGE_DIGESTS`):

```sh
CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-lang-rust -p ket-lang-ts
export KET_BUNDLED_LANGUAGE_DIGESTS="rust=$(shasum -a 512 target/release/ket-lang-rust | awk '{print $1}') ts=$(shasum -a 512 target/release/ket-lang-ts | awk '{print $1}')"
CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
```

On Linux, replace `shasum -a 512` with `sha512sum` (or use `python3 -c 'import hashlib, pathlib; ...'`).

## Running the multi-size synthetic benchmark (nightly / manual)

```sh
target/release/ket bench --suite projection --samples 5 --out target/projection-bench --check-regressions
node benchmarks/projection/verify.mjs target/projection-bench/bench.json --require-release-pinned
```

To compare against a previous baseline report using normalized relative ratios:

```sh
target/release/ket bench --suite projection --samples 5 \
  --baseline benchmarks/projection/results/sample-release-projection.json \
  --out target/projection-bench --check-regressions
node benchmarks/projection/verify.mjs target/projection-bench/bench.json \
  --baseline benchmarks/projection/results/sample-release-projection.json \
  --require-release-pinned
```

## Replaying read-only real-world corpora

To measure against read-only snapshots (such as the 400-file `rust-lang/rust` and `elastic/kibana` samples `rs0..rs2`, `ts0..ts2` without ever modifying them):

```sh
target/release/ket bench --suite projection \
  --corpus rs=/path/to/rs0,rs=/path/to/rs1,rs=/path/to/rs2,ts=/path/to/ts0,ts=/path/to/ts1,ts=/path/to/ts2 \
  --samples 1 --out target/projection-corpus --check-regressions
```

## Fast deterministic PR CI tests (no expensive runs)

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-lang --test projection_guard_invariants
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo test --locked -p ket-cli --test bench_projection
node --test benchmarks/projection/suite.test.mjs
```
