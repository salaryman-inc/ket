# Managed Daemon Workspace Lifecycle Benchmark (`#351`)

Manual / nightly reproducible benchmark harness for evaluating managed-daemon idle release, `#349` memory-pressure acceleration, language-worker retirement, and on-demand wake behavior across pinned `rust-lang/rust`, `elastic/kibana`, and multi-repository concurrent workloads.

> Keep this runner manual or nightly only. Deterministic correctness checks run in PR CI via `cargo test --locked -p ket-daemon --test managed_workspace_lifecycle` and `cargo test --locked -p ket-cli --test daemon`.

## Prerequisites

1. Build pinned release language workers and `ket`:
   ```sh
   CARGO_INCREMENTAL=0 cargo build --release --locked \
     -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
   DIGESTS="$(for n in python ts svelte rust; do printf '%s=%s ' "$n" "$(shasum -a 512 "target/release/ket-lang-$n" | awk '{print $1}')"; done)"
   KET_BUNDLED_LANGUAGE_DIGESTS="$DIGESTS" CARGO_INCREMENTAL=0 cargo build --release --locked -p ket-cli
   ```
2. Prepare **disposable APFS clones** (`cp -cR`) of pinned repositories (`rust-lang/rust@4b4d4d6630cb999974c5479934ccf4a291f4831f`, `elastic/kibana@ad7284e42fe7346053520a8269a0c30cc9cfdb9b`, `rs0`, `ts0`) and initialize each clone once via `target/release/ket serve <dir> --profile agent` with a single `ket_search` RPC so `.ket/` holds v3 `.kpack`, `.kgraph`, search, and witness stores. Never modify read-only reference checkouts.

## Running

```sh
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

See [docs/managed-workspace-lifecycle.md](../../docs/managed-workspace-lifecycle.md) for architecture evaluation, reference measurements, and limitations.
