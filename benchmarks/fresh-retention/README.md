# Suite Fresh Retention (`#378`)

Manual/nightly harness measuring fresh vs. reopened foreground MCP retention (`ket serve`) and standalone CLI natural exit (`ket ingest`) on read-only pinned `rust-lang/rust` and `elastic/kibana` source trees copied into disposable, disk-backed scratch directories.

## Usage

```sh
python3 benchmarks/fresh-retention/run.py \
  --binary target/release/ket \
  --scratch-dir target/scratch-378 \
  --rust-src /path/to/rust-archive \
  --kibana-src /path/to/kibana-archive \
  --profile full \
  --idle-secs 15 \
  --out target/fresh-retention-after.json
```

Pass `--extra-env KET_GENESIS_IN_PROCESS=1` to run an A/B before-style in-process baseline with the exact same binary.

## Metrics Recorded

- **Process-tree peak RSS**: simultaneous `main + child ket + language workers` sampled at 100 ms through the first `ket_search` (reported separately from retention).
- **15 s idle retention**: `main` RSS, Linux `/proc/<pid>/smaps_rollup` `Pss`, `Private_Dirty`, `Anonymous`, `LazyFree`, `/proc/<pid>/status` `VmHWM` / `VmData`, thread count, and surviving descendants.
- **Live attributed allocations**: `ket_metrics` `memoryAttribution.totalAttributedLiveBytes` (`--profile full`).
- **Standalone CLI exit**: `ket ingest` peak RSS and post-exit process existence (`0.00 MiB` residue).

Large repository runs stay manual/nightly; deterministic PR CI tests live in `crates/ket-workspace/src/workspace/genesis_worker.rs` and `crates/ket-cli/tests/fresh_ingestion_isolation.rs`.
