# Fresh Streaming Ingestion Benchmark (`#382`)

Manual / nightly benchmark harness comparing pre-`#382` vs streaming fresh ingestion across:

- Simultaneous Ket process-tree peak RSS & PSS (`ket serve` + `ket genesis-worker` + language workers)
- Standalone `ket ingest` peak RSS & PSS and throughput
- Temporary storage high-water mark (`peak_temp_mib` and `peak_temp_ratio = peak_temp / final_ket`)
- Fresh-to-search latency (`first_search_ms`) and 15 s idle retention (`#378`)
- Exact Merkle-root and node-count parity across host profiles (`8gib`, `16gib`, `32gib`)

## Usage

```bash
python3 benchmarks/fresh-streaming/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --corpus ket-repo \
  --idle-secs 15

python3 benchmarks/fresh-streaming/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --corpus synthetic-skewed \
  --modules 1200 \
  --idle-secs 15

python3 benchmarks/fresh-streaming/run.py \
  --before-bin /path/to/before/ket \
  --after-bin target/release/ket \
  --corpus custom \
  --fixture-dir /path/to/rust-lang-rust \
  --query callconv \
  --idle-secs 15
```

Place `--scratch-dir` on a disk-backed filesystem with at least 4 GiB free (defaults to `/var/tmp/ket382-bench`). Disposable scratch directories are deleted automatically on exit unless `--keep-scratch` is specified.
