# Change-Set Signing Savings Benchmark Harness (`#388`)

[Issue 388](https://github.com/salaryman-inc/ket/issues/388) · [Study & reconciliation notes](../../docs/change-set-signing-benchmark.md) · [Frozen `#377` v1 contract](../resources/v1.json)

This harness compares identical retained histories under Ket's current per-patch FIPS 204 `ML-DSA-87` signing against `#387` (`ket-change-set-v1`, commit `d6848f3:docs/change-sets/spec-v1.md` and `vectors.json`) single-author signed change sets — explicitly accounting for Base64 wire/JSONL (`6,172 B/sig`) vs compacted raw-signature `KETL2` (`4,627 B/sig`) storage — without modifying production paths or the frozen `benchmarks/resources/v1.json` contract.

## Scope

- **Patch-count sweep (`k = 1, 5, 10, 20, 100`):** real `ML-DSA-87` (`ctx="ket-cnsa-2.0"`) signing and cold verification via `ket-crypto`, `#387` `d6848f3` vector parity, pre-compaction Base64 `JCS-Ket-v1` JSONL vs post-compaction raw-signature `KETL1`/`KETL2`, envelopes, member payload excluding shared envelope, indexes, generated RFC 9162 `SHA-512` Merkle inclusion proofs (canonical JSON and compact binary), network transfer (full, incremental, and post-revert subset with proofs), live memory (process RSS snapshot + retained serialized bytes), singleton overhead, and break-even distribution.
- **Separate agent workflows (`representative_fixture`):**
  - `pure-mcp-batched`: `ket_edit` with atomic `changes` batch (already emits 1 patch per landing)
  - `pure-mcp-fine-grained`: sequential single-symbol `ket_edit` calls per logical change
  - `filesystem-lens`: human lens landings emitting 1 patch per modified module
  - `mixed-agent-handoff`: resident `KetWorkspaceServer` MCP agent + `sync_human_lens` + filesystem lens handoff enforcing single-author change sets (reopen workaround from `#508` removed in `#510` after `#507`)
  - `review-correction`: multi-module landing + singleton follow-up correction + independent `ML-DSA-87` reviewer approval
- **Execution modes & `#402` reuse isolation:** equivalent verified landings in `standalone`, `foreground_mcp`, and `service` modes, measuring `#402` verification evidence reuse (`fresh` vs `check -> land`) independently of `ML-DSA-87` signing savings.
- **Correctness gates:** bit-for-bit identical projected source and Merkle roots, full historical verification, selective revert of a single member patch and multi-actor causal excision while preserving original signed change-set envelopes post-compaction, and fail-closed tamper rejection.
- **Optional opt-in dogfooding (`--dogfood-store`):** disabled by default (zero user data). When explicitly invoked on a local `.ket` directory, reads read-only and emits strictly numeric distributions and coarse histograms tagged `data_provenance = "opt_in_dogfooding"`.

## Fast Deterministic PR CI Checks (No Wall-Clock Thresholds)

```sh
python3 -B -m unittest discover -s benchmarks/resources
python3 -B -m unittest discover -s benchmarks/change-set-signing

CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-core --test lint_no_comments
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-cli --test bench_change_set_signing
```

## Isolated Manual / Nightly Release Measurements

Run on an otherwise idle host with locked release workers and no concurrent builds:

```sh
CARGO_INCREMENTAL=0 TMPDIR=/var/tmp cargo build --release --locked \
  -p ket-lang-python -p ket-lang-ts -p ket-lang-svelte -p ket-lang-rust
KET_BUNDLED_LANGUAGE_DIGESTS="$(
  for name in python ts svelte rust; do
    printf '%s=%s ' "$name" "$(sha512sum "target/release/ket-lang-$name" | awk '{print $1}')"
  done
)" CARGO_INCREMENTAL=0 TMPDIR=/var/tmp cargo build --release --locked -p ket-cli

python3 -B benchmarks/change-set-signing/run.py \
  --ket-bin target/release/ket \
  --patch-counts 1,5,10,20,100 \
  --landings 10 \
  --workflow-rounds 5 \
  --require-release-pinned \
  --out target/bench-388-release

# Re-render or verify an archived bench.json against frozen v1.json
python3 -B benchmarks/change-set-signing/report.py \
  target/bench-388-release/bench.json \
  --markdown-out target/bench-388-release/report.md \
  --eval-out target/bench-388-release/eval.json
```

## `#387` Alignment & Reconciliation

All `#387` `ket-change-set-v1` (`d6848f3`) format constants live in `EncodingAssumptions::spec_v1_aligned()` (`crates/ket-cli/src/bench/change_set/spec.rs`) and are embedded verbatim into every `bench.json` under `change_set_details.encoding_assumptions`. Every run deterministically checks byte-for-byte digest and RFC 9162 Merkle proof parity against `d6848f3:docs/change-sets/vectors/v1/vectors.json` (`singleton_basic` and `multi_patch_5_with_explicit_intra_dep_and_cosign`). The `[MODELED]` reconciliation helper (`report.py::reconcile_encoding`) shows how Base64 retention, CBOR, flat digest lists, or independent co-signatures shift singleton overhead, break-even `k*`, and `#377` successor budget headroom.
