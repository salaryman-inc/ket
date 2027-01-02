# Change-Set Signing Savings & History Budget Evaluation (`#388`)

This document accompanies issue [#388](https://github.com/salaryman-inc/ket/issues/388) ("Measure change-set signing savings across agent workflows and update history budgets"). It defines the isolated measurement harness (`ket bench --suite change-set-signing` and `benchmarks/change-set-signing/`), aligns exact wire/compacted encoding to `#387` (`ket-change-set-v1`, commit `d6848f3:docs/change-sets/spec-v1.md` and `docs/change-sets/vectors/v1/vectors.json`), explicitly accounts for **Base64 wire/JSONL vs raw-signature `KETL2` compacted storage**, separates **measured** from **modeled** outputs and **representative fixtures** from **opt-in dogfooding**, and evaluates `#377`'s successor budgets without editing the frozen `v1.json` contract.

## Release results

The [report](../benchmarks/change-set-signing/results/report.md), [raw measurements](../benchmarks/change-set-signing/results/bench.json) and [budget checks](../benchmarks/change-set-signing/results/eval.json) cover ten landings per patch count and five rounds per workflow on Linux (16 CPUs, `rustc 1.101.0`) with a pinned release worker (re-run for [#510](https://github.com/salaryman-inc/ket/issues/510) on top of [#507](https://github.com/salaryman-inc/ket/issues/507), [#591](https://github.com/salaryman-inc/ket/pull/591), and [#592](https://github.com/salaryman-inc/ket/pull/592)). The run used synthetic repositories with no concurrent builds on a shared development host. Timing comes from a single run (ten landings per sweep case, five rounds per workflow, and one sample per execution-mode arm) and should be treated as indicative only, including single-draw `ML-DSA-87` signing variance.

Compacted storage increased by 5.7% for singletons and fell by 77.9%, 88.5%, 93.8% and 98.0% at 5, 10, 20 and 100 patches respectively. Five was the smallest tested group with savings. The break-even estimate for smaller groups is modeled (`k* = 1.062`). The compacted single-author envelope averaged 4,884–4,885 bytes (`4,883.6–4,884.9 B`) across each set of ten landings. The Base64 append format averaged 7,532–7,538 bytes per envelope and exceeded the 6 KiB ceiling. Keep the current `#377` v1 budgets (`benchmarks/resources/v1.json`, untouched) until the storage representation and rollout gates are reviewed.

The mixed workflow (`mixed-agent-handoff`) now runs all five alternating rounds of MCP edits, `sync_human_lens`, and human lens landings on the same resident `KetWorkspaceServer` (`10` landings, `20` patches, `46.7%` compacted storage savings, `0` verification failures, `fsck` clean). In the earlier [#508](https://github.com/salaryman-inc/ket/pull/508) run, `run_mixed_agent_handoff` dropped and reopened the workspace before syncing and landing the human lens each round to avoid the second-round `Superposition` conflict tracked in [#507](https://github.com/salaryman-inc/ket/issues/507); after [#507](https://github.com/salaryman-inc/ket/issues/507) ([#511](https://github.com/salaryman-inc/ket/pull/511)) fixed causal DAG head parent selection for branched frontiers, [#510](https://github.com/salaryman-inc/ket/issues/510) removed that reopen workaround and re-measured resident handoffs directly. With [#506](https://github.com/salaryman-inc/ket/issues/506) (PR [#592](https://github.com/salaryman-inc/ket/pull/592)) merged, all three execution modes (`standalone`, `foreground_mcp`, and `service`) now report `#402` evidence reuse (`reused`) via `checksExecuted`/`checksReused` (whereas the earlier [#508](https://github.com/salaryman-inc/ket/pull/508) run reported `unreported_by_transport` in `service` mode). The `service` mode comparison still uses the existing managed daemon and does not measure the proposed per-user runtime.

## 1. Design Principles & Non-Goals

- **Preserve frozen `#377` v1 contract:** `benchmarks/resources/v1.json` (SHA-256 `26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0`) is read strictly read-only. Active v1 scoring (`5/6 KiB` per signed patch) remains in force until `#387` and `#388` pass explicit review. The harness evaluates the recorded successor budgets (`5,120 / 6,144 B` per signed change-set envelope and `512 / 1,024 B` per small patch excluding shared envelope) alongside current v1 limits.
- **Preserve production signing & storage paths:** Production `ket-core`, `ket-crypto`, `ket-workspace`, `ket-daemon`, and `ket-server` write paths are untouched. The `#387`-aligned change-set encoder, RFC 9162 Merkle proof generator, and `KETL2` sealed binary archive live strictly inside `crates/ket-cli/src/bench/change_set/`.
- **Real cryptography only:** Every per-patch and change-set signature and cold verification executes real FIPS 204 `ML-DSA-87` (`ctx = "ket-cnsa-2.0"`) signing and verification through `ket-crypto` (`ActorKeyPair::sign_bytes` / `verify_bytes`, `sign_patch` / `verify_patch_signature`, `4,627 B` raw / `6,172 B` Base64).
- **Zero user data:** Default runs synthesize self-contained Rust fixtures inside disposable temp directories (`TMPDIR`). Opt-in dogfooding (`--dogfood-store <path>`) is never run by default and emits strictly numeric aggregates and coarse histograms.

## 2. `#387` (`ket-change-set-v1`, `d6848f3`) Alignment & Base64 vs Raw Storage Accounting

Every encoding constant in `crates/ket-cli/src/bench/change_set/spec.rs` (`EncodingAssumptions::spec_v1_aligned`) is aligned directly to `d6848f3:docs/change-sets/spec-v1.md` and checked deterministically on every run against `d6848f3:docs/change-sets/vectors/v1/vectors.json`:

| Field | Aligned `#387` `ket-change-set-v1` Value | Accounting Implication |
| --- | --- | --- |
| Signature algorithm | `ML-DSA-87` (`ctx = "ket-cnsa-2.0"`) | `4,627 B` raw vs `6,172 B` standard Base64 (`+1,545 B` / `+33.4%` inflation per signature before compaction) |
| Canonical wire / append-tail | `JCS-Ket-v1` JSONL (`LogEntryV2`, `schemaVersion: 2`, Base64 `signatureB64`) | A single `ChangeSetEnvelope` with 1 author signature is `~7.5–7.7 KiB` on the wire / uncompacted JSONL (`> 6,144 B` ceiling strictly because `signatureB64` alone is `6,172 B` + `~1.1 KiB` `ChangeSetHeader` + `132 B` `changeSetId` + `128 B` `signerPublicKeySha512`) |
| Compacted archive (`KETL2`, §8.2) | 64-entry zstd level-3 blocks (separate envelope & member streams) + raw decoded `4,627 B` signatures outside zstd + compressed `44 B/patch` patch-to-envelope index + `SHA-512` footer | Strips `1,545 B` Base64 inflation per signature and compresses `ChangeSetHeader` + `MemberPatchPayload`s, bringing single-author compacted envelopes into the `~5.1–5.5 KiB` (`<= 6,144 B` ceiling) band while small member patches stay well under `512 B` |
| Independent co-signature (§7.1) | `ket-change-set-cosign-v1:` `ML-DSA-87` (`cosignerId != author`, `pk_cosigner != pk_author`) | Adds a second incompressible `4,627 B` raw (`6,172 B` Base64) signature (`~15 KiB` Base64 JSONL, `~9.9 KiB` raw `KETL2`), measured separately in `review-correction` and modeled in the sensitivity table |
| Domain separation (§4.2) | `ket-cs-patch-v1:`, `ket-cs-leaf-v1:`, `ket-cs-node-v1:`, `ket-change-set-id-v1:`, `ket-change-set-v1:`, `ket-change-set-cosign-v1:`, `ket-log-entry-v2:` | Verified byte-for-byte against `singleton_basic` and `multi_patch_5_with_explicit_intra_dep_and_cosign` digests in `vectors.json` |
| Non-circular ID (§2.2) | `cs1_ \|\| hex_lower(SHA-512("ket-change-set-id-v1:" \|\| JCS(ChangeSetHeader)))` (`132 B`) | Independent of hedged `ML-DSA-87` signatures |
| Merkle commitment & proofs (§5.2) | RFC 9162 left-balanced `SHA-512` tree (`k = 2^floor(log2(N-1))`) | Both canonical JSON `MemberInclusionProof` wire bytes and compact binary (`8 + 65 * depth` B) proof bytes are reported |

Because `KETL2` separates compressed envelope metadata, raw signature streams, envelope block index, and framing from compressed `MemberPatchPayload`s and the compressed patch-to-envelope index, post-compaction byte accounting satisfies exact additivity:

`post_compact_change_set_bytes == cs_envelope_total_bytes + cs_member_total_bytes_excluding_envelope`

## 3. Measured vs Modeled Boundaries

Every JSON record and Markdown section is explicitly tagged:

- **`[MEASURED]` (`measurement_kind = "measured"`):**
  - Patch-count sweep (`k ∈ {1, 5, 10, 20, 100}`): pre-compaction Base64 JSONL bytes (`LogEntry` vs `LogEntryV2`), Base64 signature inflation (`1,545 B/sig`), `JCS(ChangeSetEnvelope)` / `JCS(ChangeSetHeader)` / `JCS(MemberPatchPayload)` sizes, post-compaction raw-signature `KETL1` vs `KETL2` bytes by component, Base64-to-raw envelope & total savings, generated RFC 9162 inclusion proofs (both canonical JSON and compact binary), network transfer wire bytes (full sync raw/zstd, incremental landing zstd, post-revert subset with canonical proofs zstd), real `ML-DSA-87` signing latency, compaction latency, cold verification + full replay latency, process RSS snapshot (`VmRSS`/`ps`) plus retained serialized bytes, and all correctness gates (`spec_v1_vectors_aligned_ok`, identical output, full historical replay, selective revert, multi-actor causal excision via `partition_for_excision_with_base`, post-compaction envelope preservation, and fail-closed tamper rejection).
  - Five separate agent workflows (`pure-mcp-batched`, `pure-mcp-fine-grained`, `filesystem-lens`, `mixed-agent-handoff`, `review-correction`) on real `KetWorkspaceServer` workspaces with real `rustc` verification, `ket gc --compact`, and `ket fsck`, reporting privacy-preserving numeric distributions.
  - Three execution modes (`standalone`, `foreground_mcp`, `service`) comparing identical 3-module verified Rust landings while separating `#402` verification evidence reuse (`fresh` vs `check -> land` via `checksExecuted`/`checksReused`) from `ML-DSA-87` signing savings.
- **`[MODELED]` (`measurement_kind = "modeled"`):**
  - Continuous break-even patch count `k* = E_envelope / (B_per_patch - B_member_excluding_envelope)` and break-even multi-patch landing shares at `k=2` and `k=5`.
  - `#387` encoding sensitivity table (Base64 retention, CBOR binary header/member, flat digest list, independent co-signature overhead).
  - Projected post-compaction savings on optional `--dogfood-store` histories (while the input distributions are directly counted from the read-only opt-in store).

## 4. Reproducible Commands

### Deterministic PR CI Tests (No Wall-Clock Thresholds)

```sh
python3 -B -m unittest discover -s benchmarks/resources
python3 -B -m unittest discover -s benchmarks/change-set-signing

CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-core --test lint_no_comments
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo build --locked -p ket-lang-rust
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-cli --test bench_change_set_signing
```

### Isolated Manual / Nightly Release Run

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
```

## 5. Known Limitations & Follow-Ups

1. **Single-run shared-host timing qualification:** The checked-in release run (`benchmarks/change-set-signing/results/`) uses a pinned release worker with no concurrent builds, but consists of a single run on a shared development host; latency figures are indicative only and must not be treated as a multi-run idle-host baseline before proposing any `#377` contract revision.
2. **Base64 uncompacted append-tail vs compacted `KETL2` budget scope:** Because `signatureB64` alone is `6,172 B`, uncompacted Base64 `LogEntryV2` envelopes always exceed `6,144 B` until compacted into raw-signature `KETL2`. Any future `#377` successor budget wording should explicitly state that the `5/6 KiB` envelope target/ceiling applies to compacted single-author raw-signature `KETL2` envelopes (with independent co-signatures accounted separately at `+4,627 B` raw each).
3. **Daemon-backed `service` mode scope (`#506` resolved in `#592`):** Earlier `#508` runs reported `unreported_by_transport` in `service` mode until [#506](https://github.com/salaryman-inc/ket/issues/506) (PR [#592](https://github.com/salaryman-inc/ket/pull/592)) forwarded `VerificationEvidenceSummary` across daemon-backed `ket land`. All three modes (`standalone`, `foreground_mcp`, and `service`) now report `checksExecuted`/`checksReused` directly (`reused`), while `service` mode still exercises the existing managed daemon rather than the proposed per-user runtime.
4. **Production write/read integration:** Production `log.klog`, `state.json`, `latest.prefix`, and remote sync do not write `ket-change-set-v1` / `KETL2` yet; rollout remains gated behind `#387`, `#389`–`#395`, `#401`, `#403`, and `#388` measurement sign-off.
5. **Live memory granularity:** In-process RSS snapshots (`VmRSS`/`ps`) capture allocator retention and harness state alongside retained structures; exact retained serialized bytes are reported separately.
6. **Opt-in dogfooding corpus:** No real user or developer repositories are included; opt-in dogfooding requires an explicit `--dogfood-store <path>` invocation.
