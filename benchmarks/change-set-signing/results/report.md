# Change-Set Signing Savings & History Budget Evaluation (#388)

- **Issue:** `salaryman-inc/ket#388`
- **Frozen `#377` v1 contract:** `benchmarks/resources/v1.json` (`sha256:26147f8cb07c66d5...`, untouched)
- **Active v1 budget (retained until reviewed):** `5,120 B` target / `6,144 B` ceiling per signed patch
- **Evaluated `#377` successor budgets:** `5,120 B` target / `6,144 B` ceiling per signed envelope; `512 B` target / `1,024 B` ceiling per small patch excluding shared envelope
- **All correctness gates passed:** `True`
- **Successor ceiling exceeded:** `False`

## Environment

- `build profile` = `release`
- `cpus` = `16`
- `debug assertions` = `false`
- `git` = `git version 2.53.0`
- `ket` = `0.2.0`
- `ket_bin_sha256` = `c96ff5185cf08c547811a86a33365d01d0eed606e64dc06faa25b481b55f2c33`
- `pinned rust worker sha512` = `e6bba74a167e7877ad966b2dcf8db452b27471b0bcf238ec63df8bd78c43c8dd785ea61c1114db819991334bf7af72bb2cbcce4c644f8f110e54edc5ed80523c`
- `platform` = `linux-x86_64`
- `runner_host_os` = `Linux-7.0.0-56-generic-x86_64-with-glibc2.43`
- `rustc` = `rustc 1.101.0 (4fe83d837 2026-12-22)`

## `#387` (`ket-change-set-v1`, commit `d6848f3`) Encoding Alignment

> `aligned-with-387-spec-v1-d6848f3` — Aligned to #387 ket-change-set-v1 (d6848f3): JCS-Ket-v1 canonical JSON, RFC 9162 left-balanced SHA-512 Merkle tree, cs1_<128-hex> IDs, exact domain tags, and explicit Base64 wire/JSONL vs raw-signature KETL2 compacted storage accounting.

| Parameter | Value |
| --- | --- |
| Protocol & commit | `ket-change-set-v1` v`1` (`d6848f3`: `docs/change-sets/spec-v1.md`, `docs/change-sets/vectors/v1/vectors.json`) |
| Signature algorithm | `ML-DSA-87` (`ctx=ket-cnsa-2.0`, `4627 B` raw / `6172 B` Base64, `+1545 B` Base64 inflation) |
| Hash & Merkle rule | `SHA-512` (`64 B` raw / `128 B` hex); `RFC 9162 left-balanced split (k = largest power of 2 < N)` |
| Domain tags | `ket-cs-patch-v1:`, `ket-cs-leaf-v1:`, `ket-cs-node-v1:`, `ket-change-set-id-v1:`, `ket-change-set-v1:`, `ket-change-set-cosign-v1:`, `ket-log-entry-v2:` |
| Wire (Base64) vs compacted (raw) | `JCS-Ket-v1 JSONL with Base64 signatureB64 (6,172 B/sig)` vs `KETL1`/`KETL2` (zstd level `3`, `64` entries/block, raw sigs outside zstd=`True`) |
| Non-circular ID rule | `cs1_ || hex_lower(SHA-512(ket-change-set-id-v1: || JCS(ChangeSetHeader)))` |
| Bound header fields | `applicationConstraints, author, authorizationContext, baseFrontier, goalId, intent, memberCount, membersRootSha512, metadata, parents, principal, protocolVersion, repository` |
| Default constraints | `landingMode=atomic_all`, `orderSemantics=serialization_only_non_causal`, `persistentGrouping=none`, `subsetApplication=requires_explicit_authorization` |

## [MEASURED] Patch-Count Sweep (`k = 1, 5, 10, 20, 100`, Representative Fixtures)

| `k` | Per-patch KETL1 (B/change) | Change-set KETL2 (B/change) | Savings (%) | Base64 JCS env (B/CS) | Raw KETL2 env (B/CS) | Base64->Raw env savings (B) | KETL2 env budget | Member excl. env (B/patch) | Small-patch budget | Proof compact / JSON (1 / all B) | Full sync zstd PP vs CS (B) | Sign PP vs CS (µs/change) | Cold verify PP vs CS (µs) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- | --- | --- | --- | --- |
| 1 | 4694.2 | 4960.1 | -5.66% | 7532.0 | 4882.7 | 2649.3 | within budget | 77.4 | within budget | 8/8 B (JSON 199/199 B) | 48018 vs 50785 | 586.3 vs 536.7 | 2219.9 vs 2465.4 |
| 5 | 23237.7 | 5140.7 | 77.88% | 7532.8 | 4884.6 | 2648.2 | within budget | 51.2 | within budget | 203/885 B (JSON 681/3078 B) | 238152 vs 51236 | 2890.4 vs 518.4 | 10984.9 vs 2909.7 |
| 10 | 46457.9 | 5339.1 | 88.51% | 7534.9 | 4884.0 | 2650.9 | within budget | 45.5 | within budget | 268/2420 B (JSON 843/7771 B) | 475493 vs 51541 | 5681.9 vs 543.3 | 21786.1 vs 3484.6 |
| 20 | 92931.4 | 5773.5 | 93.79% | 7535.4 | 4884.8 | 2650.6 | within budget | 44.4 | within budget | 333/6140 B (JSON 1004/18772 B) | 950491 vs 52638 | 10684.2 vs 636.4 | 43638.2 vs 4567.7 |
| 100 | 464408.1 | 9164.4 | 98.03% | 7537.8 | 4884.5 | 2653.3 | within budget | 42.8 | within budget | 463/45520 B (JSON 1327/130632 B) | 4755779 vs 57928 | 52869.1 vs 722.3 | 222901.7 vs 13261.5 |

### [MEASURED] Base64 JSONL vs Raw `KETL1`/`KETL2` Storage, Indexes, Compaction & Live Memory

| `k` | Pre-compact Base64 JSONL PP vs CS (B) | Base64 sig inflation PP vs CS (B) | Post-compact KETL1 vs KETL2 (B) | CS env / patch index (B) | Subset sync w/ proofs zstd (B) | Compact PP vs CS (µs) | Retained serialized PP vs CS (B) | Process RSS (B) |
| ---: | --- | --- | --- | --- | ---: | --- | --- | ---: |
| 1 | 68482 vs 82472 | 15450 vs 15450 | 46942 vs 49601 | 184 / 366 | 0 | 161.1 vs 238.7 | 68482 vs 82472 | 25714688 |
| 5 | 342490 vs 97568 | 77250 vs 15450 | 232377 vs 51407 | 184 / 1777 | 7089 | 566.4 vs 389.8 | 342490 vs 97568 | 25718784 |
| 10 | 685100 vs 116549 | 154500 vs 15450 | 464579 vs 53391 | 184 / 3433 | 8444 | 929.8 vs 399.4 | 685100 vs 116549 | 26988544 |
| 20 | 1370510 vs 154564 | 309000 vs 15450 | 929314 vs 57735 | 184 / 6823 | 11138 | 1933.1 vs 646.4 | 1370510 vs 154564 | 31707136 |
| 100 | 6854790 vs 459668 | 1545000 vs 15450 | 4644081 vs 91644 | 184 / 35019 | 32551 | 13514.5 vs 2802.1 | 6854790 vs 459668 | 64507904 |

## [MEASURED + MODELED] Singleton Overhead & Break-Even Distribution

- **[MEASURED] Singleton (`k=1`) post-compaction bytes:** per-patch `4694 B` vs change-set `4960 B` (`+266 B`, `+5.67%`)
- **[MEASURED] Singleton (`k=1`) latency delta:** signing `-49.5 µs`, cold verify `+24.6 µs`
- **[MEASURED] Lowest tested `k` with net storage savings:** `5`
- **[MODELED] Break-even formula (`k* = E_envelope / (B_per_patch - B_member_excluding_envelope)`):** `k* = 1.062` patches/landing
- **[MODELED] Workload break-even multi-patch share:** `5.80%` when multi-patch landings average `k=2`; `1.45%` when multi-patch landings average `k=5`

## [MEASURED] Agent Workflows (Privacy-Preserving Distributions, Representative Fixtures)

| Workflow | Path category | Landings | Patches | Ops/patch (p50/mean) | Patches/landing (p50/mean) | PP vs CS (B/logical change) | Savings (%) | Envelope (B/CS) | Member excl. env (B/patch) | Verify PP vs CS (µs) |
| --- | --- | ---: | ---: | --- | --- | --- | ---: | ---: | ---: | --- |
| `pure-mcp-batched` | `mcp_changes_batch` | 5 | 5 | 5.0 / 5.00 | 1.0 / 1.00 | 4905.8 vs 5147.0 | -4.92% | 4993.8 | 153.2 | 1223.0 vs 1398.7 |
| `pure-mcp-fine-grained` | `mcp_fine_grained` | 5 | 25 | 1.0 / 1.00 | 5.0 / 5.00 | 23778.2 vs 5374.0 | 77.40% | 4999.0 | 75.0 | 5661.6 vs 1657.8 |
| `filesystem-lens` | `filesystem_lens` | 5 | 13 | 1.0 / 1.00 | 3.0 / 2.60 | 12472.2 vs 5261.8 | 57.81% | 5001.8 | 100.0 | 2931.2 vs 1456.6 |
| `mixed-agent-handoff` | `mixed_handoff` | 10 | 20 | 1.0 / 1.25 | 1.0 / 2.00 | 9547.3 vs 5088.5 | 46.70% | 4911.4 | 88.5 | 4580.9 vs 2763.3 |
| `review-correction` | `review_correction` | 10 | 25 | 1.0 / 1.00 | 1.0 / 2.50 | 11909.2 vs 9750.6 | 18.13% | 9546.0 | 81.8 | 5648.5 vs 5076.1 |

## [MEASURED] Execution Modes & Independent `#402` Evidence Reuse Isolation

- **Cross-mode projected source parity:** `True`

| Mode | Patches emitted | Fresh land (ms) | Check (ms) | Land after check (ms) | `#402` evidence status | Fresh minus checked land (ms) | Signing PP vs CS (µs) | Signing delta (µs) | Storage delta (B) |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- | ---: | ---: |
| `standalone` | 3 | 206.83 | 172.27 | 119.80 | `reused` | +87.03 | 1217.7 vs 656.9 | +560.9 | +8734 |
| `foreground_mcp` | 1 | 98.59 | 100.73 | 11.77 | `reused` | +86.82 | 299.8 vs 387.4 | -87.7 | -627 |
| `service` | 3 | 214.55 | 172.45 | 123.72 | `unreported_by_transport` | +90.84 | 1027.6 vs 823.0 | +204.6 | +8743 |

## [MEASURED] Correctness, `#387` Vector Parity, Selective Revert & Actor Excision Gates

| `k` | `#387` vectors | Identical output | Full historical verify | Selective revert | Envelope preserved (revert) | Actor excision | Envelope preserved (excision) | Tamper fail-closed |
| ---: | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `True` | `True` | `True` | `True` | `True` | `True` | `True` | `True` |
| 5 | `True` | `True` | `True` | `True` | `True` | `True` | `True` | `True` |
| 10 | `True` | `True` | `True` | `True` | `True` | `True` | `True` | `True` |
| 20 | `True` | `True` | `True` | `True` | `True` | `True` | `True` | `True` |
| 100 | `True` | `True` | `True` | `True` | `True` | `True` | `True` | `True` |

## [MODELED] `#387` Encoding Reconciliation Sensitivity

| Scenario (`modeled`) | Delta env (B) | Delta member (B/patch) | Singleton overhead (B) | Envelope @ k=10 (B) | Member @ k=10 (B/patch) | Savings @ k=5 (%) | Savings @ k=10 (%) | Break-even `k*` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| #387 spec-v1 KETL2 raw-sig baseline (JCS+zstd, RFC 9162 SHA-512 Merkle) | +0 | +0 | +266 | 4884 | 46 | 77.98% | 88.50% | 1.062 |
| Uncompacted Base64 JSONL signature retention (+1,545 B/sig) | +1545 | +0 | +1811 | 6429 | 46 | 71.33% | 85.17% | 1.398 |
| Binary CBOR header+member codec (-128 B envelope, -48 B/member) | -128 | -48 | +90 | 4756 | 1 | 79.50% | 89.74% | 1.024 |
| Flat SHA-512 member digest list in header (+64 B/member) | +0 | +64 | +330 | 4884 | 110 | 76.61% | 87.12% | 1.077 |
| Independent ML-DSA-87 co-signature in KETL2 (+4,627 B raw + ~180 B payload) | +4807 | +0 | +5073 | 9691 | 46 | 57.29% | 78.15% | 2.107 |

## Coverage, Gaps & Limitations

- **`#387` alignment:** Measurements implement `#387` `ket-change-set-v1` (`d6848f3:docs/change-sets/spec-v1.md`) and verify byte-for-byte digest/Merkle alignment against `vectors.json`; Base64 wire/JSONL envelopes (`~7.7 KiB`) exceed the 6 KiB ceiling until `KETL2` compaction strips Base64 inflation (`1,545 B/sig`) and stores raw 4,627 B signatures outside zstd.
- **Production paths unchanged:** Production `ket land`, `ket_edit`, `log.klog`, and frozen `benchmarks/resources/v1.json` are untouched.
- **Latency qualification:** Follow `#377` rules — only idle-host, release-pinned runs with sufficient samples should be cited for latency decisions; debug or shared-host timings are observational only.
- **Live memory scope:** Process RSS snapshots include allocator retention and harness state; exact serialized retained bytes are reported separately.
