# Signed Change Sets (`ket-change-set-v1`)

> **Status:** Draft specification & interoperable test suite for [#387](https://github.com/salaryman-inc/ket/issues/387).
> **Write status:** **Disabled.** Ket MUST retain the existing per-patch signed format (`ket-patch-v1:`) for all writes until every rollout gate in [rollout-checklist.md](rollout-checklist.md) — including measured net benefit in [#388](https://github.com/salaryman-inc/ket/issues/388), selective revert ([#392](https://github.com/salaryman-inc/ket/issues/392)), surgical excision ([#393](https://github.com/salaryman-inc/ket/issues/393)), and verified historical checkout ([#390](https://github.com/salaryman-inc/ket/issues/390)) — passes.

## Overview

Ket requires post-quantum cryptographic authentication (`ML-DSA-87`, NIST FIPS 204, context `ket-cnsa-2.0`) on every accepted patch. Under the current v1 format (`ket-patch-v1:`), each individual `CausalPatch` carries its own 4,627-byte raw ML-DSA-87 signature. Multi-file landings (such as human lens landings that emit one causal patch per modified module to preserve commutativity and per-patch excision) multiply that signature cost by the number of modified modules ([#346](https://github.com/salaryman-inc/ket/issues/346)).

`ket-change-set-v1` defines a versioned protocol in which **every newly accepted patch belongs to exactly one authenticated single-author change set** — including singleton submissions (`memberCount = 1`) — while keeping every member patch **independently addressable, independently causally tracked, selectively revertible, and surgically excisable**:

- **Mandatory ML-DSA-87:** One author ML-DSA-87 signature over a canonical, domain-separated change-set header committing to an ordered RFC 9162 left-balanced SHA-512 Merkle tree of member patch digests. No unsigned mode, no cross-author batching, no server impersonation.
- **Non-circular identities:** Member patch digests, Merkle leaves, Merkle root, and `changeSetId` form a strict acyclic commitment DAG derived prior to signing.
- **Three distinct concepts:** Cryptographic **membership**, default **initial atomic landing** (`atomic_all`), and **persistent invariants** are strictly separated. Shared membership or serialization order MUST NEVER introduce a causal edge, and membership alone NEVER authorizes applying a subset.
- **Envelope preservation:** Verification, sync, proposal revision, selective revert, surgical excision, and compaction (`KETL2`) preserve original immutable `ChangeSetEnvelope`s. Partial views and post-excision / post-shredding histories verify surviving members via `O(log N)` Merkle inclusion proofs.
- **Execution-model prerequisites:** Requires [#401](https://github.com/salaryman-inc/ket/issues/401) (`ket check` as sole dry-run sharing candidate preparation and verification with `ket land`) and [#403](https://github.com/salaryman-inc/ket/issues/403) (verified local landing before advancing the authoritative frontier, isolated speculative candidates, legacy tentative replay preservation, and strict separation between local acceptance and hosted integration).
- **Measurements & budgets deferred to #388:** This specification does not record benchmark outcomes or modify the frozen `#377` v1 budget contract ([`benchmarks/resources/v1.json`](../../benchmarks/resources/v1.json)). Measured storage/latency benefit and budget activation belong exclusively to [#388](https://github.com/salaryman-inc/ket/issues/388).

## Documents & Artifacts

| Path | Contents |
| --- | --- |
| [spec-v1.md](spec-v1.md) | Normative `ket-change-set-v1` protocol specification (canonical encoding, domain separation, non-circular identities, Merkle commitments, independent approvals, lifecycle, #401/#403 execution model, migration/downgrade protection, draft exclusions, error registry). |
| [threat-model.md](threat-model.md) | Adversary model, trust boundaries, 20 concrete threat scenarios (`T-CS-01`..`T-CS-20`), unavoidable partial-sync disclosure analysis, and cryptographic assumptions. |
| [rollout-checklist.md](rollout-checklist.md) | Security/spec review checklist, Go/No-Go rollout gates, dependency graph across #387–#395, #377, #401, and #403. |
| [vectors/v1/schema.json](vectors/v1/schema.json) | Machine-readable JSON Schema (Draft 2020-12) for the `ket-change-set-v1` vector bundle and wire structures. |
| [vectors/v1/vectors.json](vectors/v1/vectors.json) | Interoperable machine-readable test vectors with deterministic FIPS 204 ML-DSA-87 keys/signatures, 6 positive lifecycle scenarios, 21 negative fail-closed rejection cases, and a non-causality excision invariance fixture. |
| [vectors/v1/test_vectors.py](vectors/v1/test_vectors.py) | Independent zero-dependency Python 3 reference validator verifying canonical JCS encoding, SHA-512 digests, RFC 9162 Merkle trees/proofs, non-circular IDs, downgrade checks, and structural ML-DSA-87 constraints (run in CI `workflow-security`, including docs-only PRs). |
| [`crates/ket-crypto/tests/change_set_v1_vectors.rs`](../../crates/ket-crypto/tests/change_set_v1_vectors.rs) | Deterministic Rust integration test validating `vectors.json` against the real `fips204` ML-DSA-87 library (`ActorKeyPair::verify_bytes` + deterministic seed reproduction), domain-tag disjointness, and `ket_crypto::partition_for_excision` non-causality. |
| [`sdk/typescript/change-set.ts`](../../sdk/typescript/change-set.ts) & [`sdk/typescript/change-set.vectors.test.mjs`](../../sdk/typescript/change-set.vectors.test.mjs) | TypeScript SDK (`@ket/agent`) client verifier and three-way wire-parity test suite validating `vectors.json` (positive, `FormatActivationRecord`, all negative error codes, and excision non-causality) with Node.js native FIPS 204 `ML-DSA-87` and `SHA-512`. |
| [`spec/KetSpec/ChangeSet.lean`](../../spec/KetSpec/ChangeSet.lean) & [`crates/ket-crypto/tests/change_set_lean_oracle.rs`](../../crates/ket-crypto/tests/change_set_lean_oracle.rs) | Machine-checked Lean 4 formal specification (zero `sorry` placeholders) proving membership/serialization-order non-causality, atomic landing vs. explicit subset authorization, surgical excision (`M / T / C`) envelope preservation, and monotonic format activation/downgrade rejection, differentially checked against Rust via `spec-oracle` (`#503`). |
| [`AGENTS-MCP.md`](../../AGENTS-MCP.md), [`README.md`](../../README.md), [`sdk/typescript/index.ts`](../../sdk/typescript/index.ts) | CLI, MCP, and TypeScript SDK documentation and types for unified signed change-set landing (`#391`), keeping default writes gated on `ket-patch-v1:` until all rollout gates pass. |

## Running the Independent Validation Suites

```sh
# 1. Rust validation suite (full FIPS 204 ML-DSA-87 cryptographic verification + excision non-causality)
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-crypto --test change_set_v1_vectors

# 2. Independent pure-Python validator (zero external dependencies; runs in workflow-security even on docs-only PRs)
python3 -B -m unittest discover -s docs/change-sets/vectors/v1 -v

# 3. TypeScript SDK client validator (Node.js native FIPS 204 ML-DSA-87 + SHA-512)
(cd sdk/typescript && npm ci --ignore-scripts && npm test)

# 4. Lean 4 formal proofs & Rust differential oracle (#503)
(cd spec && lake build)
KET_REQUIRE_LEAN_ORACLE=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 TMPDIR=/var/tmp \
  cargo test --locked -p ket-crypto --test change_set_lean_oracle && \
  cargo test --locked -p ket-workspace --test change_set_verification matches_lean4_oracle_on_format_activation_ratchet
```
