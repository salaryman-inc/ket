# Review & Rollout Checklist — Signed Change Sets (`ket-change-set-v1`)

This checklist governs both (1) **protocol specification review** for [#387](https://github.com/salaryman-inc/ket/issues/387) and (2) **Go/No-Go rollout gating** before enabling any new `ket-change-set-v1` writes in Ket.

> **Hard Rule:** Ket MUST continue writing the existing per-patch signed format (`ket-patch-v1:`) by default until **every** Go/No-Go gate in Section 2 is verified and signed off. Measurements and `#377` budget decisions belong exclusively to [#388](https://github.com/salaryman-inc/ket/issues/388).

---

## 1. Specification & Security Review Checklist (PR Review for #387)

Reviewers of `#387` should verify every item before approving the specification:

- [ ] **Mandatory ML-DSA-87 preserved:** All author signatures, co-signatures, proposal approvals, and format-activation records mandate FIPS 204 `ML-DSA-87` via `crates/ket-crypto` (`fips204::ml_dsa_87`) with context `b"ket-cnsa-2.0"`. Zero unsigned mode or fallback exists.
- [ ] **Single-author & anti-impersonation enforced:** Cross-author batching is forbidden (`m_i.author == header.author`, `m_i.principal == header.principal`); servers/daemons never hold client private keys or re-sign/re-batch on behalf of authors.
- [ ] **No current signing/storage behavior changed:** `#387` introduces zero production writes or behavioral changes to `crates/ket-crypto/src/`, `crates/ket-core/src/`, `crates/ket-workspace/src/`, or `benchmarks/resources/v1.json`.
- [ ] **All security-relevant fields bound & non-circular:** `MemberPatchPayload`, `patchDigestSha512`, `memberLeafSha512`, `membersRootSha512`, `ChangeSetHeader`, `changeSetId`, `authorSignature`, and `cosignatures` form a strict acyclic commitment DAG. `changeSetId` does not depend on hedged `authorSignature`.
- [ ] **Canonical encoding unambiguous:** `JCS-Ket-v1` rules (UTF-8, sorted keys, no whitespace, no floats, no duplicate keys, `deny_unknown_fields`, deterministic field omissions, lowercase hex, canonical Base64) produce identical bytes across Rust and independent Python validators.
- [ ] **Domain separation disjoint:** All 11 new domain-separation prefixes are unique and pairwise disjoint from every existing Ket v1 domain tag.
- [ ] **Three-way semantic separation clear:** Membership (provenance), initial atomic landing (`atomic_all` default; membership alone never authorizes subset application), and persistent invariants (`persistentInvariants` + semantic assumptions/witnesses) are cleanly separated. Shared membership and index order NEVER introduce causal edges.
- [ ] **Independent approvals fully specified:** Exact signed payloads and separation-of-duties rules (`approver != author` AND `pk_approver != pk_author`) are documented for change-set co-signatures (`ket-change-set-cosign-v1:`), proposal approvals (`ket-proposal-approve-v3:` over `ket-proposal-selection-v1:`), selective revert (new inverse change set), surgical excision (`ExcisionSyncRecord`), and external runner attestations (`ket.verifier/v1:`).
- [ ] **Lifecycle envelope preservation complete:** Verification, sync (full & partial), proposal revision, selective revert, surgical excision, compaction (`KETL2`), and confidential-sibling crypto-shredding all preserve unmodified original `ChangeSetEnvelope`s and never misrepresent surviving subsets as independently authorized by the original author.
- [ ] **Migration, downgrade protection & draft exclusions documented:** Zero-rewrite v1 coexistence, signed `FormatActivationRecord` monotonic ratchet (`PROTOCOL_DOWNGRADE_FORBIDDEN`), and explicit exclusions for uncommitted lenses, `PrivateLens` drafts (`ket-private-v1:`), `ket check` dry-runs, `.ket/recovery/blocked-landings.json`, and derived caches are specified.
- [ ] **Execution model (#401 & #403) bound as rollout prerequisites:** Pre-publication verification of all required checks, speculative candidate isolation, legacy tentative replay preservation, and local-acceptance vs. hosted-integration separation are explicitly mandated.
- [ ] **Threat model & interoperable vectors validated:** Every threat (`T-CS-01`..`T-CS-20`) maps to protocol controls and test vectors; both the Rust `fips204` ML-DSA-87 integration test suite and the independent Python stdlib validator pass deterministically.
- [ ] **#388 independence preserved:** No premature benchmark numbers or `#377` budget edits appear in `#387`; measured benefit in `#388` is a mandatory rollout gate.

---

## 2. Phased Go/No-Go Rollout Gates (Required Before Enabling New Writes)

```mermaid
flowchart LR
    G1["Gate 1: Spec & Vectors<br/>#387 (this spec)"]
    G2["Gate 2: Execution Model<br/>#401 & #403 (landed on main)"]
    G3["Gate 3: Measured Benefit<br/>#388 (parallel measurements & #377 budget review)"]
    G4["Gate 4: Core Crypto & Storage<br/>#389 & #390 (signing, proofs, KETL2 compaction, checkout)"]
    G5["Gate 5: Land, Revert & Excision<br/>#391, #392, #393 (unified land, selective revert, excision)"]
    G6["Gate 6: Proposals & Partial Sync<br/>#394 & #395 (proposals, KetKeep partial sync)"]
    GO["Enable ket-change-set-v1 Writes<br/>(via signed FormatActivationRecord)"]

    G1 --> G4
    G2 --> G4
    G3 --> GO
    G4 --> G5
    G5 --> G6
    G6 --> GO
```

### Gate 1 — Specification, Threat Model & Interoperable Vectors (`#387`)
- [ ] `docs/change-sets/spec-v1.md`, `threat-model.md`, and `rollout-checklist.md` reviewed and merged.
- [ ] `docs/change-sets/vectors/v1/vectors.json` passes both `crates/ket-crypto/tests/change_set_v1_vectors.rs` (real `fips204` ML-DSA-87) and `docs/change-sets/vectors/v1/test_vectors.py` (independent Python validator).

### Gate 2 — Execution Model Prerequisites (`#401` & `#403`)
- [ ] **`#401` verified on `main`:** `ket check` is the sole dry-run command and shares candidate preparation, reconciliation, conflict detection, policy preflight, and required checks with `ket land` across CLI and MCP (signing/publishing exclusive to `land`).
- [ ] **`#403` verified on `main`:** Every required check (typecheck, witnesses, suites, raw `probes`, structured `behavioralProbes`) runs in an isolated scratch workspace and passes BEFORE local publication advances the authoritative Frontier across standalone, foreground MCP, and daemon service modes; commit-time revalidation checks candidate + live authority under `.ket/lock`; speculative candidates remain invisible to concurrent readers; legacy `FinalityState::Tentative` replay/resolution works safely on upgrade; local acceptance (`SelfAttested`) remains strictly separate from hosted integration (`RunnerAttested` + independent review).

### Gate 3 — Measured Storage & Performance Benefit (`#388` & `#377`)
- [ ] **`#388` measurement report completed:** Privacy-preserving distributions of operations/patch, patches/landing, bytes, signing & verification latency recorded across pure MCP, filesystem lenses, mixed-agent handoffs, and review corrections (distinguishing synthetic fixtures from opt-in dogfooding across 1, 5, 10, 20, and 100 patch cases).
- [ ] **Net storage benefit demonstrated:** Identical retained histories compared end-to-end against current per-patch `ket-patch-v1:` signing (accounting for envelopes, indexes, generated proofs, network transfer, live memory, compaction, cold verification, singleton overhead, and break-even distribution) confirm real net savings across target workloads without regressing latency or memory ceilings.
- [ ] **Explicit `#377` budget review:** Proposed `5/6 KiB` signed envelope target/ceiling and `512 B / 1 KiB` small-patch payload target/ceiling evaluated in `#388` and explicitly approved before activating `change_set_accounting` in `benchmarks/resources/v1.json`.

### Gate 4 — Client Crypto, Persistence, Compaction & Historical Checkout (`#389`, `#390`)
- [ ] Client-side ML-DSA-87 change-set signing, full verification, and on-demand Merkle inclusion proof generation/verification implemented (`#389`) with zero private keys on daemon/server.
- [ ] Crash-consistent atomic persistence across log, objects, frontier, indexes, and finality implemented (`#390`) with interrupted-write recovery, duplicate-submission idempotency, and zero partial-group exposure.
- [ ] Sealed `KETL2` compaction (`ket gc --compact`) preserves original `ChangeSetEnvelope`s losslessly (raw ML-DSA-87 signatures outside zstd) and supports crypto-shredded confidential sibling tombstones.
- [ ] **Verified historical checkout:** Checking out every retained frontier (`F0..Fn`) across mixed v1+v2 history — both before and after compaction — reproduces bit-for-bit identical source files and Merkle roots and passes strict offline `ket fsck`.

### Gate 5 — Unified Landing, Selective Revert & Surgical Excision (`#391`, `#392`, `#393`)
- [ ] Unified MCP & filesystem lens landing emits one authenticated change set per publication routed through `#401`/`#403` (`#391`), while keeping unpublished edits/checks/private lenses excluded.
- [ ] **Selective revert verified (`#392`):** Reverting selected patch IDs or a whole change set publishes a new signed inverse change set, leaves independent siblings active, preserves original envelopes pre- and post-compaction, and blocks incompatible partial removals when persistent invariants or checks fail.
- [ ] **Surgical excision verified (`#393`):** Excising an actor, goal, or selected patch IDs propagates taint strictly along causal `Depends` edges (never via shared membership or index order), preserves unmodified original envelopes for surviving clean siblings, never misrepresents surviving subsets as independently authorized by the original author, and converges deterministically across sync and compaction.

### Gate 6 — Proposals, Partial Sync, Migration & Formal Verification (`#394`, `#395`, `#503`)
- [ ] Multi-actor proposals reference immutable change sets without signature consolidation; proposal revisions and approvals (`ket-proposal-approve-v3:`) bind exact selections and invalidate stale approvals (`#394`).
- [ ] Partial change-set sync verifies Merkle inclusion proofs offline, enforces read ACLs and header privacy hygiene, distinguishes membership from permission to apply, and rejects tampered/missing evidence (`#395`).
- [ ] Migration & monotonic downgrade protection (`FormatActivationRecord`, `PROTOCOL_DOWNGRADE_FORBIDDEN`) tested across mixed histories, `ket backup`/`restore`, `ket fsck`, native sync, and `ket-server`.
- [x] Lean 4 formal model (`spec/KetSpec/ChangeSet.lean`) and cross-client/docs-only CI vector checks completed ([#503](https://github.com/salaryman-inc/ket/issues/503)) with zero `sorry` placeholders.

---

## 3. Rollout Activation Sequence (Once All Gates Are Green)

1. **Phase 0 (Current — Spec & Vectors Only):** Protocol v1 frozen for `#388`–`#395` work; zero change-set writes emitted.
2. **Phase 1 (Read/Verify Shadow Support):** Clients, `ket fsck`, and `ket-server` accept and verify `ket-change-set-v1` fixtures/replicas while default writes stay on `ket-patch-v1:`.
3. **Phase 2 (Opt-In Repository Activation):** Repositories explicitly opt in via a signed `FormatActivationRecord` (`minWriteProtocolVersion = 2`) once Gates 1–6 pass; monotonic downgrade protection activates immediately at `activationLogIndex`.
4. **Phase 3 (Default for New Repositories):** After dogfooding validates storage/latency targets and operational recovery under `#388`, newly initialized repositories default to `ket-change-set-v1` while existing v1 repositories retain zero-rewrite historical compatibility and explicit opt-in upgrade.
