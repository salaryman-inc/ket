# Threat Model — Signed Change Sets (`ket-change-set-v1`)

This document accompanies [spec-v1.md](spec-v1.md) and tracks security threats, trust boundaries, protocol mitigations, unavoidable disclosures, and test-vector coverage for `salaryman-inc/ket#387`.

---

## 1. Security Objectives & Assets

### Protected Assets

1. **Patch Authorship & Integrity:** Every accepted `CausalPatch` (singleton or multi-patch) is cryptographically attributable to a single enrolled/certified actor's FIPS 204 `ML-DSA-87` key and cannot be altered, reordered, duplicated, or forged.
2. **Atomic Initial Landing Integrity:** A multi-patch change set prepared and signed by an author lands as an indivisible unit (`atomic_all`) or not at all; no intermediary may silently cherry-pick or omit members.
3. **Causal Independence & Surgical Recoverability:** Shared change-set membership and serialization order MUST NEVER inject false causal dependencies that break algebraic commutativity, selective revert (`#392`), or surgical excision (`#393`).
4. **Separation of Duties & Policy Enforcement:** Capability gates (`allowedNodes`, `EffectNet`, `EffectDb`, `EffectFs`, `protectedWitnesses`, `requireApproval`, `canApproveTracks`, `canExciseActors`) hold across every individual member and aggregate change set, with independent approvers distinct by both actor ID and public key.
5. **Historical Provenance & Non-Repudiation:** Original `ChangeSetEnvelope`s survive verification, sync, proposal revision, selective revert, surgical excision, compaction (`KETL2`), and crypto-shredding of confidential siblings without misrepresenting surviving subsets as independently authorized by the original author.
6. **Confidentiality & Private Draft Isolation:** Scoped read ACLs, confidential nodes (`BodyOnly` / `OpaqueScope` / `Secret`), and unpublished drafts (`PrivateLens` / dirty lenses / blocked landings) do not leak across trust boundaries.
7. **Upgrade & Downgrade Safety:** Repositories activated on `ket-change-set-v1` cannot be silently downgraded to v1 per-patch writes or unsigned history.

---

## 2. Trust Boundaries & Adversary Classes

| Adversary | Capabilities | Out-of-Scope / Assumptions |
| --- | --- | --- |
| **A1 — Compromised or Malicious Agent / Author** | Holds its own valid `ML-DSA-87` signing key or attenuated `ShortLivedCert`. Can craft arbitrary JSON payloads, attempt capability smuggling across sibling patches, submit circular/malformed DAGs, register alias actor IDs if misconfigured, or attempt self-approval. | Cannot forge another actor's `ML-DSA-87` signature or find `SHA-512` collisions/second preimages. |
| **A2 — Compromised `ket-server`, Local Daemon, Proxy, or Sync Relay** | Sees all public network/IPC traffic, stores public keys and envelopes, can drop/reorder/replay messages, attempt subset-stripping, attempt cross-author re-batching, attempt protocol downgrade, or attempt to re-sign/impersonate an author. | Does **not** possess any client's `ML-DSA-87` private key (zero-trust client-side signing). |
| **A3 — Colluding or Malicious Reviewer / Approver** | Holds an independent `ML-DSA-87` key with narrow approval capabilities (e.g., `canApproveTracks: ["staging"]`). May attempt to widen a subset approval, reuse a prior approval across a revised proposal or different Track/repository, or approve out-of-scope effects. | Cannot forge the author's signature or escalate beyond enrolled policy/CRL. |
| **A4 — Compromised Disk / Cache / Backup Intermediary** | Can tamper with `.ket/log.jsonl`, `.ket/log.klog`, `.ket/cache/`, `.ket/state.json`, or backup archives at rest. | Offline verifiers hold a pinned trust root / key registry (and optional out-of-band `LogTipAttestation`). |
| **A5 — Post-Compromise Forensic / Restricted-Read Adversary** | Authorized to read a subset of public modules (`allowedReadModules`) during partial sync (`#395`), or attempts to force over-excision / taint evasion / provenance falsification after an actor compromise (`#393`). | Enforced by server-side ACL filtering, Merkle sibling hashing, and `ExcisionSyncRecord` authorization. |

---

## 3. Concrete Threat Analysis & Protocol Mitigations

Every threat below maps directly to normative rules in [spec-v1.md](spec-v1.md) and deterministic test coverage in [vectors/v1/vectors.json](vectors/v1/vectors.json).

| ID | Threat / Attack Vector | Adversary | Violated Invariant | Protocol Mitigation (`ket-change-set-v1`) | Verification / Test Vector |
| --- | --- | --- | --- | --- | --- |
| `T-CS-01` | **Unsigned / Stripped-Signature Submission** — Submitting an envelope with an empty, missing, or non-ML-DSA-87 signature (or requesting an unsigned mode). | A1, A2 | Mandatory ML-DSA-87 | `authorSignature` is mandatory (`algorithm == "ML-DSA-87"`, `mlDsaContext == "ket-cnsa-2.0"`, 4,627-byte canonical Base64). Zero unsigned fallback exists. | `reject_unsigned_envelope` |
| `T-CS-02` | **Cross-Author Batching / Server Re-Batching** — Daemon or server packs patches from Alice and Carol into one envelope signed by Alice (or re-batches on their behalf). | A1, A2 | Single-author envelope, no server impersonation | Every member `m_i.author` MUST equal `header.author` and `m_i.principal == header.principal`. Multi-author work is referenced only at the Proposal/Track layer. | `reject_cross_author_batch`, `reject_principal_mismatch` |
| `T-CS-03` | **Subset-Stripping on Initial Atomic Landing** — Relay or daemon silently drops a failing/unwanted member (e.g., a witness or security check patch) and lands the remaining `N-1` members under the original signature. | A2 | Atomic landing (`atomic_all`), subset requires explicit authorization | `header.memberCount` and `header.membersRootSha512` bind all `N` ordered members. Initial landing verifies `members.len() == header.memberCount` and `landingMode == "atomic_all"`; omitting any member fails closed. | `reject_subset_without_authorization` |
| `T-CS-04` | **Member Reordering or Slot Substitution** — Relay swaps `m_0` and `m_1` or replaces `m_1` with another patch. | A2 | Ordered membership commitment | Leaf hash `L_i` binds `u32_be(i) \|\| patchId \|\| patchDigestSha512`. Swapping or substituting any member changes `L_i` and `membersRootSha512`. | `reject_reordered_members`, `reject_tampered_member_body` |
| `T-CS-05` | **Merkle Odd-Leaf Duplication / Second-Preimage Attack (CVE-2012-2459 class)** — Exploiting odd-count leaf duplication or confusing internal nodes with leaf nodes to forge a second member list with the same root. | A1, A2 | Merkle commitment soundness | Strict domain separation (`ket-cs-leaf-v1:` vs `ket-cs-node-v1:`), RFC 9162 left-balanced split tree (zero leaf duplication), fixed `u32_be` framing, and `memberCount` bound inside signed `ChangeSetHeader`. | `multi_patch_independent_3`, `multi_patch_5_with_explicit_intra_dep_and_cosign`, `reject_invalid_merkle_proof_side` |
| `T-CS-06` | **Circular ID / Signature-Malleability Drift** — Deriving `changeSetId` from `authorSignature` (hedged ML-DSA-87) or embedding `changeSetId` inside `MemberPatchPayload`. | A1, A2 | Non-circular stable identities | Strict acyclic DAG: `MemberPatchPayload` -> `patchDigestSha512` -> `L_i` -> `membersRootSha512` -> `ChangeSetHeader` -> `changeSetId` (independent of `authorSignature`). Recomputed and asserted on every verification. | `singleton_basic`, `reject_change_set_id_mismatch` |
| `T-CS-07` | **Duplicate `patchId` Injection** — Putting two members with identical `patchId` into one change set to confuse DAG lookup, revert, or excision. | A1 | Unique stable patch identity | Verifiers enforce pairwise distinct `patchId` across `0..memberCount-1` and uniqueness across repository audit history. | `reject_duplicate_patch_id` |
| `T-CS-08` | **Intra-Change-Set Parent Cycle** — `m_0.parents` references `m_1.patchId` (or self) to create a cycle in the Patch DAG. | A1 | DAG acyclicity | Any explicit intra-set parent `m_i.patchId ∈ m_j.parents` MUST satisfy `i < j`. Self-parents, backward edges, and `header.parents` referencing members are rejected. | `reject_circular_intra_parent` |
| `T-CS-09` | **Empty Change Set Injection** — Submitting `memberCount == 0` to pollute audit log or bypass invariants. | A1, A2 | Non-empty membership (`N >= 1`) | `memberCount` MUST satisfy `1 <= memberCount <= 1024`; `0` fails closed immediately. | `reject_empty_change_set` |
| `T-CS-10` | **Cross-Protocol / Domain-Confusion Signature Replay** — Replaying a valid `ket-patch-v1:`, `ket-landing-approval-v1:`, or `ket-proposal-approve-v2:` signature as a `ket-change-set-v1:` or `ket-change-set-cosign-v1:` signature. | A1, A2 | Domain separation | Dedicated pairwise-disjoint domain tags (`ket-change-set-v1:`, `ket-change-set-cosign-v1:`, `ket-proposal-approve-v3:`, etc.) verified across the entire Ket domain registry. | `reject_wrong_domain_tag_signature`, Rust domain-tag disjointness test |
| `T-CS-11` | **Cross-Repository, Cross-Track, or Cross-Frontier Replay** — Replaying a validly signed change set from `dev` into `prod`, or from Repo A into Repo B, or across a moved Frontier. | A2, A3 | Repository & authorization-context binding | `ChangeSetHeader` binds `repository.workspaceId`, `repository.genesisMerkleRootSha512`, `authorizationContext.targetTrack`, `solveMode`, `baseFrontier`, and optional `certId`/`certDigestSha256`. | `reject_tampered_header_track`, `reject_tampered_repository_binding` |
| `T-CS-12` | **Capability Smuggling Across Sibling Patches** — Hiding an `EffectNet`, `EffectDb`, `EffectFs`, out-of-scope node edit, or protected witness edit inside member `m_3` of a large batch while other members are benign. | A1 | Per-member + aggregate least privilege | Policy/capability checks run over **every** member patch AND their aggregate effect/witness footprint. Any single member violation rejects the entire atomic landing; `coSigned` on any member forces `requiresIndependentCosign == true`. | `multi_patch_5_with_explicit_intra_dep_and_cosign`, `reject_missing_cosign_flag` / `CONSTRAINT_VIOLATION` |
| `T-CS-13` | **Self-Cosigning & Public-Key Alias Self-Approval** — Author co-signs their own change set under the same actor ID OR under a second alias actor ID sharing the exact same ML-DSA-87 public key. | A1, A3 | Separation of duties (`approver != author`, `pk_approver != pk_author`) | Both `cosignerId == header.author` (`SELF_COSIGN_FORBIDDEN`) AND `pk_cosigner == pk_author` (`COSIGNER_KEY_ALIAS_FORBIDDEN`) fail closed on co-signatures, proposal approvals, and runner attestations. | `reject_self_cosign_same_actor`, `reject_self_cosign_key_alias` |
| `T-CS-14` | **Protocol Downgrade / Rollback After Activation** — Compromised peer or server injects a legacy `ket-patch-v1:` entry after `activationLogIndex` or strips the `FormatActivationRecord` to weaken validation. | A2, A4 | Monotonic format ratchet | Signed `FormatActivationRecord` (`ket-format-activation-v1:`) establishes `(minWriteProtocolVersion = 2, activationLogIndex)`. Post-activation v1 entries and watermark rollbacks fail closed (`PROTOCOL_DOWNGRADE_FORBIDDEN`). | `reject_downgrade_after_activation` |
| `T-CS-15` | **Parser Differential / Non-Canonical JSON Manipulation** — Exploiting duplicate keys, whitespace, float representations, unknown fields, uppercase hex, or non-canonical Base64 padding to create two interpretations of one signed object. | A1, A2 | Strict `JCS-Ket-v1` canonicality | Verifiers enforce `deny_unknown_fields`, reject duplicate keys/floats/non-canonical encodings, and re-serialize under `JCS-Ket-v1` to confirm byte-for-byte canonicality. | `reject_non_canonical_json_input`, `reject_unknown_protocol_version` |
| `T-CS-16` | **False Causal Coupling / Over-Excision (Availability Attack)** — Treating shared `changeSetId` or serialization index order as a causal edge so tainting one patch destroys unrelated innocent siblings (or conversely, failing to taint a genuine `member.parents` dependent). | A1, A5 | Non-causality of membership/order, taint-closure completeness | `partition_for_excision` traverses ONLY actual causal edges (`parents`, `supersedes`, `read_deps`, `assumes`, node/module/edge/witness refs). Verified directly by `ket_crypto::partition_for_excision` test. | `non_causality_excision_invariance` |
| `T-CS-17` | **Surviving-Subset Provenance Falsification** — After excising `m_1` from `CS_1 = {m_0, m_1, m_2}`, misrepresenting `{m_0, m_2}` as an unmodified change set independently authored by Alice without `m_1`. | A2, A5 | Envelope preservation & honest provenance | Original `ChangeSetEnvelope` (`memberCount = 3`) is preserved verbatim; `{m_0, m_2}` verify via Merkle inclusion proofs paired with the signed `ExcisionSyncRecord` explaining `m_1`'s removal. | `partial_retention_after_excision_and_shred`, `proposal_subset_approval` |
| `T-CS-18` | **Speculative Candidate Exposure & Check-to-Land TOCTOU** — Exposing an unverified change set to concurrent readers during verification, or committing stale check evidence after the Frontier, policy, certificate, or CRL changed. | A1, A2 | `#401` + `#403` pre-publication finality | All required checks (including behavioral probes) execute in an isolated scratch workspace outside `.ket/lock`. Commit-time critical section revalidates exact candidate fingerprint, Frontier, live policy, cert TTL, and CRL before settling. | Enforced by `#401`/`#403` rollout gates (see [rollout-checklist.md](rollout-checklist.md)) |
| `T-CS-19` | **Local Cache / Self-Attestation Promotion to Hosted Integration** — Treating a local `.ket/cache/` hit or local `SelfAttested` verified landing as satisfying hosted `RunnerAttested` or independent review gates. | A1, A2, A4 | Local acceptance vs. hosted integration boundary | Local `.ket/cache/` is non-authoritative and excluded from backups/sync/provenance. Hosted integration independently verifies `ket-proposal-approve-v3:` + enrolled `RunnerAttested` `ket.verifier/v1:` statements (`verifier != author`, `pk_verifier != pk_author`). | Enforced by `#403` / `#394` / `#395` rollout gates |
| `T-CS-20` | **Private Draft / Confidential Sibling Leakage** — Leaking `PrivateLens` draft revisions, dirty lens contents, or restricted sibling symbol/module names through shared `ChangeSetHeader` fields during partial sync. | A2, A5 | Draft exclusions & scoped read ACLs | Private lenses (`ket-private-v1:`) and dirty working trees remain outside authoritative change sets until explicit `canDeclassify` / `ket land`. Partial sync hides restricted sibling payloads & `patchId`s behind `SHA-512` Merkle hashes; header hygiene forbids sensitive sibling names in shared `header.intent`/`header.metadata` (fail-closed when policy forbids shared header disclosure). | Section 4 (Unavoidable Disclosures) & `#395` |

---

## 4. Unavoidable Disclosures in Partial Verification (`#395`)

When a restricted reader receives a partial view of a change set `CS` (containing only the members permitted by its `allowedReadModules` and `allowedSecretScopes`), the verifier MUST still receive the unmodified `ChangeSetEnvelope` and `MemberInclusionProof`s to verify the author's `ML-DSA-87` signature offline.

### What Is Hidden Cryptographically

- Restricted sibling `MemberPatchPayload` bodies, `GraphOp`s, `Witness`es, `Assumption`s, `readDeps`, `intent`, and `metadata`.
- Restricted sibling `patchId`s (protected inside `SHA-512("ket-cs-leaf-v1:" || index || len || patchId || patchDigest)`).

### What Is Unavoidably Disclosed by `ChangeSetHeader`

- `header.memberCount` (total number of patches in `CS`, hence revealing that `memberCount - visibleCount` other sibling patches existed).
- `header.author`, `header.principal`, `header.repository`, `header.baseFrontier`, `header.parents`, `header.authorizationContext`, `header.applicationConstraints`, `header.membersRootSha512`.
- `header.intent`, `header.goalId`, and `header.metadata`.
- The zero-based `index` (`0..memberCount-1`) of each visible member and the 64-byte opaque `SHA-512` sibling hashes along its Merkle audit path.

### Mandatory Operational & Implementation Mitigations

1. **Header Privacy Hygiene:** Clients MUST NOT place restricted module names, secret keys, or confidential symbol names into shared `header.intent` or `header.metadata`.
2. **Confidentiality-Boundary Splitting (Recommended):** When a landing touches both public modules and `OpaqueScope` / `Secret` / restricted modules, clients SHOULD emit separate change sets per confidentiality boundary if concealing `memberCount` or shared `goalId` is required by repository policy.
3. **Fail-Closed Policy Check:** If a repository's read-access policy forbids disclosing `header.memberCount`, `header.intent`, or `header.goalId` to a requesting principal, the server MUST reject the partial sync request rather than altering or forging `ChangeSetHeader`.

---

## 5. Cryptographic Assumptions

1. **EUF-CMA Security of FIPS 204 `ML-DSA-87`:** Signatures use `fips204::ml_dsa_87` (NIST Post-Quantum Category 5) with explicit 12-byte domain context `b"ket-cnsa-2.0"`. Production signers MUST use hedged signing (`OsRng`); deterministic signing (`rnd = 0^32`) is permitted ONLY for reproducible Known Answer Test vectors.
2. **Collision & Second-Preimage Resistance of FIPS 180-4 `SHA-512`:** All member patch digests, Merkle leaf/internal hashes, `changeSetId`s, and audit chain links use full 512-bit `SHA-512` (CNSA 2.0 compliant).
3. **Preimage Resistance for Partial Merkle Siblings:** Sibling hashes `L_k` contain `patchDigestSha512` (256+ bits of entropy when patches are non-trivial, or encrypted under `ML-KEM-1024` + `AES-256-GCM` for confidential nodes). Note that for trivially guessable public small patches, `L_k` is NOT a commitment scheme with blinding — confidential content MUST rely on Ket's `ML-KEM-1024` + `AES-256-GCM` envelope encryption (`crates/ket-crypto/src/envelope.rs`), never on Merkle hash hiding alone!
4. **Zero-Trust Key Isolation:** Private `ML-DSA-87` keys stay strictly outside `.ket/` (`KET_HOME/keys/`, mode `0600` / user-only ACL) and are never transmitted to `ket daemon` or `ket-server`.
