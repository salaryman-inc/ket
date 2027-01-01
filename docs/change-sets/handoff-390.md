# API Handoff: `#389` -> `#390` (Signed Change-Set Persistence, Compaction & Historical Verification)

This document records the exact Rust types, functions, invariants, and integration boundaries implemented in `#389` for direct consumption by `#390` (atomic persistence, `KETL2` compaction, historical checkout, and recovery) without changing `#389`'s write gate or `#387`'s normative specification.

## 1. Write Gate Boundary

- **Type:** `ket_crypto::change_set::ChangeSetWriteGate`
- **Workspace Hook:** `KetWorkspaceServer::change_set_write_gate(&self) -> ChangeSetWriteGate`
- **Current State (`#389`):** `DEFAULT_CHANGE_SET_WRITES_ENABLED == false`. `require_writes_enabled()` fails closed with `ChangeSetErrorCode::WriteGated` (`WRITE_GATED`).
- **Rule for `#390`:** Persistence and compaction paths MUST remain gated behind `ChangeSetWriteGate` / `FormatActivationRecord` (`minWriteProtocolVersion = 2`) until all rollout gates in [rollout-checklist.md](rollout-checklist.md) pass. Existing `ket-patch-v1:` writes remain untouched.

## 2. Canonical Wire & Log Types (`ket_crypto::change_set`)

| Type | Module | Purpose in `#390` |
| --- | --- | --- |
| `SignedChangeSet` | `ket_crypto::change_set::types` | Complete verified unit (`envelope: ChangeSetEnvelope`, `members: Vec<MemberPatchPayload>`) persisted atomically across log, objects, frontier, indexes, and finality. |
| `ChangeSetEnvelope` | `ket_crypto::change_set::types` | Immutable envelope stored **once** per change set (raw decoded 4,627-byte ML-DSA-87 `authorSignature` and `cosignatures` outside zstd blocks in `KETL2`). |
| `ChangeSetHeader` | `ket_crypto::change_set::types` | Layer 2 canonical header signed under `ket-change-set-v1:` and hashed under `ket-change-set-id-v1:`. |
| `MemberPatchPayload` | `ket_crypto::change_set::types` | Layer 0 member payload with lossless `from_causal_patch` / `to_causal_patch` conversion preserving `patchId`, `parents`, `readDeps`, `assumes`, `mutates`, `witnesses`, `removedWitnesses`, `principal`, `goalId`, `coSigned`, `metadata`. |
| `LogEntryV2Body` | `ket_crypto::change_set::types` | Canonical body `{ index, envelope, members }` hashed by `log_entry_v2_hash(prev_hash, &body)` under `ket-log-entry-v2:`. |
| `LogEntryV2` | `ket_crypto::change_set::types` | Persisted v2 audit log record (`schemaVersion: 2`, `index`, `prevHash`, `entryHash`, `envelope`, `members`). |
| `MemberInclusionProof` | `ket_crypto::change_set::types` | On-demand `O(log N)` RFC 9162 proof; `#390` MUST NOT duplicate full proof paths per stored member. |
| `RetainedMember` & `ExcisedLeafTombstone` | `ket_crypto::change_set::types` | Post-excision and post-crypto-shredding storage representation enabling lossless Merkle root reconstruction and on-demand proof regeneration. |
| `FormatActivationRecord` | `ket_crypto::change_set::types` | Signed `ket-format-activation-v1:` activation boundary persisted in config/state/sync inventory. |
| `CandidateContentBinding` | `ket_crypto::change_set::types` | Content-addressed digest tying `#401`/`#403` pre-publication verification to exact submitted candidate contents at commit time under `.ket/lock`. |

## 3. Exact Function Contracts for `#390`

### Verification & Commit-Time Revalidation
- `KetWorkspaceServer::verify_change_set_for_landing(&self, signed, options, replay_guard, cache) -> Result<VerifiedChangeSet, ChangeSetError>`
  - Call under `.ket/lock` at commit time with `options.expected_candidate_binding = Some(&verified_candidate_binding)`.
  - Guarantees live authority (revocation, CRL freshness, cert TTL/chain, active-cert pinning), per-member capability policy, co-signer capability matching, candidate binding, Merkle root, and replay/duplicate `patchId` checks ALWAYS execute even on a warm `BoundedChangeSetVerificationCache` hit.
- `ket_crypto::change_set::verify_atomic_change_set_crypto(signed, expected_repo, keys, author_cert, cosigner_certs, require_pre_publication_verified, cache) -> Result<VerifiedChangeSet, ChangeSetError>`
  - Offline / historical replay verification (`ket fsck`, historical checkout, compaction readback).
- `ket_crypto::change_set::verify_partial_change_set(envelope, retained_members, expected_repo, keys, author_cert, cosigner_certs, authorization, cache) -> Result<VerifiedPartialChangeSet, ChangeSetError>`
  - Offline verification of post-excision / post-shredding compacted entries (`PartialVerificationAuthorization::ExcisionRetention`), proposal subsets (`ProposalApproval`), or authorized partial reads (`AuthorizedRead`).

### Log Chaining, On-Demand Proofs & Tombstones
- `ket_crypto::change_set::log_entry_v2_hash(prev_hash: &str, body: &LogEntryV2Body) -> Result<String, ChangeSetError>`
  - Computes `hex_lower(SHA-512(b"ket-log-entry-v2:" || utf8(prev_hash) || b"|" || JCS(body)))`. Chains directly onto the final v1 `LogEntry.entry_hash` at the activation boundary.
- `ket_crypto::change_set::generate_inclusion_proof(members: &[MemberPatchPayload], index: usize) -> Result<MemberInclusionProof, ChangeSetError>`
- `ket_crypto::change_set::generate_inclusion_proof_with_tombstones(member_count: u32, retained: &[RetainedMember], tombstones: &[ExcisedLeafTombstone], target_index: u32) -> Result<MemberInclusionProof, ChangeSetError>`
  - Regenerates inclusion proofs on demand from compacted `KETL2` blocks without duplicating proof paths on disk.
- `ket_crypto::change_set::reconstruct_root_with_tombstones(member_count: u32, retained: &[RetainedMember], tombstones: &[ExcisedLeafTombstone]) -> Result<String, ChangeSetError>`
- `ket_crypto::change_set::verify_format_activation_record(record, expected_repo, keys, authority) -> Result<String, ChangeSetError>`
- `ket_crypto::change_set::verify_downgrade_guard(activation_log_index, min_write_protocol_version, submitted_entry_log_index, submitted_entry_protocol_version) -> Result<(), ChangeSetError>`

### Replay & Idempotency Hooks
- `ChangeSetReplayGuard::seed_committed_patch_ids(...)` — hydrate from existing v1/v2 log index on workspace open.
- `ChangeSetReplayGuard::check_landing_replay(change_set_id, author, operation_id, member_patch_ids, ReplayPolicy)` — distinguish conflicting `ket.operationId` reuse (`ReplayRejected`) from idempotent lost-response retry (`ReplayPolicy::AllowIdempotentSameChangeSet`).
- `ChangeSetReplayGuard::record_committed_landing(change_set_id, author, operation_id, member_patch_ids)` — call ONLY after durable atomic persistence succeeds.

### Client Signer Handoff (`ket_agent::change_set_signer`)
- `ClientChangeSetSigner::from_key(key)` / `ClientChangeSetSigner::from_key_and_cert(key, cert)` / `AgentSigner::change_set_signer()`
- `ClientChangeSetSigner::review_and_sign_candidate(expected_repo, expected_target_track, intended_members, candidate, now_unix) -> Result<(SignedChangeSet, CandidateContentBinding), ChangeSetError>`
- `ClientChangeSetSigner::cosign_reviewed_change_set(...) -> Result<ChangeSetCosignature, ChangeSetError>`

## 4. Storage Accounting & `KETL2` Compaction Alignment for `#390`

- Decode `authorSignature.signatureB64` (and each `cosignatures[j].signatureB64`) via `ket_crypto::change_set::decode_canonical_b64(&sig, fips204::ml_dsa_87::SIG_LEN)` to store raw 4,627-byte ML-DSA-87 signatures outside zstd blocks; re-encode with canonical standard padded Base64 on read to reproduce byte-identical `ChangeSetEnvelope`s.
- Index bidirectionally:
  - `changeSetId -> (block_id, entry_offset, member_count)`
  - `patchId -> (changeSetId, member_index)`
- Store `JCS-Ket-v1` canonical bytes (`ket_crypto::change_set::jcs_encode`) and validate canonical round-trip on raw wire decode (`ket_crypto::change_set::parse_canonical_struct`).
