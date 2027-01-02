//! `#387` (`ket-change-set-v1`, commit `d6848f3`) aligned signed change-set encoding, real
//! `ML-DSA-87` signing and cold verification, RFC 9162 left-balanced `SHA-512` Merkle trees and
//! inclusion proofs, Base64 JSONL vs raw-signature `KETL1`/`KETL2` compacted binary archives,
//! and selective revert and actor excision verification for issue `#388`.
//!
//! Protocol types, `JCS-Ket-v1` canonicalization, RFC 9162 Merkle trees/proofs, `ML-DSA-87`
//! change-set signing/verification, and v2 audit-log primitives are imported directly from the
//! shared production `ket_crypto::change_set` module (`#389` / `#390`). Benchmark-only
//! in-memory `KETL1`/`KETL2` archive codecs and compact binary proof accounting remain isolated
//! here so `#388` accounting, schema, and symmetric in-memory compaction/verify timings stay
//! preserved without altering production paths or the frozen `#377` v1 budget contract.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::{apply_patch_set, CausalPatch, GraphOp, Principal, SemanticGraph};
use ket_crypto::change_set::{
    author_signing_payload, cosign_change_set, decode_canonical_b64, decode_sha512_hex,
    derive_change_set_id, generate_inclusion_proof as crypto_generate_inclusion_proof,
    generate_inclusion_proof_from_leaves, jcs_encode, member_patch_digest, merkle_leaf_hash,
    merkle_root, sign_change_set as crypto_sign_change_set, verify_atomic_change_set_crypto,
    verify_envelope_crypto, verify_inclusion_proof, verify_mixed_audit_log_integrity,
    ApplicationConstraints, AuditLogEntry, AuthorizationContext, ChangeSetBuildParams,
    ChangeSetEnvelope, ChangeSetErrorCode, ChangeSetHeader, LogEntryV2, MemberInclusionProof,
    MemberPatchPayload, MerkleSibling, MerkleSide, RepositoryBinding, SignedChangeSet,
    AUDIT_LOG_SCHEMA_VERSION_V2, DOMAIN_CHANGE_SET_COSIGN_V1, DOMAIN_CHANGE_SET_ID_V1,
    DOMAIN_CHANGE_SET_V1, DOMAIN_CS_LEAF_V1, DOMAIN_CS_NODE_V1, DOMAIN_CS_PATCH_V1,
    DOMAIN_LOG_ENTRY_V2, ML_DSA_ALGORITHM, ML_DSA_CONTEXT, PROTOCOL_ID, PROTOCOL_VERSION,
};
use ket_crypto::{
    fast_sha512, partition_for_excision_with_base, sign_patch, verify_patch_signature,
    ActorKeyPair, KeyRegistry, LogEntry, PatchLogStore,
};
use ket_lang::{LanguageAdapter, RustLanguageAdapter};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// Raw FIPS 204 `ML-DSA-87` signature size in bytes (`fips204::ml_dsa_87::SIG_LEN`).
pub(super) const RAW_ML_DSA_87_SIG_BYTES: u64 = 4_627;

/// Standard padded Base64 length of a 4,627-byte `ML-DSA-87` signature (`ceil(4627/3)*4`).
pub(super) const B64_ML_DSA_87_SIG_BYTES: u64 = 6_172;

/// Base64 inflation overhead per `ML-DSA-87` signature (`6,172 - 4,627 = 1,545 B`).
pub(super) const B64_SIG_INFLATION_BYTES: u64 = B64_ML_DSA_87_SIG_BYTES - RAW_ML_DSA_87_SIG_BYTES;

/// Raw `SHA-512` digest length in bytes.
pub(super) const SHA512_RAW_BYTES: usize = 64;

/// Number of entries per zstd-compressed block in `KETL1` and `KETL2` sealed archives.
pub(super) const SEALED_ENTRIES_PER_BLOCK: usize = 64;

/// Zstd compression level matching production `log_pack.rs` and `log_pack_v2.rs`.
pub(super) const SEALED_ZSTD_LEVEL: i32 = 3;

const KETL1_MAGIC: &[u8; 8] = b"KETL1\0\0\0";
const KETL1_FOOTER_MAGIC: &[u8; 8] = b"KTL1END\0";
const KETL2_MAGIC: &[u8; 8] = b"KETL2\0\0\0";
const KETL2_FOOTER_MAGIC: &[u8; 8] = b"KTL2END\0";
const ARCHIVE_SCHEMA_VERSION_V1: u32 = 1;
const FLAG_ZSTD: u32 = 1;

const PER_PATCH_HEADER_LEN: usize = 32;
const PER_PATCH_BLOCK_META_LEN: usize = 168;
const ARCHIVE_FOOTER_LEN: usize = 80;

const CS_HEADER_LEN: usize = 40;
const CS_BLOCK_META_LEN: usize = 184;
const CS_PATCH_INDEX_ENTRY_LEN: usize = 44;

fn domain_tag_str(tag: &'static [u8]) -> &'static str {
    std::str::from_utf8(tag).expect("protocol domain tag must be valid UTF-8")
}

/// Explicit `#387` (`ket-change-set-v1`, commit `d6848f3`) encoding parameters serialized into
/// every `#388` report for full reproducibility and Base64-vs-raw accounting transparency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct EncodingAssumptions {
    pub(super) spec_status: &'static str,
    pub(super) spec_commit: &'static str,
    pub(super) spec_document: &'static str,
    pub(super) spec_vectors: &'static str,
    pub(super) reconciliation_note: &'static str,
    pub(super) protocol: &'static str,
    pub(super) protocol_version: u32,
    pub(super) signature_algorithm: &'static str,
    pub(super) ml_dsa_context: &'static str,
    pub(super) ml_dsa_87_raw_sig_bytes: u64,
    pub(super) ml_dsa_87_b64_sig_bytes: u64,
    pub(super) ml_dsa_87_b64_inflation_bytes: u64,
    pub(super) hash_algorithm: &'static str,
    pub(super) hash_raw_bytes: usize,
    pub(super) hash_hex_bytes: usize,
    pub(super) patch_digest_domain_tag: &'static str,
    pub(super) merkle_leaf_domain_tag: &'static str,
    pub(super) merkle_node_domain_tag: &'static str,
    pub(super) change_set_id_domain_tag: &'static str,
    pub(super) envelope_domain_tag: &'static str,
    pub(super) cosign_domain_tag: &'static str,
    pub(super) log_entry_v2_domain_tag: &'static str,
    pub(super) merkle_tree_rule: &'static str,
    pub(super) canonical_encoding: &'static str,
    pub(super) pre_compact_wire_encoding: &'static str,
    pub(super) compacted_per_patch_magic: &'static str,
    pub(super) compacted_change_set_magic: &'static str,
    pub(super) compacted_block_entries: usize,
    pub(super) compacted_zstd_level: i32,
    pub(super) raw_signatures_outside_zstd: bool,
    pub(super) compact_proof_header_bytes: usize,
    pub(super) compact_proof_sibling_bytes: usize,
    pub(super) patch_to_envelope_index_entry_bytes: usize,
    pub(super) non_circular_id_rule: &'static str,
    pub(super) bound_envelope_fields: Vec<&'static str>,
    pub(super) application_constraints_default: ApplicationConstraints,
    pub(super) v1_contract_path: &'static str,
    pub(super) v1_contract_unchanged: bool,
    pub(super) v1_current_signed_target_bytes: u64,
    pub(super) v1_current_signed_ceiling_bytes: u64,
    pub(super) successor_envelope_target_bytes: u64,
    pub(super) successor_envelope_ceiling_bytes: u64,
    pub(super) successor_small_patch_target_bytes: u64,
    pub(super) successor_small_patch_ceiling_bytes: u64,
}

impl EncodingAssumptions {
    /// Return the `#387` (`d6848f3`) aligned `ket-change-set-v1` encoding parameters.
    pub(super) fn spec_v1_aligned() -> Self {
        Self {
            spec_status: "aligned-with-387-spec-v1-d6848f3",
            spec_commit: "d6848f3",
            spec_document: "docs/change-sets/spec-v1.md",
            spec_vectors: "docs/change-sets/vectors/v1/vectors.json",
            reconciliation_note: "Aligned to #387 ket-change-set-v1 (d6848f3): JCS-Ket-v1 canonical JSON, RFC 9162 left-balanced SHA-512 Merkle tree, cs1_<128-hex> IDs, exact domain tags, and explicit Base64 wire/JSONL vs raw-signature KETL2 compacted storage accounting.",
            protocol: PROTOCOL_ID,
            protocol_version: PROTOCOL_VERSION,
            signature_algorithm: ML_DSA_ALGORITHM,
            ml_dsa_context: ML_DSA_CONTEXT,
            ml_dsa_87_raw_sig_bytes: RAW_ML_DSA_87_SIG_BYTES,
            ml_dsa_87_b64_sig_bytes: B64_ML_DSA_87_SIG_BYTES,
            ml_dsa_87_b64_inflation_bytes: B64_SIG_INFLATION_BYTES,
            hash_algorithm: "SHA-512",
            hash_raw_bytes: SHA512_RAW_BYTES,
            hash_hex_bytes: SHA512_RAW_BYTES * 2,
            patch_digest_domain_tag: domain_tag_str(DOMAIN_CS_PATCH_V1),
            merkle_leaf_domain_tag: domain_tag_str(DOMAIN_CS_LEAF_V1),
            merkle_node_domain_tag: domain_tag_str(DOMAIN_CS_NODE_V1),
            change_set_id_domain_tag: domain_tag_str(DOMAIN_CHANGE_SET_ID_V1),
            envelope_domain_tag: domain_tag_str(DOMAIN_CHANGE_SET_V1),
            cosign_domain_tag: domain_tag_str(DOMAIN_CHANGE_SET_COSIGN_V1),
            log_entry_v2_domain_tag: domain_tag_str(DOMAIN_LOG_ENTRY_V2),
            merkle_tree_rule: "RFC 9162 left-balanced split (k = largest power of 2 < N)",
            canonical_encoding: "JCS-Ket-v1 (RFC 8785 subset) + KETL2 sealed archive",
            pre_compact_wire_encoding: "JCS-Ket-v1 JSONL with Base64 signatureB64 (6,172 B/sig)",
            compacted_per_patch_magic: "KETL1",
            compacted_change_set_magic: "KETL2",
            compacted_block_entries: SEALED_ENTRIES_PER_BLOCK,
            compacted_zstd_level: SEALED_ZSTD_LEVEL,
            raw_signatures_outside_zstd: true,
            compact_proof_header_bytes: 8,
            compact_proof_sibling_bytes: 1 + SHA512_RAW_BYTES,
            patch_to_envelope_index_entry_bytes: CS_PATCH_INDEX_ENTRY_LEN,
            non_circular_id_rule: "cs1_ || hex_lower(SHA-512(ket-change-set-id-v1: || JCS(ChangeSetHeader)))",
            bound_envelope_fields: vec![
                "applicationConstraints",
                "author",
                "authorizationContext",
                "baseFrontier",
                "goalId",
                "intent",
                "memberCount",
                "membersRootSha512",
                "metadata",
                "parents",
                "principal",
                "protocolVersion",
                "repository",
            ],
            application_constraints_default: ApplicationConstraints::atomic_default(false),
            v1_contract_path: "benchmarks/resources/v1.json",
            v1_contract_unchanged: true,
            v1_current_signed_target_bytes: 5_120,
            v1_current_signed_ceiling_bytes: 6_144,
            successor_envelope_target_bytes: 5_120,
            successor_envelope_ceiling_bytes: 6_144,
            successor_small_patch_target_bytes: 512,
            successor_small_patch_ceiling_bytes: 1_024,
        }
    }
}

/// Canonical `JCS-Ket-v1` (RFC 8785 subset) serializer delegated to `ket_crypto::change_set`.
pub(super) fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    jcs_encode(value).map_err(|e| e.to_string())
}

/// Derive a production [`RepositoryBinding`] from a genesis [`SemanticGraph`].
pub(super) fn repository_binding_from_genesis(
    genesis: &SemanticGraph,
) -> Result<RepositoryBinding, String> {
    RepositoryBinding::from_genesis_root(genesis.merkle_root_hex()).map_err(|e| e.to_string())
}

/// Encode a production [`MemberInclusionProof`] in benchmark-only compact binary form
/// (`index: u32 | member_count: u32 | (side: u8 | raw64) * depth`).
pub(super) fn encode_compact_binary_proof(
    proof: &MemberInclusionProof,
    member_count: u32,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(8 + proof.siblings.len() * (1 + SHA512_RAW_BYTES));
    out.extend_from_slice(&proof.index.to_le_bytes());
    out.extend_from_slice(&member_count.to_le_bytes());
    for sib in &proof.siblings {
        let side_byte = match sib.side {
            MerkleSide::Left => 0u8,
            MerkleSide::Right => 1u8,
        };
        out.push(side_byte);
        let hash_bytes =
            decode_sha512_hex(&sib.hash_sha512, ChangeSetErrorCode::InvalidMerkleProof)
                .map_err(|e| e.to_string())?;
        out.extend_from_slice(&hash_bytes);
    }
    Ok(out)
}

/// Decode a benchmark-only compact binary inclusion proof into a production [`MemberInclusionProof`].
pub(super) fn decode_compact_binary_proof(
    bytes: &[u8],
    patch_id: String,
    patch_digest_sha512: String,
) -> Result<(MemberInclusionProof, u32), String> {
    let step = 1 + SHA512_RAW_BYTES;
    if bytes.len() < 8 || !(bytes.len() - 8).is_multiple_of(step) {
        return Err("INVALID_MERKLE_PROOF: invalid compact binary proof length".into());
    }
    let index = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let member_count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let count = (bytes.len() - 8) / step;
    let mut siblings = Vec::with_capacity(count);
    for i in 0..count {
        let base = 8 + i * step;
        let side = match bytes[base] {
            0 => MerkleSide::Left,
            1 => MerkleSide::Right,
            _ => return Err("INVALID_MERKLE_PROOF: invalid compact side byte".into()),
        };
        let hash_sha512 = hex::encode(&bytes[base + 1..base + step]);
        siblings.push(MerkleSibling { hash_sha512, side });
    }
    Ok((
        MemberInclusionProof {
            index,
            patch_digest_sha512,
            patch_id,
            siblings,
        },
        member_count,
    ))
}

/// Generate a `#387` §5.2 RFC 9162 [`MemberInclusionProof`] for `leaf_index` in `entry`
/// using production `ket_crypto::change_set::generate_inclusion_proof`.
pub(super) fn generate_inclusion_proof(
    entry: &LogEntryV2,
    leaf_index: usize,
) -> Result<MemberInclusionProof, String> {
    crypto_generate_inclusion_proof(&entry.members, leaf_index).map_err(|e| e.to_string())
}

/// Exact component byte breakdown for a sealed `KETL1` per-patch archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PerPatchArchiveAccounting {
    pub(super) total_bytes: u64,
    pub(super) raw_signature_bytes: u64,
    pub(super) compressed_payload_bytes: u64,
    pub(super) index_and_framing_bytes: u64,
    pub(super) entry_count: usize,
    pub(super) block_count: usize,
}

/// Exact component byte breakdown for a sealed `KETL2` change-set archive (`spec-v1.md` §8.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ChangeSetArchiveAccounting {
    pub(super) total_bytes: u64,
    pub(super) raw_envelope_signature_bytes: u64,
    pub(super) compressed_envelope_metadata_bytes: u64,
    pub(super) compressed_member_payload_bytes: u64,
    pub(super) envelope_index_bytes: u64,
    pub(super) patch_to_envelope_index_bytes: u64,
    pub(super) framing_and_footer_bytes: u64,
    pub(super) envelope_total_bytes: u64,
    pub(super) member_total_bytes_excluding_envelope: u64,
    pub(super) change_set_count: usize,
    pub(super) total_member_patches: usize,
    pub(super) block_count: usize,
    pub(super) total_signatures_count: usize,
}

/// Measured results of verifying selective revert and actor excision on retained histories.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct RevertAndExcisionReport {
    pub(super) selective_revert_ok: bool,
    pub(super) selective_revert_envelope_preserved_post_compact: bool,
    pub(super) selective_revert_proofs_verified: usize,
    pub(super) selective_revert_compact_proof_bundle_bytes: u64,
    pub(super) selective_revert_json_proof_bundle_bytes: u64,
    pub(super) actor_excision_ok: bool,
    pub(super) actor_excision_envelope_preserved_post_compact: bool,
    pub(super) actor_excision_excised_patches: usize,
    pub(super) actor_excision_tainted_patches: usize,
    pub(super) actor_excision_surviving_patches: usize,
    pub(super) actor_excision_compact_proof_bundle_bytes: u64,
    pub(super) actor_excision_json_proof_bundle_bytes: u64,
    pub(super) tamper_fail_closed_ok: bool,
    pub(super) spec_v1_vectors_aligned_ok: bool,
}

fn decode_archive_sha512_hex(hex_str: &str) -> Result<[u8; SHA512_RAW_BYTES], String> {
    decode_sha512_hex(hex_str, ChangeSetErrorCode::NonCanonicalEncoding).map_err(|e| e.to_string())
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated archive u32".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated archive u64".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Sign one `#387` `ket-change-set-v1` single-author change set using production
/// `ket_crypto::change_set::sign_change_set` (and optional `cosign_change_set`).
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_change_set(
    keypair: &ActorKeyPair,
    repository: &RepositoryBinding,
    base_frontier: &str,
    parents: Vec<String>,
    intent: &str,
    target_track: &str,
    solve_mode: &str,
    raw_patches: &[CausalPatch],
    cosigner: Option<&ActorKeyPair>,
) -> Result<(SignedChangeSet, f64), String> {
    if raw_patches.is_empty() {
        return Err("EMPTY_CHANGE_SET: cannot sign empty change set".into());
    }
    let start = Instant::now();
    let mut members = Vec::with_capacity(raw_patches.len());
    let mut any_cosigned = cosigner.is_some();
    for patch in raw_patches {
        let mut normalized = patch.clone();
        base_frontier.clone_into(&mut normalized.base_frontier);
        let member =
            MemberPatchPayload::from_causal_patch(&normalized).map_err(|e| e.to_string())?;
        any_cosigned |= member.co_signed;
        members.push(member);
    }
    let principal = members.first().and_then(|m| m.principal.clone());
    let goal_id = members.first().and_then(|m| m.goal_id.clone());
    let params = ChangeSetBuildParams {
        repository: repository.clone(),
        author: keypair.actor_id.clone(),
        principal,
        base_frontier: base_frontier.to_owned(),
        parents,
        intent: intent.to_owned(),
        goal_id,
        metadata: BTreeMap::new(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: solve_mode.to_owned(),
            target_track: target_track.to_owned(),
        },
        application_constraints: ApplicationConstraints::atomic_default(any_cosigned),
    };
    let mut signed =
        crypto_sign_change_set(keypair, &params, members).map_err(|e| e.to_string())?;
    if let Some(reviewer) = cosigner {
        let cosig = cosign_change_set(
            reviewer,
            &signed.envelope,
            None,
            &["effects", "track_landing"],
        )
        .map_err(|e| e.to_string())?;
        signed.envelope.cosignatures.push(cosig);
    }
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((signed, elapsed_us))
}

/// Construct a hash-chained `#390` [`LogEntryV2`] using production
/// `ket_crypto::change_set::AuditLogEntry::from_signed_change_set`.
pub(super) fn build_log_entry_v2(
    index: usize,
    prev_hash: &str,
    signed: SignedChangeSet,
) -> Result<LogEntryV2, String> {
    match AuditLogEntry::from_signed_change_set(index, prev_hash.to_owned(), signed)
        .map_err(|e| e.to_string())?
    {
        AuditLogEntry::V2(entry) => Ok(entry),
        _ => Err("Expected AuditLogEntry::V2 from from_signed_change_set".into()),
    }
}

/// Sign every patch independently using Ket's current per-patch `ML-DSA-87` format.
pub(super) fn sign_per_patch_log(
    keypair: &ActorKeyPair,
    raw_patches: &[CausalPatch],
    prev_hash: &mut String,
    next_index: &mut usize,
) -> Result<(Vec<LogEntry>, f64), String> {
    let start = Instant::now();
    let mut entries = Vec::with_capacity(raw_patches.len());
    for raw in raw_patches {
        let mut p = raw.clone();
        p.signature = None;
        let _ = sign_patch(&mut p, keypair)?;
        let entry_hash = PatchLogStore::compute_entry_hash(prev_hash, &p)?;
        entries.push(LogEntry {
            index: *next_index,
            prev_hash: prev_hash.clone(),
            entry_hash: entry_hash.clone(),
            patch: p,
        });
        *prev_hash = entry_hash;
        *next_index += 1;
    }
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((entries, elapsed_us))
}

/// Serialize per-patch log entries to JSONL bytes (Base64 pre-compaction baseline).
pub(super) fn encode_per_patch_jsonl(entries: &[LogEntry]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 7_500);
    for entry in entries {
        serde_json::to_writer(&mut out, entry).map_err(|e| format!("JSONL encode failed: {e}"))?;
        out.push(b'\n');
    }
    Ok(out)
}

/// Serialize `#387` / `#390` [`LogEntryV2`] change-set entries to canonical `JCS-Ket-v1` JSONL
/// bytes via production `AuditLogEntry::encode_jsonl_line` (Base64 pre-compaction wire storage).
pub(super) fn encode_change_set_jsonl(entries: &[LogEntryV2]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 9_000);
    for entry in entries {
        let line = AuditLogEntry::V2(entry.clone()).encode_jsonl_line()?;
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

struct PerPatchBlockRaw {
    compressed: Vec<u8>,
    uncompressed_len: u32,
    raw_sigs: Vec<u8>,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
    start_index: u64,
    count: u32,
}

/// Seal per-patch `LogEntry` records into a verified `KETL1` binary archive matching production
/// `log_pack.rs` (raw decoded `ML-DSA-87` signatures stored outside zstd level-3 64-entry blocks).
pub(super) fn encode_per_patch_sealed_archive(
    entries: &[LogEntry],
) -> Result<(Vec<u8>, PerPatchArchiveAccounting, f64), String> {
    if entries.is_empty() {
        return Err("Cannot seal empty per-patch log".into());
    }
    let start = Instant::now();
    let chunks: Vec<&[LogEntry]> = entries.chunks(SEALED_ENTRIES_PER_BLOCK).collect();
    let mut blocks: Vec<PerPatchBlockRaw> = Vec::with_capacity(chunks.len());
    let mut total_compressed_payload = 0u64;
    let mut total_raw_sigs = 0u64;

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let start_index = (chunk_idx * SEALED_ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_archive_sha512_hex(&slice[0].prev_hash)?;
        let tip_hash = decode_archive_sha512_hex(&slice[slice.len() - 1].entry_hash)?;
        let mut raw_payload = Vec::with_capacity(slice.len() * 512);
        let mut raw_sigs = Vec::with_capacity(slice.len() * (RAW_ML_DSA_87_SIG_BYTES as usize));
        for entry in *slice {
            let mut stripped = entry.patch.clone();
            let mut flags = 0u8;
            let mut sig_len = 0u32;
            if let Some(sig) = stripped.signature.as_deref() {
                let decoded = B64
                    .decode(sig)
                    .map_err(|e| format!("Decode patch signature: {e}"))?;
                sig_len = u32::try_from(decoded.len()).map_err(|_| "sig_len overflow")?;
                raw_sigs.extend_from_slice(&decoded);
                stripped.signature = None;
                flags |= 1;
            }
            let patch_json = serde_json::to_vec(&stripped)
                .map_err(|e| format!("Serialize patch {}: {e}", entry.patch.id))?;
            let patch_len = u32::try_from(patch_json.len()).map_err(|_| "patch_len overflow")?;
            raw_payload.push(flags);
            if (flags & 1) != 0 {
                raw_payload.extend_from_slice(&sig_len.to_le_bytes());
            }
            raw_payload.extend_from_slice(&patch_len.to_le_bytes());
            raw_payload.extend_from_slice(&patch_json);
        }
        let uncompressed_len =
            u32::try_from(raw_payload.len()).map_err(|_| "block uncompressed overflow")?;
        let compressed = ket_lang::zstd_compress_block(&raw_payload, SEALED_ZSTD_LEVEL)?;
        total_compressed_payload += compressed.len() as u64;
        total_raw_sigs += raw_sigs.len() as u64;
        blocks.push(PerPatchBlockRaw {
            compressed,
            uncompressed_len,
            raw_sigs,
            prev_hash,
            tip_hash,
            start_index,
            count: slice.len() as u32,
        });
    }

    let mut cur_offset = PER_PATCH_HEADER_LEN as u64;
    let mut meta_table = Vec::with_capacity(blocks.len() * PER_PATCH_BLOCK_META_LEN);
    let mut body = Vec::new();
    for b in &blocks {
        let payload_offset = cur_offset;
        body.extend_from_slice(&b.compressed);
        cur_offset += b.compressed.len() as u64;
        let sigs_offset = cur_offset;
        body.extend_from_slice(&b.raw_sigs);
        cur_offset += b.raw_sigs.len() as u64;

        meta_table.extend_from_slice(&b.start_index.to_le_bytes());
        meta_table.extend_from_slice(&b.count.to_le_bytes());
        meta_table.extend_from_slice(&payload_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&sigs_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.raw_sigs.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.prev_hash);
        meta_table.extend_from_slice(&b.tip_hash);
    }
    let index_offset = cur_offset;
    let mut buf = Vec::with_capacity(
        PER_PATCH_HEADER_LEN + body.len() + meta_table.len() + ARCHIVE_FOOTER_LEN,
    );
    buf.extend_from_slice(KETL1_MAGIC);
    buf.extend_from_slice(&ARCHIVE_SCHEMA_VERSION_V1.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&meta_table);
    buf.extend_from_slice(&index_offset.to_le_bytes());
    let file_sha512 = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(KETL1_FOOTER_MAGIC);

    let index_and_framing =
        (PER_PATCH_HEADER_LEN + meta_table.len() + ARCHIVE_FOOTER_LEN) as u64;
    let accounting = PerPatchArchiveAccounting {
        total_bytes: buf.len() as u64,
        raw_signature_bytes: total_raw_sigs,
        compressed_payload_bytes: total_compressed_payload,
        index_and_framing_bytes: index_and_framing,
        entry_count: entries.len(),
        block_count: blocks.len(),
    };
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((buf, accounting, elapsed_us))
}

/// Sequentially replay committed patches in log order onto `genesis`, failing on any conflict.
pub(super) fn replay_patches_sequentially(
    genesis: &SemanticGraph,
    patches: &[CausalPatch],
) -> Result<SemanticGraph, String> {
    let mut graph = genesis.clone();
    for patch in patches {
        let applied = apply_patch_set(&graph, std::slice::from_ref(patch));
        if !applied.superpositions.is_empty()
            || !applied.causal_conflicts.is_empty()
            || !applied.structural_conflicts.is_empty()
        {
            return Err(format!(
                "Conflict while replaying committed patch '{}'",
                patch.id
            ));
        }
        graph = applied.graph;
    }
    Ok(graph)
}

/// Cold-verify a sealed `KETL1` per-patch archive: `SHA-512` footer, zstd decode, hash chain,
/// real `ML-DSA-87` signature verification on every patch, and full historical replay.
pub(super) fn cold_verify_per_patch_archive(
    archive: &[u8],
    registry: &KeyRegistry,
    genesis: &SemanticGraph,
) -> Result<(SemanticGraph, Vec<LogEntry>, f64), String> {
    let start = Instant::now();
    if archive.len() < PER_PATCH_HEADER_LEN + ARCHIVE_FOOTER_LEN {
        return Err("Truncated per-patch archive".into());
    }
    if &archive[0..8] != KETL1_MAGIC {
        return Err("Invalid KETL1 magic".into());
    }
    let version = read_u32_le(archive, 8)?;
    if version != ARCHIVE_SCHEMA_VERSION_V1 {
        return Err(format!("Unsupported KETL1 schema version {version}"));
    }
    let footer_start = archive.len() - ARCHIVE_FOOTER_LEN;
    if &archive[footer_start + 72..footer_start + 80] != KETL1_FOOTER_MAGIC {
        return Err("Invalid KETL1 footer magic".into());
    }
    let declared_sha512 = &archive[footer_start + 8..footer_start + 72];
    let actual_sha512 = fast_sha512(&archive[..footer_start + 8]);
    if actual_sha512.as_slice() != declared_sha512 {
        return Err("KETL1 SHA-512 integrity check failed".into());
    }

    let entry_count = usize::try_from(read_u64_le(archive, 16)?).map_err(|_| "count overflow")?;
    let block_count = read_u32_le(archive, 24)? as usize;
    let index_offset = usize::try_from(read_u64_le(archive, footer_start)?).map_err(|_| "offset")?;
    if index_offset + block_count * PER_PATCH_BLOCK_META_LEN != footer_start {
        return Err("KETL1 layout mismatch".into());
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut expected_prev = PatchLogStore::genesis_hash();
    for b in 0..block_count {
        let base = index_offset + b * PER_PATCH_BLOCK_META_LEN;
        let start_idx = read_u64_le(archive, base)? as usize;
        let count = read_u32_le(archive, base + 8)? as usize;
        let payload_off = read_u64_le(archive, base + 12)? as usize;
        let payload_compressed_len = read_u32_le(archive, base + 20)? as usize;
        let payload_raw_len = read_u32_le(archive, base + 24)? as usize;
        let sigs_off = read_u64_le(archive, base + 28)? as usize;
        let sigs_len = read_u32_le(archive, base + 36)? as usize;
        let block_prev = hex::encode(&archive[base + 40..base + 104]);
        let block_tip = hex::encode(&archive[base + 104..base + 168]);
        if block_prev != expected_prev {
            return Err("KETL1 block prev_hash chain broken".into());
        }
        let raw_payload = ket_lang::zstd_decompress_block(
            &archive[payload_off..payload_off + payload_compressed_len],
            payload_raw_len,
        )?;
        let raw_sigs = &archive[sigs_off..sigs_off + sigs_len];

        let mut pos = 0usize;
        let mut sig_pos = 0usize;
        let mut prev = block_prev;
        for offset in 0..count {
            let flags = *raw_payload.get(pos).ok_or("Truncated KETL1 entry flags")?;
            pos += 1;
            let sig = if (flags & 1) != 0 {
                let slen = read_u32_le(&raw_payload, pos)? as usize;
                pos += 4;
                let sbytes = raw_sigs
                    .get(sig_pos..sig_pos + slen)
                    .ok_or("Truncated KETL1 sig stream")?;
                sig_pos += slen;
                Some(B64.encode(sbytes))
            } else {
                None
            };
            let plen = read_u32_le(&raw_payload, pos)? as usize;
            pos += 4;
            let mut patch: CausalPatch = serde_json::from_slice(&raw_payload[pos..pos + plen])
                .map_err(|e| format!("Decode KETL1 patch: {e}"))?;
            pos += plen;
            patch.signature = sig;

            let signer = registry
                .get(&patch.author)
                .ok_or_else(|| format!("Unknown patch author '{}'", patch.author))?;
            if !verify_patch_signature(&patch, signer) {
                return Err(format!("ML-DSA-87 signature verification failed for {}", patch.id));
            }
            let entry_hash = PatchLogStore::compute_entry_hash(&prev, &patch)?;
            entries.push(LogEntry {
                index: start_idx + offset,
                prev_hash: prev,
                entry_hash: entry_hash.clone(),
                patch,
            });
            prev = entry_hash;
        }
        if prev != block_tip {
            return Err("KETL1 block tip hash mismatch".into());
        }
        expected_prev = prev;
    }

    let patches: Vec<CausalPatch> = entries.iter().map(|e| e.patch.clone()).collect();
    let replayed = replay_patches_sequentially(genesis, &patches)?;
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((replayed, entries, elapsed_us))
}

struct CsBlockRaw {
    start_index: u64,
    entry_count: u32,
    env_compressed: Vec<u8>,
    env_uncompressed_len: u32,
    members_compressed: Vec<u8>,
    members_uncompressed_len: u32,
    raw_sigs: Vec<u8>,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
}

/// Seal `#387` [`LogEntryV2`] change-set entries into the benchmark's in-memory `KETL2` archive
/// storing raw decoded `ML-DSA-87` author signatures and co-signatures outside zstd level-3 blocks
/// (eliminating Base64 inflation) while separating compressed envelopes, member payloads, and indexes.
pub(super) fn encode_change_set_sealed_archive(
    entries: &[LogEntryV2],
) -> Result<(Vec<u8>, ChangeSetArchiveAccounting, f64), String> {
    if entries.is_empty() {
        return Err("Cannot seal empty change-set log".into());
    }
    let start = Instant::now();
    let chunks: Vec<&[LogEntryV2]> = entries.chunks(SEALED_ENTRIES_PER_BLOCK).collect();

    let mut blocks = Vec::with_capacity(chunks.len());
    let mut patch_index_raw = Vec::new();
    let mut total_env_compressed = 0u64;
    let mut total_members_compressed = 0u64;
    let mut total_raw_sigs = 0u64;
    let mut total_member_patches = 0usize;
    let mut total_signatures_count = 0usize;

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let start_index = (chunk_idx * SEALED_ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_archive_sha512_hex(&slice[0].prev_hash)?;
        let tip_hash = decode_archive_sha512_hex(&slice[slice.len() - 1].entry_hash)?;
        let mut raw_env_stream = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_member_stream = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_sigs = Vec::with_capacity(slice.len() * (RAW_ML_DSA_87_SIG_BYTES as usize));

        for entry in *slice {
            let mut stripped_env = entry.envelope.clone();
            let sig_bytes = decode_canonical_b64(
                &stripped_env.author_signature.signature_b64,
                RAW_ML_DSA_87_SIG_BYTES as usize,
            )
            .map_err(|e| format!("Decode author signature: {e}"))?;
            let sig_len = u32::try_from(sig_bytes.len()).map_err(|_| "sig_len overflow")?;
            raw_sigs.extend_from_slice(&sig_bytes);
            total_signatures_count += 1;
            stripped_env.author_signature.signature_b64.clear();

            let cosig_count =
                u32::try_from(stripped_env.cosignatures.len()).map_err(|_| "cosig count overflow")?;
            let mut cosig_lens = Vec::with_capacity(stripped_env.cosignatures.len());
            for cosig in &mut stripped_env.cosignatures {
                let raw_csig = decode_canonical_b64(
                    &cosig.signature_b64,
                    RAW_ML_DSA_87_SIG_BYTES as usize,
                )
                .map_err(|e| format!("Decode cosignature: {e}"))?;
                cosig_lens.push(u32::try_from(raw_csig.len()).map_err(|_| "cosig len overflow")?);
                raw_sigs.extend_from_slice(&raw_csig);
                total_signatures_count += 1;
                cosig.signature_b64.clear();
            }

            let env_jcs = to_jcs_bytes(&stripped_env)?;
            let env_len = u32::try_from(env_jcs.len()).map_err(|_| "env_len overflow")?;
            raw_env_stream.extend_from_slice(&sig_len.to_le_bytes());
            raw_env_stream.extend_from_slice(&cosig_count.to_le_bytes());
            for clen in cosig_lens {
                raw_env_stream.extend_from_slice(&clen.to_le_bytes());
            }
            raw_env_stream.extend_from_slice(&env_len.to_le_bytes());
            raw_env_stream.extend_from_slice(&env_jcs);

            let mcount = u32::try_from(entry.members.len()).map_err(|_| "member count overflow")?;
            raw_member_stream.extend_from_slice(&mcount.to_le_bytes());
            for (m_idx, member) in entry.members.iter().enumerate() {
                let member_jcs = to_jcs_bytes(member)?;
                let plen = u32::try_from(member_jcs.len()).map_err(|_| "member len overflow")?;
                raw_member_stream.extend_from_slice(&(m_idx as u32).to_le_bytes());
                raw_member_stream.extend_from_slice(&plen.to_le_bytes());
                raw_member_stream.extend_from_slice(&member_jcs);

                let patch_id_hash = fast_sha512(member.patch_id.as_bytes());
                patch_index_raw.extend_from_slice(&patch_id_hash[..32]);
                patch_index_raw.extend_from_slice(&(entry.index as u64).to_le_bytes());
                patch_index_raw.extend_from_slice(&(m_idx as u32).to_le_bytes());
                total_member_patches += 1;
            }
        }

        let env_uncompressed_len =
            u32::try_from(raw_env_stream.len()).map_err(|_| "env block overflow")?;
        let members_uncompressed_len =
            u32::try_from(raw_member_stream.len()).map_err(|_| "member block overflow")?;
        let env_compressed = ket_lang::zstd_compress_block(&raw_env_stream, SEALED_ZSTD_LEVEL)?;
        let members_compressed =
            ket_lang::zstd_compress_block(&raw_member_stream, SEALED_ZSTD_LEVEL)?;
        total_env_compressed += env_compressed.len() as u64;
        total_members_compressed += members_compressed.len() as u64;
        total_raw_sigs += raw_sigs.len() as u64;
        blocks.push(CsBlockRaw {
            start_index,
            entry_count: slice.len() as u32,
            env_compressed,
            env_uncompressed_len,
            members_compressed,
            members_uncompressed_len,
            raw_sigs,
            prev_hash,
            tip_hash,
        });
    }

    let mut cur_offset = CS_HEADER_LEN as u64;
    let mut meta_table = Vec::with_capacity(blocks.len() * CS_BLOCK_META_LEN);
    let mut body = Vec::new();
    for b in &blocks {
        let env_offset = cur_offset;
        body.extend_from_slice(&b.env_compressed);
        cur_offset += b.env_compressed.len() as u64;

        let members_offset = cur_offset;
        body.extend_from_slice(&b.members_compressed);
        cur_offset += b.members_compressed.len() as u64;

        let sigs_offset = cur_offset;
        body.extend_from_slice(&b.raw_sigs);
        cur_offset += b.raw_sigs.len() as u64;

        meta_table.extend_from_slice(&b.start_index.to_le_bytes());
        meta_table.extend_from_slice(&b.entry_count.to_le_bytes());
        meta_table.extend_from_slice(&env_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.env_compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.env_uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&members_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.members_compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.members_uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&sigs_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.raw_sigs.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.prev_hash);
        meta_table.extend_from_slice(&b.tip_hash);
    }

    let patch_index_compressed =
        ket_lang::zstd_compress_block(&patch_index_raw, SEALED_ZSTD_LEVEL)?;
    let patch_index_offset = cur_offset;
    let patch_index_compressed_bytes = patch_index_compressed.len() as u64;
    let patch_index_raw_len =
        u32::try_from(patch_index_raw.len()).map_err(|_| "patch index overflow")?;
    body.extend_from_slice(&patch_index_compressed);
    cur_offset += patch_index_compressed_bytes;

    let block_index_offset = cur_offset;
    let mut buf = Vec::with_capacity(
        CS_HEADER_LEN + body.len() + meta_table.len() + ARCHIVE_FOOTER_LEN,
    );
    buf.extend_from_slice(KETL2_MAGIC);
    buf.extend_from_slice(&AUDIT_LOG_SCHEMA_VERSION_V2.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(total_member_patches as u32).to_le_bytes());
    buf.extend_from_slice(&(patch_index_offset as u32).to_le_bytes());
    buf.extend_from_slice(&patch_index_raw_len.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&meta_table);
    buf.extend_from_slice(&block_index_offset.to_le_bytes());
    let file_sha512 = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(KETL2_FOOTER_MAGIC);

    let envelope_index_bytes = meta_table.len() as u64;
    let framing_and_footer_bytes = (CS_HEADER_LEN + ARCHIVE_FOOTER_LEN) as u64;
    let envelope_total_bytes =
        total_raw_sigs + total_env_compressed + envelope_index_bytes + framing_and_footer_bytes;
    let member_total_bytes_excluding_envelope =
        total_members_compressed + patch_index_compressed_bytes;

    let accounting = ChangeSetArchiveAccounting {
        total_bytes: buf.len() as u64,
        raw_envelope_signature_bytes: total_raw_sigs,
        compressed_envelope_metadata_bytes: total_env_compressed,
        compressed_member_payload_bytes: total_members_compressed,
        envelope_index_bytes,
        patch_to_envelope_index_bytes: patch_index_compressed_bytes,
        framing_and_footer_bytes,
        envelope_total_bytes,
        member_total_bytes_excluding_envelope,
        change_set_count: entries.len(),
        total_member_patches,
        block_count: blocks.len(),
        total_signatures_count,
    };
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((buf, accounting, elapsed_us))
}

/// Cold-verify a sealed `KETL2` change-set archive: `SHA-512` footer, zstd decode, production
/// `ket_crypto::change_set::verify_atomic_change_set_crypto` (real `ML-DSA-87` envelope &
/// co-signature checks, full RFC 9162 `membersRootSha512` recomputation, and member invariants),
/// `ket-log-entry-v2:` hash chain via `AuditLogEntry::from_signed_change_set`, and full replay.
pub(super) fn cold_verify_change_set_archive(
    archive: &[u8],
    expected_repository: &RepositoryBinding,
    registry: &KeyRegistry,
    genesis: &SemanticGraph,
) -> Result<(SemanticGraph, Vec<LogEntryV2>, f64), String> {
    let start = Instant::now();
    if archive.len() < CS_HEADER_LEN + ARCHIVE_FOOTER_LEN {
        return Err("Truncated KETL2 archive".into());
    }
    if &archive[0..8] != KETL2_MAGIC {
        return Err("Invalid KETL2 magic".into());
    }
    let version = read_u32_le(archive, 8)?;
    if version != AUDIT_LOG_SCHEMA_VERSION_V2 {
        return Err(format!("Unsupported KETL2 schema version {version}"));
    }
    let footer_start = archive.len() - ARCHIVE_FOOTER_LEN;
    if &archive[footer_start + 72..footer_start + 80] != KETL2_FOOTER_MAGIC {
        return Err("Invalid KETL2 footer magic".into());
    }
    let declared_sha512 = &archive[footer_start + 8..footer_start + 72];
    let actual_sha512 = fast_sha512(&archive[..footer_start + 8]);
    if actual_sha512.as_slice() != declared_sha512 {
        return Err("KETL2 SHA-512 integrity check failed".into());
    }

    let entry_count = usize::try_from(read_u64_le(archive, 16)?).map_err(|_| "count overflow")?;
    let block_count = read_u32_le(archive, 24)? as usize;
    let declared_members = read_u32_le(archive, 28)? as usize;
    let patch_index_offset = read_u32_le(archive, 32)? as usize;
    let patch_index_raw_len = read_u32_le(archive, 36)? as usize;
    let block_index_offset =
        usize::try_from(read_u64_le(archive, footer_start)?).map_err(|_| "offset")?;
    if block_index_offset + block_count * CS_BLOCK_META_LEN != footer_start {
        return Err("KETL2 block index layout mismatch".into());
    }
    let patch_index_raw = ket_lang::zstd_decompress_block(
        &archive[patch_index_offset..block_index_offset],
        patch_index_raw_len,
    )?;
    if patch_index_raw.len() != declared_members * CS_PATCH_INDEX_ENTRY_LEN {
        return Err("KETL2 patch-to-envelope index size mismatch".into());
    }

    let no_cosigner_certs = BTreeMap::new();
    let mut entries = Vec::with_capacity(entry_count);
    let mut all_patches = Vec::with_capacity(declared_members);
    let mut expected_prev = PatchLogStore::genesis_hash();
    for b in 0..block_count {
        let base = block_index_offset + b * CS_BLOCK_META_LEN;
        let start_idx = read_u64_le(archive, base)? as usize;
        let count = read_u32_le(archive, base + 8)? as usize;
        let env_off = read_u64_le(archive, base + 12)? as usize;
        let env_compressed_bytes = read_u32_le(archive, base + 20)? as usize;
        let env_raw_bytes = read_u32_le(archive, base + 24)? as usize;
        let mem_off = read_u64_le(archive, base + 28)? as usize;
        let mem_compressed_bytes = read_u32_le(archive, base + 36)? as usize;
        let mem_raw_bytes = read_u32_le(archive, base + 40)? as usize;
        let sigs_off = read_u64_le(archive, base + 44)? as usize;
        let raw_sig_stream_bytes = read_u32_le(archive, base + 52)? as usize;
        let block_prev = hex::encode(&archive[base + 56..base + 120]);
        let block_tip = hex::encode(&archive[base + 120..base + 184]);
        if block_prev != expected_prev {
            return Err("KETL2 block hash chain broken".into());
        }

        let raw_env = ket_lang::zstd_decompress_block(
            &archive[env_off..env_off + env_compressed_bytes],
            env_raw_bytes,
        )?;
        let raw_mem = ket_lang::zstd_decompress_block(
            &archive[mem_off..mem_off + mem_compressed_bytes],
            mem_raw_bytes,
        )?;
        let raw_sigs = &archive[sigs_off..sigs_off + raw_sig_stream_bytes];

        let mut epos = 0usize;
        let mut mpos = 0usize;
        let mut spos = 0usize;
        let mut prev = block_prev;
        for offset in 0..count {
            let entry_sig_bytes = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let cosig_count = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let mut cosig_lens = Vec::with_capacity(cosig_count);
            for _ in 0..cosig_count {
                cosig_lens.push(read_u32_le(&raw_env, epos)? as usize);
                epos += 4;
            }
            let json_payload_bytes = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let mut envelope: ChangeSetEnvelope =
                serde_json::from_slice(&raw_env[epos..epos + json_payload_bytes])
                    .map_err(|e| format!("Decode KETL2 envelope: {e}"))?;
            epos += json_payload_bytes;

            let sig_slice = raw_sigs
                .get(spos..spos + entry_sig_bytes)
                .ok_or("Truncated KETL2 signature stream")?;
            spos += entry_sig_bytes;
            envelope.author_signature.signature_b64 = B64.encode(sig_slice);

            if envelope.cosignatures.len() != cosig_count {
                return Err("KETL2 cosignature count mismatch".into());
            }
            for (cosig, clen) in envelope.cosignatures.iter_mut().zip(cosig_lens) {
                let cslice = raw_sigs
                    .get(spos..spos + clen)
                    .ok_or("Truncated KETL2 cosignature stream")?;
                spos += clen;
                cosig.signature_b64 = B64.encode(cslice);
            }

            let mcount = read_u32_le(&raw_mem, mpos)? as usize;
            mpos += 4;
            let mut members = Vec::with_capacity(mcount);
            for expected_idx in 0..mcount {
                let member_index = read_u32_le(&raw_mem, mpos)?;
                mpos += 4;
                if member_index as usize != expected_idx {
                    return Err("KETL2 member index out of order".into());
                }
                let plen = read_u32_le(&raw_mem, mpos)? as usize;
                mpos += 4;
                let member: MemberPatchPayload =
                    serde_json::from_slice(&raw_mem[mpos..mpos + plen])
                        .map_err(|e| format!("Decode KETL2 member patch: {e}"))?;
                mpos += plen;
                members.push(member);
            }

            let signed = SignedChangeSet { envelope, members };
            verify_atomic_change_set_crypto(
                &signed,
                expected_repository,
                registry,
                None,
                &no_cosigner_certs,
                true,
                None,
            )
            .map_err(|e| e.to_string())?;

            for member in &signed.members {
                all_patches.push(member.to_causal_patch());
            }
            let index = start_idx + offset;
            let entry = build_log_entry_v2(index, &prev, signed)?;
            prev.clone_from(&entry.entry_hash);
            entries.push(entry);
        }
        if epos != raw_env.len() || mpos != raw_mem.len() || spos != raw_sigs.len() {
            return Err("KETL2 block trailing bytes detected".into());
        }
        if prev != block_tip {
            return Err("KETL2 block tip hash mismatch".into());
        }
        expected_prev = prev;
    }

    if all_patches.len() != declared_members {
        return Err("KETL2 total member count mismatch".into());
    }
    let replayed = replay_patches_sequentially(genesis, &all_patches)?;
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((replayed, entries, elapsed_us))
}

fn project_rust_map(graph: &SemanticGraph) -> Result<BTreeMap<String, String>, String> {
    let modules = RustLanguageAdapter.project(graph)?;
    let mut map = BTreeMap::new();
    for m in modules {
        map.insert(m.file_name, m.code);
    }
    Ok(map)
}

/// Deterministically verify that production `ket_crypto::change_set` produces byte-for-byte
/// identical digests, RFC 9162 Merkle roots, non-circular `changeSetId`, author signing payloads,
/// and inclusion proofs as `#387` commit `d6848f3:docs/change-sets/vectors/v1/vectors.json`.
pub(super) fn verify_spec_v1_alignment_vectors() -> Result<bool, String> {
    let repo_root = "a1".repeat(64);
    let repository = RepositoryBinding::from_genesis_root(repo_root).map_err(|e| e.to_string())?;
    let mut member_meta = BTreeMap::new();
    member_meta.insert("ket.operationId".to_owned(), "op-singleton-001".to_owned());
    let principal = Some(Principal {
        actor_id: "alice".to_owned(),
        actor_type: ket_core::ActorType::Agent,
        delegated_by: "operator-root".to_owned(),
        session_id: Some("sess-cs-v1-001".to_owned()),
    });
    let member = MemberPatchPayload {
        assumes: vec![],
        author: "alice".to_owned(),
        base_frontier: "F10".to_owned(),
        co_signed: false,
        goal_id: Some("goal-pricing-fix".to_owned()),
        intent: "Guard zero quantity in pricing".to_owned(),
        metadata: member_meta.clone(),
        mutates: vec![GraphOp::MutateBody {
            node_id: "fn_pricing_discount".to_owned(),
            new_body: "export function discount(q: number): number { return q <= 0 ? 0 : q * 5; }"
                .to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec!["p_9_root".to_owned()],
        patch_id: "p_10_alice".to_owned(),
        principal: principal.clone(),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec!["fn_pricing_discount".to_owned()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };

    let patch_digest = member_patch_digest(&member).map_err(|e| e.to_string())?;
    let patch_digest_hex = hex::encode(patch_digest);
    if patch_digest_hex
        != "1edcf0c22b3357f59b488f2eeb7ff9f3f479f67a622cf87200261fecc3955aa5fa0435fe0fe87a66bba39b00a877f125fc846e6d405caa9b0bd06b6c9a01141e"
    {
        return Err(format!("singleton_basic patchDigestSha512 mismatch: {patch_digest_hex}"));
    }

    let leaf = merkle_leaf_hash(0, &member.patch_id, &patch_digest);
    let root_hex = hex::encode(merkle_root(&[leaf]).map_err(|e| e.to_string())?);
    if root_hex
        != "66e5f07e218ab4dd2800fa12636d50cfd4baddb6dfe512ac8eb5cfb7d41cc6c6f4dd277942fae6e1be74642b5297690b03462aceab43c2aa48eaf754c0299f79"
    {
        return Err(format!("singleton_basic membersRootSha512 mismatch: {root_hex}"));
    }

    let header = ChangeSetHeader {
        application_constraints: ApplicationConstraints::atomic_default(false),
        author: "alice".to_owned(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        base_frontier: "F10".to_owned(),
        goal_id: Some("goal-pricing-fix".to_owned()),
        intent: "Fix zero-quantity discount guard".to_owned(),
        member_count: 1,
        members_root_sha512: root_hex,
        metadata: member_meta,
        parents: vec!["p_9_root".to_owned()],
        principal,
        protocol_version: PROTOCOL_VERSION,
        repository,
    };

    let header_sha = hex::encode(fast_sha512(&to_jcs_bytes(&header)?));
    if header_sha
        != "70e259cd7676d8c66dddea7ef3cdf95586e0f0b3f46d0ea01072dd9cb3099e8fec8b3789d88c7f4e1e658ee5ac1a243c0f1c2122f96bd1ec582910f9b613e487"
    {
        return Err(format!("singleton_basic canonicalHeaderSha512 mismatch: {header_sha}"));
    }

    let cs_id = derive_change_set_id(&header).map_err(|e| e.to_string())?;
    if cs_id
        != "cs1_f0433bfd56c13109b4d4ade6a39f035a71818124d2b8822e0a7690cfcb065dd79e5730bcddb285c986886fff9ae7bf3a40244fff51dfed40676cab9599b68797"
    {
        return Err(format!("singleton_basic changeSetId mismatch: {cs_id}"));
    }

    let sign_payload = author_signing_payload(&header).map_err(|e| e.to_string())?;
    let sign_sha = hex::encode(fast_sha512(&sign_payload));
    if sign_sha
        != "2021c7aba7b902a1ab31ea0a791f83a4c6e60458d6fefd82bd55251a3b873b3b923850c8dc17e3488bf3db8ab9705370100587e5522903ab0b12461a4cb0b87c"
    {
        return Err(format!("singleton_basic authorSigningPayloadSha512 mismatch: {sign_sha}"));
    }

    let five_leaves = [
        decode_archive_sha512_hex("32d95462130d00b2958bbd78cd4ed35fb204815c7d640c1d542d4ea29594700727a557e647a8aa32711627070db378104a9b7aad31b4239213a61074c2bf9afb")?,
        decode_archive_sha512_hex("5954a588c6c01ca9b9af4af40c88c93506003ee7d2683729cdff0c4445fe71d7e92ce905b19b66bfb88397bea955f249a6d2184f3e160b1bf657a6f5676f2338")?,
        decode_archive_sha512_hex("051368560bc3f4ed281ede9e87b67f58eb91e90ecca318b350b7de26c94c5b167fd9c782bc40cb879068c484f439eafc340d8deccdf5da7ea4f17ab57eb4c10b")?,
        decode_archive_sha512_hex("c9ad8a1c35ec19125becda28b725a155d4036e1d0fac8d3885d9a8e734e5d93a5803fb3a15c1ee62f0cd61de687c5111fc2e877ab4277df01f42f032eb52ca9d")?,
        decode_archive_sha512_hex("dda22e9171cdaded801c611d08515f4fdb59728d3343d518f2ef6670f755ec7f780880244ada5101f8a1c15d9d2a78b98b90f7a0b2d9b3f8570ceaf399e8b28a")?,
    ];
    let five_root = hex::encode(merkle_root(&five_leaves).map_err(|e| e.to_string())?);
    if five_root
        != "3980352cf19c48cd803b6279e7737f3784d137550ff013f7d6e11bb2045cdd4d8f34ad4445e3a11e1a940e5114ed89eeb2f4de2e4cb0f6e70e1a3562701c7561"
    {
        return Err(format!("multi_patch_5 RFC 9162 membersRootSha512 mismatch: {five_root}"));
    }
    let proof_4 = generate_inclusion_proof_from_leaves(&five_leaves, 4, "p_5", &"00".repeat(64))
        .map_err(|e| e.to_string())?;
    if proof_4.siblings.len() != 1
        || proof_4.siblings[0].side != MerkleSide::Left
        || proof_4.siblings[0].hash_sha512
            != "c18ab61c6f1c8e36a5b4c644d8599924f8b101d04f3fb40319b172995b5a2bd84837d9b5abda8facdd19127512f1f7f2bb17c1c3c80b6f12ab301a15af9186b7"
    {
        return Err("multi_patch_5 RFC 9162 leaf[4] inclusion proof mismatch".into());
    }

    Ok(true)
}

/// Verify selective revert of one member inside a retained change set, multi-actor causal excision
/// preserving original envelopes post-compaction, identical projected source output vs per-patch
/// signing, `#387` vector alignment, `#390` mixed audit-log integrity, and fail-closed tamper rejection.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_selective_revert_and_excision(
    genesis: &SemanticGraph,
    expected_repository: &RepositoryBinding,
    registry: &KeyRegistry,
    per_patch_archive: &[u8],
    cs_archive: &[u8],
    cs_entries_original: &[LogEntryV2],
    actor_clean: &ActorKeyPair,
    actor_bad: &ActorKeyPair,
    actor_tainted: &ActorKeyPair,
    multi_actor_genesis: &SemanticGraph,
    multi_actor_clean_patches: &[CausalPatch],
    multi_actor_bad_patches: &[CausalPatch],
    multi_actor_tainted_patches: &[CausalPatch],
) -> Result<RevertAndExcisionReport, String> {
    let spec_v1_vectors_aligned_ok = verify_spec_v1_alignment_vectors()?;
    let no_cosigner_certs = BTreeMap::new();

    let (_, pp_decoded, _) = cold_verify_per_patch_archive(per_patch_archive, registry, genesis)?;
    let (_, cs_decoded, _) =
        cold_verify_change_set_archive(cs_archive, expected_repository, registry, genesis)?;

    let decoded_audit_entries: Vec<AuditLogEntry> = cs_decoded
        .iter()
        .cloned()
        .map(AuditLogEntry::V2)
        .collect();
    let audit_integrity = verify_mixed_audit_log_integrity(
        &decoded_audit_entries,
        Some(expected_repository),
        Some(registry),
        None,
        None,
    );
    if !audit_integrity.ok {
        return Err(format!(
            "Mixed audit log integrity verification failed: {}",
            audit_integrity.errors.join("; ")
        ));
    }

    let first_cs = cs_decoded
        .first()
        .ok_or("Missing change set for selective revert verification")?;
    let revert_member_idx = usize::from(first_cs.members.len() > 1);
    let reverted_patch_id = first_cs.members[revert_member_idx].patch_id.clone();

    let mut pp_surviving_after_revert = Vec::new();
    for entry in &pp_decoded {
        if entry.patch.id != reverted_patch_id {
            pp_surviving_after_revert.push(entry.patch.clone());
        }
    }
    let pp_reverted_graph = replay_patches_sequentially(genesis, &pp_surviving_after_revert)?;

    let mut cs_surviving_after_revert = Vec::new();
    let mut proofs_verified = 0usize;
    let mut compact_proof_bundle_bytes = 0u64;
    let mut json_proof_bundle_bytes = 0u64;
    let mut envelope_preserved_post_compact = true;
    for (idx, entry) in cs_decoded.iter().enumerate() {
        envelope_preserved_post_compact &= entry.envelope == cs_entries_original[idx].envelope
            && verify_envelope_crypto(
                &entry.envelope,
                expected_repository,
                registry,
                None,
                &no_cosigner_certs,
                true,
                None,
            )
            .is_ok();
        let member_count = entry.envelope.header.member_count;
        for (m_idx, member) in entry.members.iter().enumerate() {
            if member.patch_id == reverted_patch_id {
                continue;
            }
            let proof = generate_inclusion_proof(entry, m_idx)?;
            let jcs_proof = to_jcs_bytes(&proof)?;
            let compact_proof = encode_compact_binary_proof(&proof, member_count)?;
            json_proof_bundle_bytes += jcs_proof.len() as u64;
            compact_proof_bundle_bytes += compact_proof.len() as u64;
            let (decoded_proof, decoded_count) = decode_compact_binary_proof(
                &compact_proof,
                member.patch_id.clone(),
                proof.patch_digest_sha512,
            )?;
            if decoded_count != member_count
                || verify_inclusion_proof(
                    member,
                    &decoded_proof,
                    member_count,
                    &entry.envelope.header.members_root_sha512,
                )
                .is_err()
            {
                return Err("Surviving member proof failed verification after selective revert".into());
            }
            proofs_verified += 1;
            cs_surviving_after_revert.push(member.to_causal_patch());
        }
    }
    let cs_reverted_graph = replay_patches_sequentially(genesis, &cs_surviving_after_revert)?;
    let selective_revert_ok = envelope_preserved_post_compact
        && pp_reverted_graph.merkle_root_hex() == cs_reverted_graph.merkle_root_hex()
        && project_rust_map(&pp_reverted_graph)? == project_rust_map(&cs_reverted_graph)?;

    let mut multi_reg = KeyRegistry::default();
    multi_reg.register_public_key(&actor_clean.actor_id, &actor_clean.public_key_b64);
    multi_reg.register_public_key(&actor_bad.actor_id, &actor_bad.public_key_b64);
    multi_reg.register_public_key(&actor_tainted.actor_id, &actor_tainted.public_key_b64);

    let mut pp_prev = PatchLogStore::genesis_hash();
    let mut pp_idx = 0usize;
    let (pp_a, _) =
        sign_per_patch_log(actor_clean, multi_actor_clean_patches, &mut pp_prev, &mut pp_idx)?;
    let (pp_b, _) =
        sign_per_patch_log(actor_bad, multi_actor_bad_patches, &mut pp_prev, &mut pp_idx)?;
    let (pp_c, _) = sign_per_patch_log(
        actor_tainted,
        multi_actor_tainted_patches,
        &mut pp_prev,
        &mut pp_idx,
    )?;
    let mut pp_all = Vec::new();
    pp_all.extend(pp_a);
    pp_all.extend(pp_b);
    pp_all.extend(pp_c);
    let pp_flat: Vec<CausalPatch> = pp_all.iter().map(|e| e.patch.clone()).collect();
    let pp_partition = partition_for_excision_with_base(
        Some(multi_actor_genesis),
        &pp_flat,
        &actor_bad.actor_id,
    );

    let multi_repo = repository_binding_from_genesis(multi_actor_genesis)?;
    let (signed_a, _) = sign_change_set(
        actor_clean,
        &multi_repo,
        "F0",
        vec![],
        "clean batch",
        "main",
        "immediate",
        multi_actor_clean_patches,
        None,
    )?;
    let (signed_b, _) = sign_change_set(
        actor_bad,
        &multi_repo,
        "F1",
        vec![],
        "compromised batch",
        "main",
        "immediate",
        multi_actor_bad_patches,
        None,
    )?;
    let (signed_c, _) = sign_change_set(
        actor_tainted,
        &multi_repo,
        "F2",
        vec![],
        "dependent batch",
        "main",
        "immediate",
        multi_actor_tainted_patches,
        None,
    )?;
    let mut cs_prev = PatchLogStore::genesis_hash();
    let mut cs_multi = Vec::new();
    for (idx, signed) in [signed_a, signed_b, signed_c].into_iter().enumerate() {
        let entry = build_log_entry_v2(idx, &cs_prev, signed)?;
        cs_prev.clone_from(&entry.entry_hash);
        cs_multi.push(entry);
    }
    let (cs_multi_archive, _, _) = encode_change_set_sealed_archive(&cs_multi)?;
    let (_, cs_multi_decoded, _) = cold_verify_change_set_archive(
        &cs_multi_archive,
        &multi_repo,
        &multi_reg,
        multi_actor_genesis,
    )?;
    let multi_audit_entries: Vec<AuditLogEntry> = cs_multi_decoded
        .iter()
        .cloned()
        .map(AuditLogEntry::V2)
        .collect();
    let multi_integrity = verify_mixed_audit_log_integrity(
        &multi_audit_entries,
        Some(&multi_repo),
        Some(&multi_reg),
        None,
        None,
    );
    if !multi_integrity.ok {
        return Err(format!(
            "Multi-actor audit log integrity failed: {}",
            multi_integrity.errors.join("; ")
        ));
    }

    let cs_flat: Vec<CausalPatch> = cs_multi_decoded
        .iter()
        .flat_map(|e| e.members.iter().map(MemberPatchPayload::to_causal_patch))
        .collect();
    let cs_partition = partition_for_excision_with_base(
        Some(multi_actor_genesis),
        &cs_flat,
        &actor_bad.actor_id,
    );

    let excised_ids: BTreeSet<String> = cs_partition
        .malicious
        .iter()
        .chain(cs_partition.tainted.iter())
        .cloned()
        .collect();
    let mut excision_envelope_preserved = true;
    let mut excision_compact_proof_bytes = 0u64;
    let mut excision_json_proof_bytes = 0u64;
    let mut cs_surviving_clean = Vec::new();
    for (idx, entry) in cs_multi_decoded.iter().enumerate() {
        excision_envelope_preserved &= entry.envelope == cs_multi[idx].envelope
            && verify_envelope_crypto(
                &entry.envelope,
                &multi_repo,
                &multi_reg,
                None,
                &no_cosigner_certs,
                true,
                None,
            )
            .is_ok();
        let member_count = entry.envelope.header.member_count;
        for (m_idx, member) in entry.members.iter().enumerate() {
            if excised_ids.contains(&member.patch_id) {
                continue;
            }
            let proof = generate_inclusion_proof(entry, m_idx)?;
            let jcs_proof = to_jcs_bytes(&proof)?;
            let compact_proof = encode_compact_binary_proof(&proof, member_count)?;
            excision_json_proof_bytes += jcs_proof.len() as u64;
            excision_compact_proof_bytes += compact_proof.len() as u64;
            let (decoded_proof, decoded_count) = decode_compact_binary_proof(
                &compact_proof,
                member.patch_id.clone(),
                proof.patch_digest_sha512,
            )?;
            if decoded_count != member_count
                || verify_inclusion_proof(
                    member,
                    &decoded_proof,
                    member_count,
                    &entry.envelope.header.members_root_sha512,
                )
                .is_err()
            {
                return Err("Clean member inclusion proof failed during actor excision".into());
            }
            cs_surviving_clean.push(member.to_causal_patch());
        }
    }

    let pp_clean_ids: BTreeSet<&str> = pp_partition.clean.iter().map(String::as_str).collect();
    let pp_surviving_clean: Vec<CausalPatch> = pp_flat
        .iter()
        .filter(|p| pp_clean_ids.contains(p.id.as_str()))
        .cloned()
        .collect();
    let pp_clean_graph = replay_patches_sequentially(multi_actor_genesis, &pp_surviving_clean)?;
    let cs_clean_graph = replay_patches_sequentially(multi_actor_genesis, &cs_surviving_clean)?;
    let actor_excision_ok = excision_envelope_preserved
        && pp_partition.malicious.len() == cs_partition.malicious.len()
        && pp_partition.tainted.len() == cs_partition.tainted.len()
        && pp_partition.clean.len() == cs_surviving_clean.len()
        && !cs_partition.malicious.is_empty()
        && !cs_partition.tainted.is_empty()
        && pp_clean_graph.merkle_root_hex() == cs_clean_graph.merkle_root_hex()
        && project_rust_map(&pp_clean_graph)? == project_rust_map(&cs_clean_graph)?;

    let mut tampered_archive = cs_archive.to_vec();
    let flip_pos = tampered_archive.len() / 2;
    tampered_archive[flip_pos] ^= 0x01;
    let archive_tamper_rejected =
        cold_verify_change_set_archive(&tampered_archive, expected_repository, registry, genesis)
            .is_err();

    let mut tampered_env = first_cs.envelope.clone();
    tampered_env.header.intent.push_str(" [tampered]");
    let env_tamper_rejected = verify_envelope_crypto(
        &tampered_env,
        expected_repository,
        registry,
        None,
        &no_cosigner_certs,
        true,
        None,
    )
    .is_err();

    let mut tampered_proof = generate_inclusion_proof(first_cs, 0)?;
    tampered_proof.patch_digest_sha512 = "0".repeat(128);
    let proof_tamper_rejected = verify_inclusion_proof(
        &first_cs.members[0],
        &tampered_proof,
        first_cs.envelope.header.member_count,
        &first_cs.envelope.header.members_root_sha512,
    )
    .is_err();

    Ok(RevertAndExcisionReport {
        selective_revert_ok,
        selective_revert_envelope_preserved_post_compact: envelope_preserved_post_compact,
        selective_revert_proofs_verified: proofs_verified,
        selective_revert_compact_proof_bundle_bytes: compact_proof_bundle_bytes,
        selective_revert_json_proof_bundle_bytes: json_proof_bundle_bytes,
        actor_excision_ok,
        actor_excision_envelope_preserved_post_compact: excision_envelope_preserved,
        actor_excision_excised_patches: cs_partition.malicious.len(),
        actor_excision_tainted_patches: cs_partition.tainted.len(),
        actor_excision_surviving_patches: cs_surviving_clean.len(),
        actor_excision_compact_proof_bundle_bytes: excision_compact_proof_bytes,
        actor_excision_json_proof_bundle_bytes: excision_json_proof_bytes,
        tamper_fail_closed_ok: archive_tamper_rejected && env_tamper_rejected && proof_tamper_rejected,
        spec_v1_vectors_aligned_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{Contract, NodeKind, SemanticNode};
    use ket_workspace::{write_log_pack_v2, LogPackV2Index};

    #[test]
    fn jcs_enforces_protocol_numeric_bounds_in_nested_fields() {
        for value in [9_007_199_254_740_992_i64, -9_007_199_254_740_992, i64::MIN] {
            assert!(to_jcs_bytes(&serde_json::json!({"items": [value]})).is_err());
        }
        assert!(to_jcs_bytes(&u64::MAX).is_err());
        assert!(to_jcs_bytes(&1.5).is_err());
        assert!(to_jcs_bytes(&[-9_007_199_254_740_991_i64, 9_007_199_254_740_991]).is_ok());
    }

    #[test]
    fn spec_v1_alignment_vectors_match_production_crypto() {
        assert!(verify_spec_v1_alignment_vectors().unwrap());
    }

    #[test]
    fn benchmark_signed_entries_round_trip_through_production_ketl2() {
        let genesis = SemanticGraph::new(vec![SemanticNode {
            id: "mod_000::compute_000".into(),
            module: "mod_000".into(),
            kind: NodeKind::Function,
            name: "compute_000".into(),
            language: "rs".into(),
            file_path: Some("src/mod_000.rs".into()),
            directive: None,
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "pub fn compute_000(x: i64) -> i64".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "pub fn @{self}(x: i64) -> i64 { x }".into(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }]);
        let repo = repository_binding_from_genesis(&genesis).unwrap();
        let author = ActorKeyPair::generate("bench-author").unwrap();
        let reviewer = ActorKeyPair::generate("bench-reviewer").unwrap();
        let mut registry = KeyRegistry::default();
        registry.register_public_key(&author.actor_id, &author.public_key_b64);
        registry.register_public_key(&reviewer.actor_id, &reviewer.public_key_b64);

        let patches: Vec<CausalPatch> = (0..3)
            .map(|i| CausalPatch {
                id: format!("p_roundtrip_{i}"),
                author: author.actor_id.clone(),
                intent: format!("Roundtrip patch {i}"),
                goal_id: None,
                base_frontier: "F0".into(),
                parents: vec![],
                assumes: vec![],
                mutates: vec![],
                witnesses: vec![],
                principal: None,
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
                metadata: BTreeMap::new(),
            })
            .collect();

        let (signed, _) = sign_change_set(
            &author,
            &repo,
            "F0",
            vec![],
            "Roundtrip test",
            "main",
            "immediate",
            &patches,
            Some(&reviewer),
        )
        .unwrap();
        let entry = build_log_entry_v2(0, &PatchLogStore::genesis_hash(), signed).unwrap();
        let audit_entries = vec![AuditLogEntry::V2(entry.clone())];

        let dir = tempfile::tempdir().unwrap();
        let klog_path = dir.path().join("log.klog");
        let written = write_log_pack_v2(&klog_path, &audit_entries).unwrap();
        assert_eq!(written.entry_count, 1);
        assert_eq!(
            written.accounting.total_bytes,
            written.accounting.envelope_total_bytes
                + written.accounting.member_total_bytes_excluding_envelope
        );

        let opened = LogPackV2Index::open(&klog_path).unwrap();
        let decoded = opened.read_all_entries().unwrap();
        assert_eq!(decoded, audit_entries);

        let integrity = verify_mixed_audit_log_integrity(
            &decoded,
            Some(&repo),
            Some(&registry),
            None,
            None,
        );
        assert!(integrity.ok, "integrity errors: {:?}", integrity.errors);

        let (env, member, proof) = opened
            .generate_inclusion_proof_for_patch("p_roundtrip_1")
            .unwrap()
            .unwrap();
        assert_eq!(env, entry.envelope);
        assert!(verify_inclusion_proof(
            &member,
            &proof,
            env.header.member_count,
            &env.header.members_root_sha512
        )
        .is_ok());
    }
}
