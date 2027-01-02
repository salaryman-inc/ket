//! Sealed, zstd-blocked, content-verified `KETL2` binary audit log archive (`.ket/log.klog`).
//!
//! Stores mixed legacy v1 (`ket-patch-v1:`) and v2 (`ket-change-set-v1`) audit logs losslessly
//! with raw decoded 4,627-byte FIPS 204 `ML-DSA-87` signatures outside zstd level-3 blocks,
//! separated compressed envelope and member payload streams, embedded bidirectional
//! `changeSetId` and `patchId` lookup indexes, leaf-hash tombstone preservation for
//! crypto-shredded confidential siblings, and trailing full-file `SHA-512` authentication.

use crate::log_pack::{decode_sha512_hex, read_u32_le, read_u64_le, write_log_pack_atomic};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::CausalPatch;
use ket_crypto::change_set::{
    decode_canonical_b64, jcs_encode, log_entry_v2_hash, reconstruct_root_with_tombstones,
    AuditLogEntry, ChangeSetEnvelope, ChangeSetErrorCode, ExcisedLeafTombstone, LogEntryV2,
    LogEntryV2Body, MemberInclusionProof, MemberPatchPayload, RetainedMember, ShreddedLogEntryV2,
    AUDIT_LOG_SCHEMA_VERSION_V2, CHANGE_SET_ID_PREFIX,
};
use ket_crypto::{fast_sha512, LogEntry, PatchLogStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub(crate) const KETL2_MAGIC: &[u8; 8] = b"KETL2\0\0\0";
const KETL2_FOOTER_MAGIC: &[u8; 8] = b"KTL2END\0";
const KETL2_SCHEMA_VERSION: u32 = 2;
const FLAG_ZSTD: u32 = 1;
const KETL2_HEADER_LEN: usize = 64;
const KETL2_BLOCK_META_LEN: usize = 184;
const KETL2_FOOTER_LEN: usize = 80;
const KETL2_CS_INDEX_ENTRY_LEN: usize = 84;
const KETL2_PATCH_INDEX_ENTRY_LEN: usize = 52;
const ENTRIES_PER_BLOCK: usize = 64;
const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
const ML_DSA_87_RAW_SIG_LEN: usize = 4_627;

const RECORD_KIND_V1: u8 = 0;
const RECORD_KIND_V2_FULL: u8 = 1;
const RECORD_KIND_V2_SHREDDED: u8 = 2;

const V1_FLAG_EXTERNAL_SIG: u8 = 1 << 0;
const V1_FLAG_EXTERNAL_COSIG: u8 = 1 << 1;
const V1_FLAG_EXPLICIT_HASH: u8 = 1 << 2;

const SLOT_PAYLOAD: u8 = 0;
const SLOT_TOMBSTONE: u8 = 1;

#[derive(Debug, Clone, Copy)]
struct Ketl2BlockMeta {
    start_index: u64,
    entry_count: u32,
    env_offset: u64,
    env_compressed_len: u32,
    env_uncompressed_len: u32,
    members_offset: u64,
    members_compressed_len: u32,
    members_uncompressed_len: u32,
    sigs_offset: u64,
    sigs_len: u32,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CsIndexRow {
    change_set_id_hash: [u8; 64],
    log_index: u64,
    block_id: u32,
    entry_offset_in_block: u32,
    member_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PatchIndexRow {
    patch_id_hash: [u8; 32],
    log_index: u64,
    block_id: u32,
    entry_offset_in_block: u32,
    member_index: u32,
}

/// Exact component byte breakdown for a sealed `KETL2` change-set archive (`#388` / `#390`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSetArchiveAccounting {
    pub total_bytes: u64,
    pub raw_envelope_signature_bytes: u64,
    pub compressed_envelope_metadata_bytes: u64,
    pub compressed_member_payload_bytes: u64,
    pub envelope_index_bytes: u64,
    pub patch_to_envelope_index_bytes: u64,
    pub framing_and_footer_bytes: u64,
    pub envelope_total_bytes: u64,
    pub member_total_bytes_excluding_envelope: u64,
    pub v1_entry_count: usize,
    pub v2_entry_count: usize,
    pub total_member_patches: usize,
    pub tombstoned_member_count: usize,
    pub block_count: usize,
    pub total_signatures_count: usize,
}

/// Summary returned when atomically writing a `KETL2` archive.
#[derive(Debug, Clone)]
pub struct WrittenLogPackV2 {
    pub entry_count: usize,
    pub file_sha512_hex: String,
    pub bytes_written: usize,
    pub accounting: ChangeSetArchiveAccounting,
}

/// Verified header, block table, and embedded bidirectional indexes for a `KETL2` archive.
#[derive(Debug, Clone)]
pub struct LogPackV2Index {
    pub path: PathBuf,
    pub entry_count: usize,
    pub v1_entry_count: usize,
    pub v2_entry_count: usize,
    pub total_member_patches: usize,
    pub file_sha512_hex: String,
    pub accounting: ChangeSetArchiveAccounting,
    flags: u32,
    blocks: Vec<Ketl2BlockMeta>,
    cs_index: Vec<CsIndexRow>,
    patch_index: Vec<PatchIndexRow>,
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| "Truncated KETL2 archive u16".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn is_canonical_b64(raw: &[u8], original: &str) -> bool {
    B64.encode(raw) == original
}

fn parse_change_set_id_raw(change_set_id: &str) -> Result<[u8; 64], String> {
    let hex_part = change_set_id
        .strip_prefix(CHANGE_SET_ID_PREFIX)
        .ok_or_else(|| format!("Invalid changeSetId prefix '{change_set_id}'"))?;
    decode_sha512_hex(hex_part)
}

fn hash_patch_id_prefix(patch_id: &str) -> [u8; 32] {
    let digest = fast_sha512(patch_id.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn encode_v2_stripped_envelope(
    envelope: &ChangeSetEnvelope,
    raw_sigs: &mut Vec<u8>,
    total_signatures_count: &mut usize,
) -> Result<(u32, Vec<u32>, Vec<u8>), String> {
    let mut stripped = envelope.clone();
    let author_raw = decode_canonical_b64(
        &stripped.author_signature.signature_b64,
        ML_DSA_87_RAW_SIG_LEN,
    )
    .map_err(|e| format!("Invalid author signature in {}: {e}", envelope.change_set_id))?;
    let sig_len = u32::try_from(author_raw.len()).map_err(|_| "Author signature length overflow")?;
    raw_sigs.extend_from_slice(&author_raw);
    *total_signatures_count += 1;
    stripped.author_signature.signature_b64.clear();

    let mut cosig_lens = Vec::with_capacity(stripped.cosignatures.len());
    for cosig in &mut stripped.cosignatures {
        let raw_csig = decode_canonical_b64(&cosig.signature_b64, ML_DSA_87_RAW_SIG_LEN)
            .map_err(|e| format!("Invalid cosignature in {}: {e}", envelope.change_set_id))?;
        cosig_lens
            .push(u32::try_from(raw_csig.len()).map_err(|_| "Cosignature length overflow")?);
        raw_sigs.extend_from_slice(&raw_csig);
        *total_signatures_count += 1;
        cosig.signature_b64.clear();
    }
    let env_jcs = jcs_encode(&stripped).map_err(|e| format!("JCS encode envelope: {e}"))?;
    Ok((sig_len, cosig_lens, env_jcs))
}

type EncodedKetl2Block = (Vec<u8>, u32, Vec<u8>, u32, Vec<u8>, Ketl2BlockMeta);

/// Encode and durably publish mixed v1/v2 `entries` into a verified `KETL2` archive.
pub fn write_log_pack_v2(
    path: &Path,
    entries: &[AuditLogEntry],
) -> Result<WrittenLogPackV2, String> {
    if entries.is_empty() {
        return Err("Cannot write an empty KETL2 sealed log archive".into());
    }
    let mut expected_prev = PatchLogStore::genesis_hash();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.index() != idx {
            return Err(format!(
                "Cannot seal KETL2 log: entry {idx} has mismatched index {}",
                entry.index()
            ));
        }
        if entry.prev_hash() != expected_prev {
            return Err(format!(
                "Cannot seal KETL2 log: entry {idx} prev_hash chain broken"
            ));
        }
        expected_prev = entry.entry_hash().to_string();
    }

    let chunks: Vec<&[AuditLogEntry]> = entries.chunks(ENTRIES_PER_BLOCK).collect();
    let block_count = chunks.len();
    let mut blocks_data: Vec<EncodedKetl2Block> = Vec::with_capacity(block_count);
    let mut cs_rows: Vec<CsIndexRow> = Vec::new();
    let mut patch_rows: Vec<PatchIndexRow> = Vec::new();

    let mut v1_entry_count = 0usize;
    let mut v2_entry_count = 0usize;
    let mut total_member_patches = 0usize;
    let mut tombstoned_member_count = 0usize;
    let mut total_signatures_count = 0usize;
    let mut total_env_compressed = 0u64;
    let mut total_members_compressed = 0u64;
    let mut total_raw_sigs = 0u64;

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let block_id = u32::try_from(chunk_idx).map_err(|_| "KETL2 block count overflow")?;
        let start_index = (chunk_idx * ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_sha512_hex(slice[0].prev_hash())?;
        let tip_hash = decode_sha512_hex(slice[slice.len() - 1].entry_hash())?;
        let mut raw_env = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_members = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_sigs = Vec::with_capacity(slice.len() * ML_DSA_87_RAW_SIG_LEN);

        for (entry_offset, entry) in slice.iter().enumerate() {
            let entry_offset_u32 =
                u32::try_from(entry_offset).map_err(|_| "Block entry offset overflow")?;
            match entry {
                AuditLogEntry::V1(v1) => {
                    v1_entry_count += 1;
                    raw_env.push(RECORD_KIND_V1);
                    let mut stripped = v1.patch.clone();
                    let mut entry_flags = 0u8;
                    let mut sig_len = 0u32;
                    let mut cosig_len = 0u32;

                    if let Some(sig) = stripped.signature.as_deref() {
                        if let Ok(decoded) = B64.decode(sig) {
                            if !decoded.is_empty() && is_canonical_b64(&decoded, sig) {
                                sig_len = u32::try_from(decoded.len())
                                    .map_err(|_| "V1 signature exceeds u32 length")?;
                                raw_sigs.extend_from_slice(&decoded);
                                total_signatures_count += 1;
                                stripped.signature = None;
                                entry_flags |= V1_FLAG_EXTERNAL_SIG;
                            }
                        }
                    }
                    if let Some(auth) = stripped.authorization.as_mut() {
                        if let Some(cosig) = auth.cosignature.as_deref() {
                            if let Ok(decoded) = B64.decode(cosig) {
                                if !decoded.is_empty() && is_canonical_b64(&decoded, cosig) {
                                    cosig_len = u32::try_from(decoded.len())
                                        .map_err(|_| "V1 cosignature exceeds u32 length")?;
                                    raw_sigs.extend_from_slice(&decoded);
                                    total_signatures_count += 1;
                                    auth.cosignature = None;
                                    entry_flags |= V1_FLAG_EXTERNAL_COSIG;
                                }
                            }
                        }
                    }

                    let computed = PatchLogStore::compute_entry_hash(&v1.prev_hash, &v1.patch)?;
                    let needs_explicit_hash = computed != v1.entry_hash;
                    if needs_explicit_hash {
                        entry_flags |= V1_FLAG_EXPLICIT_HASH;
                    }
                    let patch_json = serde_json::to_vec(&stripped)
                        .map_err(|e| format!("Serialize v1 patch {}: {e}", v1.patch.id))?;
                    let patch_json_len = u32::try_from(patch_json.len())
                        .map_err(|_| format!("V1 patch {} exceeds u32 length", v1.patch.id))?;

                    raw_env.push(entry_flags);
                    if (entry_flags & V1_FLAG_EXTERNAL_SIG) != 0 {
                        raw_env.extend_from_slice(&sig_len.to_le_bytes());
                    }
                    if (entry_flags & V1_FLAG_EXTERNAL_COSIG) != 0 {
                        raw_env.extend_from_slice(&cosig_len.to_le_bytes());
                    }
                    if needs_explicit_hash {
                        raw_env.extend_from_slice(&decode_sha512_hex(&v1.entry_hash)?);
                    }
                    raw_env.extend_from_slice(&patch_json_len.to_le_bytes());
                    raw_env.extend_from_slice(&patch_json);

                    patch_rows.push(PatchIndexRow {
                        patch_id_hash: hash_patch_id_prefix(&v1.patch.id),
                        log_index: v1.index as u64,
                        block_id,
                        entry_offset_in_block: entry_offset_u32,
                        member_index: 0,
                    });
                }
                AuditLogEntry::V2(v2) => {
                    v2_entry_count += 1;
                    let member_count = v2.envelope.header.member_count;
                    if v2.members.len() != member_count as usize {
                        return Err(format!(
                            "Cannot seal incomplete v2 entry {}: {} members != header {}",
                            v2.index,
                            v2.members.len(),
                            member_count
                        ));
                    }
                    let (sig_len, cosig_lens, env_jcs) = encode_v2_stripped_envelope(
                        &v2.envelope,
                        &mut raw_sigs,
                        &mut total_signatures_count,
                    )?;
                    raw_env.push(RECORD_KIND_V2_FULL);
                    raw_env.extend_from_slice(&sig_len.to_le_bytes());
                    let cosig_count = u32::try_from(cosig_lens.len())
                        .map_err(|_| "Cosignature count overflow")?;
                    raw_env.extend_from_slice(&cosig_count.to_le_bytes());
                    for clen in cosig_lens {
                        raw_env.extend_from_slice(&clen.to_le_bytes());
                    }
                    let env_len =
                        u32::try_from(env_jcs.len()).map_err(|_| "Envelope JCS length overflow")?;
                    raw_env.extend_from_slice(&env_len.to_le_bytes());
                    raw_env.extend_from_slice(&env_jcs);

                    raw_members.extend_from_slice(&member_count.to_le_bytes());
                    for (m_idx, member) in v2.members.iter().enumerate() {
                        let member_jcs = jcs_encode(member)
                            .map_err(|e| format!("JCS encode member {}: {e}", member.patch_id))?;
                        let mlen = u32::try_from(member_jcs.len())
                            .map_err(|_| "Member JCS length overflow")?;
                        raw_members.extend_from_slice(&mlen.to_le_bytes());
                        raw_members.extend_from_slice(&member_jcs);
                        patch_rows.push(PatchIndexRow {
                            patch_id_hash: hash_patch_id_prefix(&member.patch_id),
                            log_index: v2.index as u64,
                            block_id,
                            entry_offset_in_block: entry_offset_u32,
                            member_index: u32::try_from(m_idx)
                                .map_err(|_| "Member index overflow")?,
                        });
                        total_member_patches += 1;
                    }
                    cs_rows.push(CsIndexRow {
                        change_set_id_hash: parse_change_set_id_raw(&v2.envelope.change_set_id)?,
                        log_index: v2.index as u64,
                        block_id,
                        entry_offset_in_block: entry_offset_u32,
                        member_count,
                    });
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    v2_entry_count += 1;
                    let member_count = shredded.envelope.header.member_count;
                    if shredded.retained_members.len() + shredded.tombstones.len()
                        != member_count as usize
                    {
                        return Err(format!(
                            "Cannot seal inconsistent shredded v2 entry {}",
                            shredded.index
                        ));
                    }
                    let (sig_len, cosig_lens, env_jcs) = encode_v2_stripped_envelope(
                        &shredded.envelope,
                        &mut raw_sigs,
                        &mut total_signatures_count,
                    )?;
                    raw_env.push(RECORD_KIND_V2_SHREDDED);
                    raw_env.extend_from_slice(&decode_sha512_hex(&shredded.entry_hash)?);
                    raw_env.extend_from_slice(&sig_len.to_le_bytes());
                    let cosig_count = u32::try_from(cosig_lens.len())
                        .map_err(|_| "Cosignature count overflow")?;
                    raw_env.extend_from_slice(&cosig_count.to_le_bytes());
                    for clen in cosig_lens {
                        raw_env.extend_from_slice(&clen.to_le_bytes());
                    }
                    let env_len =
                        u32::try_from(env_jcs.len()).map_err(|_| "Envelope JCS length overflow")?;
                    raw_env.extend_from_slice(&env_len.to_le_bytes());
                    raw_env.extend_from_slice(&env_jcs);

                    let retained_map: BTreeMap<u32, &MemberPatchPayload> = shredded
                        .retained_members
                        .iter()
                        .map(|(i, m)| (*i, m))
                        .collect();
                    let tomb_map: BTreeMap<u32, &ExcisedLeafTombstone> =
                        shredded.tombstones.iter().map(|t| (t.index, t)).collect();
                    raw_members.extend_from_slice(&member_count.to_le_bytes());
                    for slot in 0..member_count {
                        if let Some(member) = retained_map.get(&slot) {
                            raw_members.push(SLOT_PAYLOAD);
                            let member_jcs = jcs_encode(member).map_err(|e| {
                                format!("JCS encode retained member {}: {e}", member.patch_id)
                            })?;
                            let mlen = u32::try_from(member_jcs.len())
                                .map_err(|_| "Member JCS length overflow")?;
                            raw_members.extend_from_slice(&mlen.to_le_bytes());
                            raw_members.extend_from_slice(&member_jcs);
                            patch_rows.push(PatchIndexRow {
                                patch_id_hash: hash_patch_id_prefix(&member.patch_id),
                                log_index: shredded.index as u64,
                                block_id,
                                entry_offset_in_block: entry_offset_u32,
                                member_index: slot,
                            });
                        } else if let Some(tomb) = tomb_map.get(&slot) {
                            raw_members.push(SLOT_TOMBSTONE);
                            raw_members.extend_from_slice(&decode_sha512_hex(&tomb.leaf_hash_sha512)?);
                            let reason_bytes = tomb.reason.as_deref().unwrap_or("").as_bytes();
                            let scope_bytes =
                                tomb.shredded_scope_id.as_deref().unwrap_or("").as_bytes();
                            let rlen = u16::try_from(reason_bytes.len())
                                .map_err(|_| "Tombstone reason exceeds u16")?;
                            let slen = u16::try_from(scope_bytes.len())
                                .map_err(|_| "Tombstone scope exceeds u16")?;
                            raw_members.extend_from_slice(&rlen.to_le_bytes());
                            raw_members.extend_from_slice(reason_bytes);
                            raw_members.extend_from_slice(&slen.to_le_bytes());
                            raw_members.extend_from_slice(scope_bytes);
                            tombstoned_member_count += 1;
                        } else {
                            return Err(format!(
                                "Shredded v2 entry {} missing slot {slot}",
                                shredded.index
                            ));
                        }
                        total_member_patches += 1;
                    }
                    cs_rows.push(CsIndexRow {
                        change_set_id_hash: parse_change_set_id_raw(
                            &shredded.envelope.change_set_id,
                        )?,
                        log_index: shredded.index as u64,
                        block_id,
                        entry_offset_in_block: entry_offset_u32,
                        member_count,
                    });
                }
            }
        }

        if raw_env.len() > MAX_UNCOMPRESSED_BLOCK_BYTES
            || raw_members.len() > MAX_UNCOMPRESSED_BLOCK_BYTES
        {
            return Err("KETL2 block exceeds maximum uncompressed size".into());
        }
        let env_uncompressed_len =
            u32::try_from(raw_env.len()).map_err(|_| "KETL2 env block overflow")?;
        let members_uncompressed_len =
            u32::try_from(raw_members.len()).map_err(|_| "KETL2 members block overflow")?;
        let env_compressed = ket_lang::zstd_compress_block(&raw_env, ZSTD_LEVEL)
            .map_err(|e| format!("zstd compress KETL2 env block: {e}"))?;
        let members_compressed = if raw_members.is_empty() {
            Vec::new()
        } else {
            ket_lang::zstd_compress_block(&raw_members, ZSTD_LEVEL)
                .map_err(|e| format!("zstd compress KETL2 members block: {e}"))?
        };
        let env_compressed_len =
            u32::try_from(env_compressed.len()).map_err(|_| "KETL2 compressed env overflow")?;
        let members_compressed_len = u32::try_from(members_compressed.len())
            .map_err(|_| "KETL2 compressed members overflow")?;
        let sigs_len = u32::try_from(raw_sigs.len()).map_err(|_| "KETL2 sigs overflow")?;

        total_env_compressed += u64::from(env_compressed_len);
        total_members_compressed += u64::from(members_compressed_len);
        total_raw_sigs += u64::from(sigs_len);

        let meta = Ketl2BlockMeta {
            start_index,
            entry_count: slice.len() as u32,
            env_offset: 0,
            env_compressed_len,
            env_uncompressed_len,
            members_offset: 0,
            members_compressed_len,
            members_uncompressed_len,
            sigs_offset: 0,
            sigs_len,
            prev_hash,
            tip_hash,
        };
        blocks_data.push((
            env_compressed,
            env_uncompressed_len,
            members_compressed,
            members_uncompressed_len,
            raw_sigs,
            meta,
        ));
    }

    cs_rows.sort_by(|a, b| {
        a.change_set_id_hash
            .cmp(&b.change_set_id_hash)
            .then_with(|| a.log_index.cmp(&b.log_index))
    });
    patch_rows.sort_by(|a, b| {
        a.patch_id_hash
            .cmp(&b.patch_id_hash)
            .then_with(|| a.log_index.cmp(&b.log_index))
            .then_with(|| a.member_index.cmp(&b.member_index))
    });

    let mut cs_index_raw = Vec::with_capacity(cs_rows.len() * KETL2_CS_INDEX_ENTRY_LEN);
    for row in &cs_rows {
        cs_index_raw.extend_from_slice(&row.change_set_id_hash);
        cs_index_raw.extend_from_slice(&row.log_index.to_le_bytes());
        cs_index_raw.extend_from_slice(&row.block_id.to_le_bytes());
        cs_index_raw.extend_from_slice(&row.entry_offset_in_block.to_le_bytes());
        cs_index_raw.extend_from_slice(&row.member_count.to_le_bytes());
    }
    let mut patch_index_raw = Vec::with_capacity(patch_rows.len() * KETL2_PATCH_INDEX_ENTRY_LEN);
    for row in &patch_rows {
        patch_index_raw.extend_from_slice(&row.patch_id_hash);
        patch_index_raw.extend_from_slice(&row.log_index.to_le_bytes());
        patch_index_raw.extend_from_slice(&row.block_id.to_le_bytes());
        patch_index_raw.extend_from_slice(&row.entry_offset_in_block.to_le_bytes());
        patch_index_raw.extend_from_slice(&row.member_index.to_le_bytes());
    }

    let cs_index_compressed = if cs_index_raw.is_empty() {
        Vec::new()
    } else {
        ket_lang::zstd_compress_block(&cs_index_raw, ZSTD_LEVEL)
            .map_err(|e| format!("zstd compress KETL2 cs_index: {e}"))?
    };
    let patch_index_compressed = if patch_index_raw.is_empty() {
        Vec::new()
    } else {
        ket_lang::zstd_compress_block(&patch_index_raw, ZSTD_LEVEL)
            .map_err(|e| format!("zstd compress KETL2 patch_index: {e}"))?
    };

    let mut cur_offset = KETL2_HEADER_LEN as u64;
    for (env_c, _, mem_c, _, raw_sigs, meta) in &mut blocks_data {
        meta.env_offset = cur_offset;
        cur_offset += env_c.len() as u64;
        meta.members_offset = cur_offset;
        cur_offset += mem_c.len() as u64;
        meta.sigs_offset = cur_offset;
        cur_offset += raw_sigs.len() as u64;
    }
    let cs_index_offset = cur_offset;
    cur_offset += cs_index_compressed.len() as u64;
    let patch_index_offset = cur_offset;
    cur_offset += patch_index_compressed.len() as u64;
    let block_index_offset = cur_offset;

    let cs_index_raw_len =
        u32::try_from(cs_index_raw.len()).map_err(|_| "KETL2 cs_index overflow")?;
    let patch_index_raw_len =
        u32::try_from(patch_index_raw.len()).map_err(|_| "KETL2 patch_index overflow")?;
    let total_size =
        (block_index_offset as usize) + block_count * KETL2_BLOCK_META_LEN + KETL2_FOOTER_LEN;

    let mut buf = Vec::with_capacity(total_size);
    buf.extend_from_slice(KETL2_MAGIC);
    buf.extend_from_slice(&KETL2_SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(block_count as u32).to_le_bytes());
    buf.extend_from_slice(&(v1_entry_count as u32).to_le_bytes());
    buf.extend_from_slice(&(v2_entry_count as u32).to_le_bytes());
    buf.extend_from_slice(&(total_member_patches as u32).to_le_bytes());
    buf.extend_from_slice(&cs_index_offset.to_le_bytes());
    buf.extend_from_slice(&cs_index_raw_len.to_le_bytes());
    buf.extend_from_slice(&patch_index_offset.to_le_bytes());
    buf.extend_from_slice(&patch_index_raw_len.to_le_bytes());
    debug_assert_eq!(buf.len(), KETL2_HEADER_LEN);

    for (env_c, _, mem_c, _, raw_sigs, _) in &blocks_data {
        buf.extend_from_slice(env_c);
        buf.extend_from_slice(mem_c);
        buf.extend_from_slice(raw_sigs);
    }
    buf.extend_from_slice(&cs_index_compressed);
    buf.extend_from_slice(&patch_index_compressed);

    for (_, _, _, _, _, meta) in &blocks_data {
        buf.extend_from_slice(&meta.start_index.to_le_bytes());
        buf.extend_from_slice(&meta.entry_count.to_le_bytes());
        buf.extend_from_slice(&meta.env_offset.to_le_bytes());
        buf.extend_from_slice(&meta.env_compressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.env_uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.members_offset.to_le_bytes());
        buf.extend_from_slice(&meta.members_compressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.members_uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.sigs_offset.to_le_bytes());
        buf.extend_from_slice(&meta.sigs_len.to_le_bytes());
        buf.extend_from_slice(&meta.prev_hash);
        buf.extend_from_slice(&meta.tip_hash);
    }

    buf.extend_from_slice(&block_index_offset.to_le_bytes());
    let file_sha512: [u8; 64] = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(KETL2_FOOTER_MAGIC);

    write_log_pack_atomic(path, &buf)?;

    let envelope_index_bytes =
        ((block_count * KETL2_BLOCK_META_LEN) + cs_index_compressed.len()) as u64;
    let patch_to_envelope_index_bytes = patch_index_compressed.len() as u64;
    let framing_and_footer_bytes = (KETL2_HEADER_LEN + KETL2_FOOTER_LEN) as u64;
    let envelope_total_bytes =
        total_raw_sigs + total_env_compressed + envelope_index_bytes + framing_and_footer_bytes;
    let member_total_bytes_excluding_envelope =
        total_members_compressed + patch_to_envelope_index_bytes;

    let accounting = ChangeSetArchiveAccounting {
        total_bytes: buf.len() as u64,
        raw_envelope_signature_bytes: total_raw_sigs,
        compressed_envelope_metadata_bytes: total_env_compressed,
        compressed_member_payload_bytes: total_members_compressed,
        envelope_index_bytes,
        patch_to_envelope_index_bytes,
        framing_and_footer_bytes,
        envelope_total_bytes,
        member_total_bytes_excluding_envelope,
        v1_entry_count,
        v2_entry_count,
        total_member_patches,
        tombstoned_member_count,
        block_count,
        total_signatures_count,
    };

    Ok(WrittenLogPackV2 {
        entry_count: entries.len(),
        file_sha512_hex: hex::encode(file_sha512),
        bytes_written: buf.len(),
        accounting,
    })
}

impl LogPackV2Index {
    /// Open and cryptographically authenticate a `KETL2` sealed audit log archive.
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < (KETL2_HEADER_LEN + KETL2_FOOTER_LEN) as u64 {
            return Err(format!("Truncated KETL2 archive {}", path.display()));
        }

        let mut header = [0u8; KETL2_HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &header[0..8] != KETL2_MAGIC {
            return Err(format!("Corrupt KETL2 archive {}: invalid magic", path.display()));
        }
        let version = read_u32_le(&header, 8)?;
        if version != KETL2_SCHEMA_VERSION {
            return Err(format!(
                "{}: Unsupported KETL2 schemaVersion {version}. Upgrade ket.",
                path.display()
            ));
        }
        let flags = read_u32_le(&header, 12)?;
        if (flags & !FLAG_ZSTD) != 0 {
            return Err(format!(
                "{}: Unsupported KETL2 flags {flags}. Upgrade ket.",
                path.display()
            ));
        }
        let entry_count_u64 = read_u64_le(&header, 16)?;
        let entry_count = usize::try_from(entry_count_u64)
            .map_err(|_| format!("KETL2 entry count overflow: {}", path.display()))?;
        let block_count = read_u32_le(&header, 24)? as usize;
        let v1_entry_count = read_u32_le(&header, 28)? as usize;
        let v2_entry_count = read_u32_le(&header, 32)? as usize;
        let total_member_patches = read_u32_le(&header, 36)? as usize;
        let cs_index_offset = read_u64_le(&header, 40)?;
        let cs_index_raw_len = read_u32_le(&header, 48)? as usize;
        let patch_index_offset = read_u64_le(&header, 52)?;
        let patch_index_raw_len = read_u32_le(&header, 60)? as usize;

        if v1_entry_count.saturating_add(v2_entry_count) != entry_count {
            return Err(format!(
                "Corrupt KETL2 archive {}: v1+v2 entry count mismatch",
                path.display()
            ));
        }

        file.seek(SeekFrom::Start(file_len - KETL2_FOOTER_LEN as u64))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut footer = [0u8; KETL2_FOOTER_LEN];
        file.read_exact(&mut footer)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &footer[72..80] != KETL2_FOOTER_MAGIC {
            return Err(format!(
                "Corrupt KETL2 archive {}: invalid footer magic",
                path.display()
            ));
        }
        let block_index_offset = read_u64_le(&footer, 0)?;
        let mut declared_sha512 = [0u8; 64];
        declared_sha512.copy_from_slice(&footer[8..72]);

        let table_bytes = (block_count as u64)
            .checked_mul(KETL2_BLOCK_META_LEN as u64)
            .ok_or_else(|| format!("Corrupt KETL2 archive {}: block table overflow", path.display()))?;
        let expected_end = block_index_offset
            .checked_add(table_bytes)
            .and_then(|v| v.checked_add(KETL2_FOOTER_LEN as u64))
            .ok_or_else(|| format!("Corrupt KETL2 archive {}: layout overflow", path.display()))?;
        if block_index_offset < KETL2_HEADER_LEN as u64
            || cs_index_offset < KETL2_HEADER_LEN as u64
            || patch_index_offset < cs_index_offset
            || block_index_offset < patch_index_offset
            || expected_end != file_len
        {
            return Err(format!(
                "Corrupt KETL2 archive {}: layout mismatch",
                path.display()
            ));
        }

        let hashed_len = file_len - (64 + 8);
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut hasher = Sha512::new();
        let mut remaining = hashed_len;
        let mut chunk = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(chunk.len() as u64)).unwrap_or(chunk.len());
            file.read_exact(&mut chunk[..to_read])
                .map_err(|e| format!("{}: {e}", path.display()))?;
            hasher.update(&chunk[..to_read]);
            remaining -= to_read as u64;
        }
        let actual_sha512: [u8; 64] = hasher.finalize().into();
        if actual_sha512 != declared_sha512 {
            return Err(format!(
                "SHA-512 checksum mismatch in KETL2 archive {}",
                path.display()
            ));
        }

        let cs_index_comp_len = usize::try_from(patch_index_offset - cs_index_offset)
            .map_err(|_| "KETL2 cs_index length overflow")?;
        let patch_index_comp_len = usize::try_from(block_index_offset - patch_index_offset)
            .map_err(|_| "KETL2 patch_index length overflow")?;

        let cs_index_raw = if cs_index_comp_len == 0 {
            if cs_index_raw_len != 0 {
                return Err(format!("Corrupt KETL2 cs_index in {}", path.display()));
            }
            Vec::new()
        } else {
            let mut comp = vec![0u8; cs_index_comp_len];
            file.seek(SeekFrom::Start(cs_index_offset))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            file.read_exact(&mut comp)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if (flags & FLAG_ZSTD) != 0 {
                ket_lang::zstd_decompress_block(&comp, cs_index_raw_len)
                    .map_err(|e| format!("Corrupt zstd KETL2 cs_index: {e}"))?
            } else {
                comp
            }
        };
        if cs_index_raw.len() != cs_index_raw_len
            || !cs_index_raw.len().is_multiple_of(KETL2_CS_INDEX_ENTRY_LEN)
            || cs_index_raw.len() / KETL2_CS_INDEX_ENTRY_LEN != v2_entry_count
        {
            return Err(format!(
                "Corrupt KETL2 archive {}: cs_index size mismatch",
                path.display()
            ));
        }
        let mut cs_index = Vec::with_capacity(v2_entry_count);
        for row_idx in 0..v2_entry_count {
            let base = row_idx * KETL2_CS_INDEX_ENTRY_LEN;
            let mut hash = [0u8; 64];
            hash.copy_from_slice(&cs_index_raw[base..base + 64]);
            cs_index.push(CsIndexRow {
                change_set_id_hash: hash,
                log_index: read_u64_le(&cs_index_raw, base + 64)?,
                block_id: read_u32_le(&cs_index_raw, base + 72)?,
                entry_offset_in_block: read_u32_le(&cs_index_raw, base + 76)?,
                member_count: read_u32_le(&cs_index_raw, base + 80)?,
            });
        }

        let patch_index_raw = if patch_index_comp_len == 0 {
            if patch_index_raw_len != 0 {
                return Err(format!("Corrupt KETL2 patch_index in {}", path.display()));
            }
            Vec::new()
        } else {
            let mut comp = vec![0u8; patch_index_comp_len];
            file.seek(SeekFrom::Start(patch_index_offset))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            file.read_exact(&mut comp)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if (flags & FLAG_ZSTD) != 0 {
                ket_lang::zstd_decompress_block(&comp, patch_index_raw_len)
                    .map_err(|e| format!("Corrupt zstd KETL2 patch_index: {e}"))?
            } else {
                comp
            }
        };
        if patch_index_raw.len() != patch_index_raw_len
            || !patch_index_raw
                .len()
                .is_multiple_of(KETL2_PATCH_INDEX_ENTRY_LEN)
        {
            return Err(format!(
                "Corrupt KETL2 archive {}: patch_index size mismatch",
                path.display()
            ));
        }
        let patch_row_count = patch_index_raw.len() / KETL2_PATCH_INDEX_ENTRY_LEN;
        let mut patch_index = Vec::with_capacity(patch_row_count);
        for row_idx in 0..patch_row_count {
            let base = row_idx * KETL2_PATCH_INDEX_ENTRY_LEN;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&patch_index_raw[base..base + 32]);
            patch_index.push(PatchIndexRow {
                patch_id_hash: hash,
                log_index: read_u64_le(&patch_index_raw, base + 32)?,
                block_id: read_u32_le(&patch_index_raw, base + 40)?,
                entry_offset_in_block: read_u32_le(&patch_index_raw, base + 44)?,
                member_index: read_u32_le(&patch_index_raw, base + 48)?,
            });
        }

        file.seek(SeekFrom::Start(block_index_offset))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut table_buf = vec![0u8; table_bytes as usize];
        file.read_exact(&mut table_buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;

        let mut blocks = Vec::with_capacity(block_count);
        let mut expected_start = 0u64;
        let mut expected_prev = decode_sha512_hex(&PatchLogStore::genesis_hash())?;
        let mut total_env_compressed = 0u64;
        let mut total_members_compressed = 0u64;
        let mut total_raw_sigs = 0u64;

        for i in 0..block_count {
            let base = i * KETL2_BLOCK_META_LEN;
            let start_index = read_u64_le(&table_buf, base)?;
            let count = read_u32_le(&table_buf, base + 8)?;
            let env_offset = read_u64_le(&table_buf, base + 12)?;
            let env_compressed_len = read_u32_le(&table_buf, base + 20)?;
            let env_uncompressed_len = read_u32_le(&table_buf, base + 24)?;
            let members_offset = read_u64_le(&table_buf, base + 28)?;
            let members_compressed_len = read_u32_le(&table_buf, base + 36)?;
            let members_uncompressed_len = read_u32_le(&table_buf, base + 40)?;
            let sigs_offset = read_u64_le(&table_buf, base + 44)?;
            let sigs_len = read_u32_le(&table_buf, base + 52)?;
            let mut prev_hash = [0u8; 64];
            prev_hash.copy_from_slice(&table_buf[base + 56..base + 120]);
            let mut tip_hash = [0u8; 64];
            tip_hash.copy_from_slice(&table_buf[base + 120..base + 184]);

            if start_index != expected_start || count == 0 {
                return Err(format!(
                    "Corrupt KETL2 archive {}: invalid block {i} index range",
                    path.display()
                ));
            }
            if prev_hash != expected_prev {
                return Err(format!(
                    "Corrupt KETL2 archive {}: broken block {i} hash chain",
                    path.display()
                ));
            }
            if env_uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES
                || members_uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES
            {
                return Err(format!(
                    "Corrupt KETL2 archive {}: block {i} exceeds max uncompressed limit",
                    path.display()
                ));
            }
            let env_end = env_offset
                .checked_add(u64::from(env_compressed_len))
                .ok_or_else(|| "KETL2 env offset overflow".to_string())?;
            let mem_end = members_offset
                .checked_add(u64::from(members_compressed_len))
                .ok_or_else(|| "KETL2 members offset overflow".to_string())?;
            let sigs_end = sigs_offset
                .checked_add(u64::from(sigs_len))
                .ok_or_else(|| "KETL2 sigs offset overflow".to_string())?;
            if env_offset < KETL2_HEADER_LEN as u64
                || env_end > cs_index_offset
                || members_offset < KETL2_HEADER_LEN as u64
                || mem_end > cs_index_offset
                || sigs_offset < KETL2_HEADER_LEN as u64
                || sigs_end > cs_index_offset
            {
                return Err(format!(
                    "Corrupt KETL2 archive {}: block {i} range out of bounds",
                    path.display()
                ));
            }
            total_env_compressed += u64::from(env_compressed_len);
            total_members_compressed += u64::from(members_compressed_len);
            total_raw_sigs += u64::from(sigs_len);

            expected_start += u64::from(count);
            expected_prev = tip_hash;
            blocks.push(Ketl2BlockMeta {
                start_index,
                entry_count: count,
                env_offset,
                env_compressed_len,
                env_uncompressed_len,
                members_offset,
                members_compressed_len,
                members_uncompressed_len,
                sigs_offset,
                sigs_len,
                prev_hash,
                tip_hash,
            });
        }
        if expected_start != entry_count_u64 {
            return Err(format!(
                "Corrupt KETL2 archive {}: block entry sum does not match header count",
                path.display()
            ));
        }

        let envelope_index_bytes = table_bytes + cs_index_comp_len as u64;
        let patch_to_envelope_index_bytes = patch_index_comp_len as u64;
        let framing_and_footer_bytes = (KETL2_HEADER_LEN + KETL2_FOOTER_LEN) as u64;
        let envelope_total_bytes =
            total_raw_sigs + total_env_compressed + envelope_index_bytes + framing_and_footer_bytes;
        let member_total_bytes_excluding_envelope =
            total_members_compressed + patch_to_envelope_index_bytes;
        let total_signatures_count = (total_raw_sigs as usize) / ML_DSA_87_RAW_SIG_LEN;
        let tombstoned_member_count = (v1_entry_count + total_member_patches)
            .saturating_sub(patch_row_count);

        let accounting = ChangeSetArchiveAccounting {
            total_bytes: file_len,
            raw_envelope_signature_bytes: total_raw_sigs,
            compressed_envelope_metadata_bytes: total_env_compressed,
            compressed_member_payload_bytes: total_members_compressed,
            envelope_index_bytes,
            patch_to_envelope_index_bytes,
            framing_and_footer_bytes,
            envelope_total_bytes,
            member_total_bytes_excluding_envelope,
            v1_entry_count,
            v2_entry_count,
            total_member_patches,
            tombstoned_member_count,
            block_count,
            total_signatures_count,
        };

        Ok(Self {
            path: path.to_path_buf(),
            entry_count,
            v1_entry_count,
            v2_entry_count,
            total_member_patches,
            file_sha512_hex: hex::encode(actual_sha512),
            accounting,
            flags,
            blocks,
            cs_index,
            patch_index,
        })
    }

    /// Return the tip `entry_hash` of the final sealed entry in hex.
    pub fn tip_hash_hex(&self) -> String {
        self.blocks
            .last()
            .map_or_else(PatchLogStore::genesis_hash, |b| hex::encode(b.tip_hash))
    }

    fn decode_block(
        &self,
        file: &mut File,
        meta: &Ketl2BlockMeta,
    ) -> Result<Vec<AuditLogEntry>, String> {
        let mut env_comp = vec![0u8; meta.env_compressed_len as usize];
        file.seek(SeekFrom::Start(meta.env_offset))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.read_exact(&mut env_comp)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let raw_env = if (self.flags & FLAG_ZSTD) != 0 {
            ket_lang::zstd_decompress_block(&env_comp, meta.env_uncompressed_len as usize)
                .map_err(|e| format!("Corrupt zstd KETL2 env block: {e}"))?
        } else {
            env_comp
        };
        if raw_env.len() != meta.env_uncompressed_len as usize {
            return Err(format!(
                "Corrupt KETL2 archive {}: env block uncompressed length mismatch",
                self.path.display()
            ));
        }

        let raw_members = if meta.members_compressed_len == 0 {
            if meta.members_uncompressed_len != 0 {
                return Err(format!(
                    "Corrupt KETL2 archive {}: members block length mismatch",
                    self.path.display()
                ));
            }
            Vec::new()
        } else {
            let mut mem_comp = vec![0u8; meta.members_compressed_len as usize];
            file.seek(SeekFrom::Start(meta.members_offset))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            file.read_exact(&mut mem_comp)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            let decoded = if (self.flags & FLAG_ZSTD) != 0 {
                ket_lang::zstd_decompress_block(&mem_comp, meta.members_uncompressed_len as usize)
                    .map_err(|e| format!("Corrupt zstd KETL2 members block: {e}"))?
            } else {
                mem_comp
            };
            if decoded.len() != meta.members_uncompressed_len as usize {
                return Err(format!(
                    "Corrupt KETL2 archive {}: members block uncompressed length mismatch",
                    self.path.display()
                ));
            }
            decoded
        };

        let mut raw_sigs = vec![0u8; meta.sigs_len as usize];
        if !raw_sigs.is_empty() {
            file.seek(SeekFrom::Start(meta.sigs_offset))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            file.read_exact(&mut raw_sigs)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
        }

        let mut epos = 0usize;
        let mut mpos = 0usize;
        let mut spos = 0usize;
        let mut prev_hash = hex::encode(meta.prev_hash);
        let mut entries = Vec::with_capacity(meta.entry_count as usize);

        for offset in 0..meta.entry_count as usize {
            let index = meta.start_index as usize + offset;
            let kind = *raw_env
                .get(epos)
                .ok_or_else(|| format!("Truncated KETL2 env block {}", self.path.display()))?;
            epos += 1;

            match kind {
                RECORD_KIND_V1 => {
                    let entry_flags = *raw_env.get(epos).ok_or_else(|| {
                        format!("Truncated KETL2 v1 flags {}", self.path.display())
                    })?;
                    epos += 1;
                    if (entry_flags
                        & !(V1_FLAG_EXTERNAL_SIG
                            | V1_FLAG_EXTERNAL_COSIG
                            | V1_FLAG_EXPLICIT_HASH))
                        != 0
                    {
                        return Err(format!(
                            "{}: Unsupported KETL2 v1 entry flags {entry_flags}. Upgrade ket.",
                            self.path.display()
                        ));
                    }
                    let external_sig = if (entry_flags & V1_FLAG_EXTERNAL_SIG) != 0 {
                        let len = read_u32_le(&raw_env, epos)? as usize;
                        epos += 4;
                        let sig_slice = raw_sigs.get(spos..spos + len).ok_or_else(|| {
                            format!("Truncated KETL2 v1 sig stream in {}", self.path.display())
                        })?;
                        spos += len;
                        Some(B64.encode(sig_slice))
                    } else {
                        None
                    };
                    let external_cosig = if (entry_flags & V1_FLAG_EXTERNAL_COSIG) != 0 {
                        let len = read_u32_le(&raw_env, epos)? as usize;
                        epos += 4;
                        let sig_slice = raw_sigs.get(spos..spos + len).ok_or_else(|| {
                            format!("Truncated KETL2 v1 cosig stream in {}", self.path.display())
                        })?;
                        spos += len;
                        Some(B64.encode(sig_slice))
                    } else {
                        None
                    };
                    let explicit_hash = if (entry_flags & V1_FLAG_EXPLICIT_HASH) != 0 {
                        let slice = raw_env.get(epos..epos + 64).ok_or_else(|| {
                            format!("Truncated KETL2 v1 explicit hash in {}", self.path.display())
                        })?;
                        epos += 64;
                        Some(hex::encode(slice))
                    } else {
                        None
                    };
                    let patch_json_len = read_u32_le(&raw_env, epos)? as usize;
                    epos += 4;
                    let patch_slice = raw_env.get(epos..epos + patch_json_len).ok_or_else(|| {
                        format!("Truncated KETL2 v1 patch in {}", self.path.display())
                    })?;
                    epos += patch_json_len;
                    let mut patch: CausalPatch = serde_json::from_slice(patch_slice)
                        .map_err(|e| format!("Corrupt KETL2 v1 patch: {e}"))?;
                    if let Some(sig) = external_sig {
                        patch.signature = Some(sig);
                    }
                    if let Some(cosig) = external_cosig {
                        let auth = patch
                            .authorization
                            .as_mut()
                            .ok_or("Corrupt KETL2 v1 entry: missing authorization")?;
                        auth.cosignature = Some(cosig);
                    }
                    let entry_hash = match explicit_hash {
                        Some(hash) => {
                            if !PatchLogStore::verify_entry_hash_matches(&prev_hash, &patch, &hash)?
                            {
                                return Err(format!(
                                    "Corrupt KETL2 v1 entry {index}: hash mismatch"
                                ));
                            }
                            hash
                        }
                        None => PatchLogStore::compute_entry_hash(&prev_hash, &patch)?,
                    };
                    entries.push(AuditLogEntry::V1(LogEntry {
                        index,
                        prev_hash: prev_hash.clone(),
                        entry_hash: entry_hash.clone(),
                        patch,
                    }));
                    prev_hash = entry_hash;
                }
                RECORD_KIND_V2_FULL => {
                    let envelope =
                        decode_v2_envelope(&raw_env, &mut epos, &raw_sigs, &mut spos)?;
                    let member_count = read_u32_le(&raw_members, mpos)?;
                    mpos += 4;
                    if member_count != envelope.header.member_count {
                        return Err(format!(
                            "Corrupt KETL2 v2 entry {index}: member count mismatch"
                        ));
                    }
                    let mut members = Vec::with_capacity(member_count as usize);
                    for _ in 0..member_count {
                        let mlen = read_u32_le(&raw_members, mpos)? as usize;
                        mpos += 4;
                        let mslice = raw_members.get(mpos..mpos + mlen).ok_or_else(|| {
                            format!("Truncated KETL2 member payload in {}", self.path.display())
                        })?;
                        mpos += mlen;
                        let member: MemberPatchPayload = serde_json::from_slice(mslice)
                            .map_err(|e| format!("Corrupt KETL2 member payload: {e}"))?;
                        members.push(member);
                    }
                    let body = LogEntryV2Body {
                        envelope: envelope.clone(),
                        index,
                        members: members.clone(),
                    };
                    let entry_hash = log_entry_v2_hash(&prev_hash, &body)
                        .map_err(|e| format!("KETL2 v2 hash failed at {index}: {e}"))?;
                    entries.push(AuditLogEntry::V2(LogEntryV2 {
                        schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
                        index,
                        prev_hash: prev_hash.clone(),
                        entry_hash: entry_hash.clone(),
                        envelope,
                        members,
                    }));
                    prev_hash = entry_hash;
                }
                RECORD_KIND_V2_SHREDDED => {
                    let hash_slice = raw_env.get(epos..epos + 64).ok_or_else(|| {
                        format!(
                            "Truncated KETL2 shredded entry hash in {}",
                            self.path.display()
                        )
                    })?;
                    epos += 64;
                    let entry_hash = hex::encode(hash_slice);
                    let envelope =
                        decode_v2_envelope(&raw_env, &mut epos, &raw_sigs, &mut spos)?;
                    let member_count = read_u32_le(&raw_members, mpos)?;
                    mpos += 4;
                    if member_count != envelope.header.member_count {
                        return Err(format!(
                            "Corrupt KETL2 shredded entry {index}: member count mismatch"
                        ));
                    }
                    let mut retained_members = Vec::new();
                    let mut tombstones = Vec::new();
                    for slot in 0..member_count {
                        let slot_kind = *raw_members.get(mpos).ok_or_else(|| {
                            format!("Truncated KETL2 shredded slot in {}", self.path.display())
                        })?;
                        mpos += 1;
                        match slot_kind {
                            SLOT_PAYLOAD => {
                                let mlen = read_u32_le(&raw_members, mpos)? as usize;
                                mpos += 4;
                                let mslice = raw_members.get(mpos..mpos + mlen).ok_or_else(|| {
                                    format!(
                                        "Truncated KETL2 shredded member payload in {}",
                                        self.path.display()
                                    )
                                })?;
                                mpos += mlen;
                                let member: MemberPatchPayload = serde_json::from_slice(mslice)
                                    .map_err(|e| format!("Corrupt KETL2 member payload: {e}"))?;
                                retained_members.push((slot, member));
                            }
                            SLOT_TOMBSTONE => {
                                let leaf_slice = raw_members.get(mpos..mpos + 64).ok_or_else(|| {
                                    format!(
                                        "Truncated KETL2 tombstone leaf in {}",
                                        self.path.display()
                                    )
                                })?;
                                mpos += 64;
                                let leaf_hash_sha512 = hex::encode(leaf_slice);
                                let rlen = read_u16_le(&raw_members, mpos)? as usize;
                                mpos += 2;
                                let rslice = raw_members.get(mpos..mpos + rlen).ok_or_else(|| {
                                    format!(
                                        "Truncated KETL2 tombstone reason in {}",
                                        self.path.display()
                                    )
                                })?;
                                mpos += rlen;
                                let reason = if rslice.is_empty() {
                                    None
                                } else {
                                    Some(
                                        std::str::from_utf8(rslice)
                                            .map_err(|e| format!("Invalid tombstone reason: {e}"))?
                                            .to_string(),
                                    )
                                };
                                let slen = read_u16_le(&raw_members, mpos)? as usize;
                                mpos += 2;
                                let sslice = raw_members.get(mpos..mpos + slen).ok_or_else(|| {
                                    format!(
                                        "Truncated KETL2 tombstone scope in {}",
                                        self.path.display()
                                    )
                                })?;
                                mpos += slen;
                                let shredded_scope_id = if sslice.is_empty() {
                                    None
                                } else {
                                    Some(
                                        std::str::from_utf8(sslice)
                                            .map_err(|e| format!("Invalid tombstone scope: {e}"))?
                                            .to_string(),
                                    )
                                };
                                tombstones.push(ExcisedLeafTombstone {
                                    index: slot,
                                    leaf_hash_sha512,
                                    reason,
                                    shredded_scope_id,
                                });
                            }
                            other => {
                                return Err(format!(
                                    "{}: Unsupported KETL2 slot kind {other}. Upgrade ket.",
                                    self.path.display()
                                ));
                            }
                        }
                    }
                    let placeholder_retained: Vec<RetainedMember> = retained_members
                        .iter()
                        .map(|(slot, member)| RetainedMember {
                            inclusion_proof: MemberInclusionProof {
                                index: *slot,
                                patch_digest_sha512: String::new(),
                                patch_id: member.patch_id.clone(),
                                siblings: Vec::new(),
                            },
                            index: *slot,
                            member: member.clone(),
                        })
                        .collect();
                    let root = reconstruct_root_with_tombstones(
                        member_count,
                        &placeholder_retained,
                        &tombstones,
                    )
                    .map_err(|e| format!("Corrupt KETL2 shredded root at {index}: {e}"))?;
                    if root != envelope.header.members_root_sha512 {
                        return Err(format!(
                            "Corrupt KETL2 shredded entry {index}: {}",
                            ChangeSetErrorCode::MembersRootMismatch.as_code()
                        ));
                    }
                    entries.push(AuditLogEntry::V2Shredded(ShreddedLogEntryV2 {
                        schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
                        index,
                        prev_hash: prev_hash.clone(),
                        entry_hash: entry_hash.clone(),
                        envelope,
                        retained_members,
                        tombstones,
                    }));
                    prev_hash = entry_hash;
                }
                other => {
                    return Err(format!(
                        "{}: Unsupported KETL2 record kind {other}. Upgrade ket.",
                        self.path.display()
                    ));
                }
            }
        }

        if epos != raw_env.len() || mpos != raw_members.len() || spos != raw_sigs.len() {
            return Err(format!(
                "Corrupt KETL2 archive {}: trailing bytes in block",
                self.path.display()
            ));
        }
        if prev_hash != hex::encode(meta.tip_hash) {
            return Err(format!(
                "Corrupt KETL2 archive {}: block tip hash mismatch",
                self.path.display()
            ));
        }
        Ok(entries)
    }

    /// Decode all mixed v1/v2 audit entries from this `KETL2` archive.
    pub fn read_all_entries(&self) -> Result<Vec<AuditLogEntry>, String> {
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut out = Vec::with_capacity(self.entry_count);
        for meta in &self.blocks {
            out.extend(self.decode_block(&mut file, meta)?);
        }
        Ok(out)
    }

    /// Decode only the single block containing `log_index` and return that entry.
    pub fn read_entry_by_index(&self, log_index: usize) -> Result<Option<AuditLogEntry>, String> {
        if log_index >= self.entry_count {
            return Ok(None);
        }
        let block_idx = self
            .blocks
            .binary_search_by(|b| {
                let start = b.start_index as usize;
                let end = start + b.entry_count as usize;
                if log_index < start {
                    std::cmp::Ordering::Greater
                } else if log_index >= end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .map_err(|_| format!("KETL2 index {log_index} out of block bounds"))?;
        let meta = &self.blocks[block_idx];
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let block_entries = self.decode_block(&mut file, meta)?;
        Ok(block_entries.into_iter().nth(log_index - meta.start_index as usize))
    }

    /// Look up a v2 change set by `changeSetId` via the embedded `cs_index` (`O(log C)` + single block decode).
    pub fn lookup_by_change_set_id(
        &self,
        change_set_id: &str,
    ) -> Result<Option<AuditLogEntry>, String> {
        let Ok(target_hash) = parse_change_set_id_raw(change_set_id) else {
            return Ok(None);
        };
        let pos = self
            .cs_index
            .partition_point(|row| row.change_set_id_hash < target_hash);
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut idx = pos;
        while let Some(row) = self.cs_index.get(idx) {
            if row.change_set_id_hash != target_hash {
                break;
            }
            let meta = self.blocks.get(row.block_id as usize).ok_or_else(|| {
                format!(
                    "Corrupt KETL2 cs_index block_id {} in {}",
                    row.block_id,
                    self.path.display()
                )
            })?;
            let entries = self.decode_block(&mut file, meta)?;
            if let Some(entry) = entries.into_iter().nth(row.entry_offset_in_block as usize) {
                if entry.change_set_id() == Some(change_set_id) {
                    return Ok(Some(entry));
                }
            }
            idx += 1;
        }
        Ok(None)
    }

    /// Look up a patch (v1 or v2 member) by `patchId` via the embedded `patch_index`
    /// (`O(log P)` + single block decode), returning `(entry, member_index)`.
    pub fn lookup_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<(AuditLogEntry, u32)>, String> {
        let target_hash = hash_patch_id_prefix(patch_id);
        let pos = self
            .patch_index
            .partition_point(|row| row.patch_id_hash < target_hash);
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut idx = pos;
        while let Some(row) = self.patch_index.get(idx) {
            if row.patch_id_hash != target_hash {
                break;
            }
            let meta = self.blocks.get(row.block_id as usize).ok_or_else(|| {
                format!(
                    "Corrupt KETL2 patch_index block_id {} in {}",
                    row.block_id,
                    self.path.display()
                )
            })?;
            let entries = self.decode_block(&mut file, meta)?;
            if let Some(entry) = entries.into_iter().nth(row.entry_offset_in_block as usize) {
                match &entry {
                    AuditLogEntry::V1(v1) if v1.patch.id == patch_id => {
                        return Ok(Some((entry, 0)));
                    }
                    AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_)
                        if entry
                            .member_at(row.member_index)
                            .is_some_and(|m| m.patch_id == patch_id) =>
                    {
                        return Ok(Some((entry, row.member_index)));
                    }
                    AuditLogEntry::V1(_)
                    | AuditLogEntry::V2(_)
                    | AuditLogEntry::V2Shredded(_) => {}
                }
            }
            idx += 1;
        }
        Ok(None)
    }

    /// Reconstruct an on-demand RFC 9162 [`MemberInclusionProof`] for `patch_id` by decoding
    /// only its containing block (zero proofs duplicated on disk).
    pub fn generate_inclusion_proof_for_patch(
        &self,
        patch_id: &str,
    ) -> Result<Option<(ChangeSetEnvelope, MemberPatchPayload, MemberInclusionProof)>, String> {
        let Some((entry, member_index)) = self.lookup_by_patch_id(patch_id)? else {
            return Ok(None);
        };
        let Some(envelope) = entry.envelope().cloned() else {
            return Ok(None);
        };
        let Some(member) = entry.member_at(member_index).cloned() else {
            return Ok(None);
        };
        let proof = entry
            .generate_inclusion_proof(member_index)
            .map_err(|e| e.to_string())?;
        Ok(Some((envelope, member, proof)))
    }

    /// Return the block index and within-block offset for a sealed `log_index`.
    pub fn block_location_for_log_index(&self, log_index: usize) -> Option<(u32, u32)> {
        if log_index >= self.entry_count {
            return None;
        }
        let block_idx = self
            .blocks
            .binary_search_by(|b| {
                let start = b.start_index as usize;
                let end = start + b.entry_count as usize;
                if log_index < start {
                    std::cmp::Ordering::Greater
                } else if log_index >= end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()?;
        let start = self.blocks[block_idx].start_index as usize;
        Some((block_idx as u32, (log_index - start) as u32))
    }

    /// Return all indexed `log_index` entries for a set of indices using minimal block reads.
    pub fn read_entries_by_index(
        &self,
        indices: &BTreeSet<usize>,
    ) -> Result<BTreeMap<usize, AuditLogEntry>, String> {
        if indices.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut needed_blocks: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &idx in indices {
            if let Some((block_idx, _)) = self.block_location_for_log_index(idx) {
                needed_blocks.entry(block_idx as usize).or_default().push(idx);
            }
        }
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut out = BTreeMap::new();
        for (block_idx, wanted) in needed_blocks {
            let meta = &self.blocks[block_idx];
            let block_entries = self.decode_block(&mut file, meta)?;
            let start = meta.start_index as usize;
            for idx in wanted {
                if let Some(entry) = block_entries.get(idx - start) {
                    out.insert(idx, entry.clone());
                }
            }
        }
        Ok(out)
    }
}

fn decode_v2_envelope(
    raw_env: &[u8],
    epos: &mut usize,
    raw_sigs: &[u8],
    spos: &mut usize,
) -> Result<ChangeSetEnvelope, String> {
    let sig_len = read_u32_le(raw_env, *epos)? as usize;
    *epos += 4;
    let cosig_count = read_u32_le(raw_env, *epos)? as usize;
    *epos += 4;
    let mut cosig_lens = Vec::with_capacity(cosig_count);
    for _ in 0..cosig_count {
        cosig_lens.push(read_u32_le(raw_env, *epos)? as usize);
        *epos += 4;
    }
    let env_len = read_u32_le(raw_env, *epos)? as usize;
    *epos += 4;
    let env_slice = raw_env
        .get(*epos..*epos + env_len)
        .ok_or("Truncated KETL2 envelope payload")?;
    *epos += env_len;
    let mut envelope: ChangeSetEnvelope =
        serde_json::from_slice(env_slice).map_err(|e| format!("Corrupt KETL2 envelope: {e}"))?;

    let sig_slice = raw_sigs
        .get(*spos..*spos + sig_len)
        .ok_or("Truncated KETL2 author signature stream")?;
    *spos += sig_len;
    envelope.author_signature.signature_b64 = B64.encode(sig_slice);

    if envelope.cosignatures.len() != cosig_count {
        return Err("Corrupt KETL2 cosignature count mismatch".into());
    }
    for (cosig, clen) in envelope.cosignatures.iter_mut().zip(cosig_lens) {
        let cslice = raw_sigs
            .get(*spos..*spos + clen)
            .ok_or("Truncated KETL2 cosignature stream")?;
        *spos += clen;
        cosig.signature_b64 = B64.encode(cslice);
    }
    Ok(envelope)
}
