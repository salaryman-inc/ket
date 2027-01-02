//! Sealed, zstd-blocked, content-verified binary audit log archive (`.ket/log.klog`).
//!
//! Stores committed [`LogEntry`] prefixes losslessly while eliminating Base64 inflation on
//! FIPS 204 ML-DSA-87 signatures (storing raw decoded signature bytes uncompressed outside
//! zstd blocks), compressing repetitive JSON patch metadata with zstd across fixed-size
//! blocks, eliding deterministic `prev_hash`/`entry_hash` hex strings while preserving exact
//! legacy `targetEnv` hashes, protecting the entire file with a trailing `SHA-512` digest,
//! enforcing fail-closed `schemaVersion` checking, and supporting crash-safe overlap recovery
//! with the active append-only `.ket/log.jsonl` tail.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::CausalPatch;
use ket_crypto::persistence::{
    ensure_directory, parse_json_lines_slice, read_json_lines, sync_directory, WorkspaceLock,
};
use ket_crypto::{fast_sha512, LogEntry, PatchLogStore, SealedLogLoader};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Filename of the sealed compact audit log archive stored directly under `.ket/`.
pub(crate) const LOG_PACK_FILE: &str = "log.klog";

const LOG_PACK_MAGIC: &[u8; 8] = b"KETL1\0\0\0";
const LOG_PACK_FOOTER_MAGIC: &[u8; 8] = b"KTL1END\0";
const LOG_PACK_SCHEMA_VERSION: u32 = 1;
const FLAG_ZSTD: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 4 + 8 + 4 + 4;
const BLOCK_META_LEN: usize = 8 + 4 + 8 + 4 + 4 + 8 + 4 + 64 + 64;
const FOOTER_LEN: usize = 8 + 64 + 8;
const ENTRIES_PER_BLOCK: usize = 64;
const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;

const ENTRY_FLAG_EXTERNAL_SIG: u8 = 1 << 0;
const ENTRY_FLAG_EXTERNAL_COSIG: u8 = 1 << 1;
const ENTRY_FLAG_EXPLICIT_HASH: u8 = 1 << 2;

#[derive(Debug, Clone, Copy)]
struct LogBlockMeta {
    start_index: u64,
    entry_count: u32,
    payload_offset: u64,
    payload_compressed_len: u32,
    payload_uncompressed_len: u32,
    sigs_offset: u64,
    sigs_len: u32,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
}

/// Verified header and block index for a `.ket/log.klog` sealed audit log archive.
#[derive(Debug, Clone)]
pub struct LogPackIndex {
    pub(crate) path: PathBuf,
    pub(crate) entry_count: usize,
    pub(crate) file_sha512_hex: String,
    flags: u32,
    blocks: Vec<LogBlockMeta>,
}

/// Summary returned when atomically writing a `.ket/log.klog` archive.
#[derive(Debug, Clone)]
pub(crate) struct WrittenLogPack {
    pub(crate) entry_count: usize,
    pub(crate) file_sha512_hex: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) bytes_written: usize,
}

pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated log archive".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated log archive".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub(crate) fn decode_sha512_hex(hex_str: &str) -> Result<[u8; 64], String> {
    if hex_str.len() != 128 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid SHA-512 hash '{hex_str}'"));
    }
    let decoded = hex::decode(hex_str).map_err(|e| format!("Invalid SHA-512 hex: {e}"))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn is_canonical_b64(raw: &[u8], original: &str) -> bool {
    B64.encode(raw) == original
}

pub(crate) fn write_log_pack_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_directory(dir)?;
    let err = |e: io::Error| format!("Atomic log pack write {}: {e}", path.display());
    let mut tmp = tempfile::Builder::new()
        .prefix(".ket-log-tmp-")
        .tempfile_in(dir)
        .map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    tmp.write_all(bytes).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    let sibling = tmp.into_temp_path().keep().map_err(|e| err(e.error))?;
    if let Err(e) = fs::rename(&sibling, path) {
        let _ = fs::remove_file(&sibling);
        return Err(err(e));
    }
    sync_directory(dir)
}

/// Encode and durably publish `entries` into a verified `KETL1` sealed audit log archive.
pub(crate) fn write_log_pack(path: &Path, entries: &[LogEntry]) -> Result<WrittenLogPack, String> {
    if entries.is_empty() {
        return Err("Cannot write an empty sealed log archive".into());
    }
    let mut expected_prev = PatchLogStore::genesis_hash();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.index != idx {
            return Err(format!(
                "Cannot seal log: entry {idx} has mismatched index {}",
                entry.index
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!("Cannot seal log: entry {idx} prev_hash chain broken"));
        }
        expected_prev.clone_from(&entry.entry_hash);
    }

    let chunks: Vec<&[LogEntry]> = entries.chunks(ENTRIES_PER_BLOCK).collect();
    let block_count = chunks.len();
    let mut blocks_data: Vec<(Vec<u8>, u32, Vec<u8>, LogBlockMeta)> =
        Vec::with_capacity(block_count);

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let start_index = (chunk_idx * ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_sha512_hex(&slice[0].prev_hash)?;
        let tip_hash = decode_sha512_hex(&slice[slice.len() - 1].entry_hash)?;
        let mut raw_payload = Vec::with_capacity(slice.len() * 512);
        let mut raw_sigs = Vec::with_capacity(slice.len() * 4627);

        for entry in *slice {
            let mut stripped = entry.patch.clone();
            let mut entry_flags = 0u8;
            let mut sig_len = 0u32;
            let mut cosig_len = 0u32;

            if let Some(sig) = stripped.signature.as_deref() {
                if let Ok(decoded) = B64.decode(sig) {
                    if !decoded.is_empty() && is_canonical_b64(&decoded, sig) {
                        sig_len = u32::try_from(decoded.len())
                            .map_err(|_| "Signature exceeds u32 length".to_string())?;
                        raw_sigs.extend_from_slice(&decoded);
                        stripped.signature = None;
                        entry_flags |= ENTRY_FLAG_EXTERNAL_SIG;
                    }
                }
            }
            if let Some(auth) = stripped.authorization.as_mut() {
                if let Some(cosig) = auth.cosignature.as_deref() {
                    if let Ok(decoded) = B64.decode(cosig) {
                        if !decoded.is_empty() && is_canonical_b64(&decoded, cosig) {
                            cosig_len = u32::try_from(decoded.len())
                                .map_err(|_| "Co-signature exceeds u32 length".to_string())?;
                            raw_sigs.extend_from_slice(&decoded);
                            auth.cosignature = None;
                            entry_flags |= ENTRY_FLAG_EXTERNAL_COSIG;
                        }
                    }
                }
            }

            let computed = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch)?;
            let needs_explicit_hash = computed != entry.entry_hash;
            if needs_explicit_hash {
                entry_flags |= ENTRY_FLAG_EXPLICIT_HASH;
            }

            let patch_json = serde_json::to_vec(&stripped)
                .map_err(|e| format!("Serialize sealed log patch {}: {e}", entry.patch.id))?;
            let patch_json_len = u32::try_from(patch_json.len())
                .map_err(|_| format!("Patch {} exceeds u32 length", entry.patch.id))?;

            raw_payload.push(entry_flags);
            if (entry_flags & ENTRY_FLAG_EXTERNAL_SIG) != 0 {
                raw_payload.extend_from_slice(&sig_len.to_le_bytes());
            }
            if (entry_flags & ENTRY_FLAG_EXTERNAL_COSIG) != 0 {
                raw_payload.extend_from_slice(&cosig_len.to_le_bytes());
            }
            if needs_explicit_hash {
                let explicit = decode_sha512_hex(&entry.entry_hash)?;
                raw_payload.extend_from_slice(&explicit);
            }
            raw_payload.extend_from_slice(&patch_json_len.to_le_bytes());
            raw_payload.extend_from_slice(&patch_json);
        }

        if raw_payload.len() > MAX_UNCOMPRESSED_BLOCK_BYTES {
            return Err("Sealed log block exceeds maximum uncompressed size".into());
        }
        let uncompressed_len = u32::try_from(raw_payload.len())
            .map_err(|_| "Sealed log block exceeds u32 length".to_string())?;
        let compressed = ket_lang::zstd_compress_block(&raw_payload, ZSTD_LEVEL)
            .map_err(|e| format!("zstd compress sealed log block: {e}"))?;
        let compressed_len = u32::try_from(compressed.len())
            .map_err(|_| "Compressed sealed log block exceeds u32 length".to_string())?;
        let sigs_len = u32::try_from(raw_sigs.len())
            .map_err(|_| "Sealed log signature buffer exceeds u32 length".to_string())?;

        let meta = LogBlockMeta {
            start_index,
            entry_count: slice.len() as u32,
            payload_offset: 0,
            payload_compressed_len: compressed_len,
            payload_uncompressed_len: uncompressed_len,
            sigs_offset: 0,
            sigs_len,
            prev_hash,
            tip_hash,
        };
        blocks_data.push((compressed, uncompressed_len, raw_sigs, meta));
    }

    let mut cur_offset = HEADER_LEN as u64;
    for (compressed, _, raw_sigs, meta) in &mut blocks_data {
        meta.payload_offset = cur_offset;
        cur_offset += compressed.len() as u64;
        meta.sigs_offset = cur_offset;
        cur_offset += raw_sigs.len() as u64;
    }
    let index_offset = cur_offset;
    let total_size =
        (index_offset as usize) + block_count * BLOCK_META_LEN + FOOTER_LEN;

    let mut buf = Vec::with_capacity(total_size);
    buf.extend_from_slice(LOG_PACK_MAGIC);
    buf.extend_from_slice(&LOG_PACK_SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(block_count as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    for (compressed, _, raw_sigs, _) in &blocks_data {
        buf.extend_from_slice(compressed);
        buf.extend_from_slice(raw_sigs);
    }

    for (_, _, _, meta) in &blocks_data {
        buf.extend_from_slice(&meta.start_index.to_le_bytes());
        buf.extend_from_slice(&meta.entry_count.to_le_bytes());
        buf.extend_from_slice(&meta.payload_offset.to_le_bytes());
        buf.extend_from_slice(&meta.payload_compressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.payload_uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.sigs_offset.to_le_bytes());
        buf.extend_from_slice(&meta.sigs_len.to_le_bytes());
        buf.extend_from_slice(&meta.prev_hash);
        buf.extend_from_slice(&meta.tip_hash);
    }

    buf.extend_from_slice(&index_offset.to_le_bytes());
    let file_sha512: [u8; 64] = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(LOG_PACK_FOOTER_MAGIC);

    write_log_pack_atomic(path, &buf)?;
    Ok(WrittenLogPack {
        entry_count: entries.len(),
        file_sha512_hex: hex::encode(file_sha512),
        bytes_written: buf.len(),
    })
}

impl LogPackIndex {
    /// Open and cryptographically authenticate a `.ket/log.klog` archive (checking magic,
    /// fail-closed `schemaVersion`, flags, block layout, and full-file `SHA-512` footer).
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < (HEADER_LEN + FOOTER_LEN) as u64 {
            return Err(format!("Truncated log archive {}", path.display()));
        }

        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &header[0..8] != LOG_PACK_MAGIC {
            return Err(format!("Corrupt log archive {}: invalid magic", path.display()));
        }
        let version = read_u32_le(&header, 8)?;
        if version == 0 || version > LOG_PACK_SCHEMA_VERSION {
            return Err(format!(
                "{}: Unsupported log archive schemaVersion {version}. Upgrade ket.",
                path.display()
            ));
        }
        let flags = read_u32_le(&header, 12)?;
        if (flags & !FLAG_ZSTD) != 0 {
            return Err(format!(
                "{}: Unsupported log archive flags {flags}. Upgrade ket.",
                path.display()
            ));
        }
        let entry_count_u64 = read_u64_le(&header, 16)?;
        let entry_count = usize::try_from(entry_count_u64)
            .map_err(|_| format!("Log archive entry count overflow: {}", path.display()))?;
        let block_count = read_u32_le(&header, 24)? as usize;
        let reserved = read_u32_le(&header, 28)?;
        if reserved != 0 {
            return Err(format!(
                "{}: Unsupported log archive header field. Upgrade ket.",
                path.display()
            ));
        }

        file.seek(SeekFrom::Start(file_len - FOOTER_LEN as u64))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut footer = [0u8; FOOTER_LEN];
        file.read_exact(&mut footer)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if &footer[72..80] != LOG_PACK_FOOTER_MAGIC {
            return Err(format!(
                "Corrupt log archive {}: invalid footer magic",
                path.display()
            ));
        }
        let index_offset = read_u64_le(&footer, 0)?;
        let mut declared_sha512 = [0u8; 64];
        declared_sha512.copy_from_slice(&footer[8..72]);

        let table_bytes = (block_count as u64)
            .checked_mul(BLOCK_META_LEN as u64)
            .ok_or_else(|| format!("Corrupt log archive {}: block table overflow", path.display()))?;
        let expected_end = index_offset
            .checked_add(table_bytes)
            .and_then(|v| v.checked_add(FOOTER_LEN as u64))
            .ok_or_else(|| format!("Corrupt log archive {}: layout overflow", path.display()))?;
        if index_offset < HEADER_LEN as u64 || expected_end != file_len {
            return Err(format!(
                "Corrupt log archive {}: layout mismatch",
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
                "SHA-512 checksum mismatch in log archive {}",
                path.display()
            ));
        }

        file.seek(SeekFrom::Start(index_offset))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut table_buf = vec![0u8; table_bytes as usize];
        file.read_exact(&mut table_buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;

        let mut blocks = Vec::with_capacity(block_count);
        let mut expected_start = 0u64;
        let mut expected_prev = decode_sha512_hex(&PatchLogStore::genesis_hash())?;
        for i in 0..block_count {
            let base = i * BLOCK_META_LEN;
            let start_index = read_u64_le(&table_buf, base)?;
            let count = read_u32_le(&table_buf, base + 8)?;
            let payload_offset = read_u64_le(&table_buf, base + 12)?;
            let payload_compressed_len = read_u32_le(&table_buf, base + 20)?;
            let payload_uncompressed_len = read_u32_le(&table_buf, base + 24)?;
            let sigs_offset = read_u64_le(&table_buf, base + 28)?;
            let sigs_len = read_u32_le(&table_buf, base + 36)?;
            let mut prev_hash = [0u8; 64];
            prev_hash.copy_from_slice(&table_buf[base + 40..base + 104]);
            let mut tip_hash = [0u8; 64];
            tip_hash.copy_from_slice(&table_buf[base + 104..base + 168]);

            if start_index != expected_start || count == 0 {
                return Err(format!(
                    "Corrupt log archive {}: invalid block {i} index range",
                    path.display()
                ));
            }
            if prev_hash != expected_prev {
                return Err(format!(
                    "Corrupt log archive {}: broken block {i} hash chain",
                    path.display()
                ));
            }
            if payload_uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES {
                return Err(format!(
                    "Corrupt log archive {}: block {i} exceeds max uncompressed limit",
                    path.display()
                ));
            }
            let payload_end = payload_offset
                .checked_add(u64::from(payload_compressed_len))
                .ok_or_else(|| format!("Corrupt log archive {}: block offset overflow", path.display()))?;
            let sigs_end = sigs_offset
                .checked_add(u64::from(sigs_len))
                .ok_or_else(|| format!("Corrupt log archive {}: sigs offset overflow", path.display()))?;
            if payload_offset < HEADER_LEN as u64
                || payload_end > index_offset
                || sigs_offset < HEADER_LEN as u64
                || sigs_end > index_offset
            {
                return Err(format!(
                    "Corrupt log archive {}: block {i} range out of bounds",
                    path.display()
                ));
            }
            expected_start += u64::from(count);
            expected_prev = tip_hash;
            blocks.push(LogBlockMeta {
                start_index,
                entry_count: count,
                payload_offset,
                payload_compressed_len,
                payload_uncompressed_len,
                sigs_offset,
                sigs_len,
                prev_hash,
                tip_hash,
            });
        }
        if expected_start != entry_count_u64 {
            return Err(format!(
                "Corrupt log archive {}: block entry sum does not match header count",
                path.display()
            ));
        }

        Ok(Self {
            path: path.to_path_buf(),
            entry_count,
            file_sha512_hex: hex::encode(actual_sha512),
            flags,
            blocks,
        })
    }

    pub(crate) fn tip_hash_hex(&self) -> String {
        self.blocks
            .last()
            .map_or_else(PatchLogStore::genesis_hash, |b| hex::encode(b.tip_hash))
    }

    fn decode_block(&self, file: &mut File, meta: &LogBlockMeta) -> Result<Vec<LogEntry>, String> {
        let mut compressed = vec![0u8; meta.payload_compressed_len as usize];
        file.seek(SeekFrom::Start(meta.payload_offset))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.read_exact(&mut compressed)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;

        let raw_payload = if (self.flags & FLAG_ZSTD) != 0 {
            ket_lang::zstd_decompress_block(&compressed, meta.payload_uncompressed_len as usize)
                .map_err(|e| format!("Corrupt zstd log archive block: {e}"))?
        } else {
            compressed
        };
        if raw_payload.len() != meta.payload_uncompressed_len as usize {
            return Err(format!(
                "Corrupt log archive {}: block uncompressed length mismatch",
                self.path.display()
            ));
        }

        let mut raw_sigs = vec![0u8; meta.sigs_len as usize];
        if !raw_sigs.is_empty() {
            file.seek(SeekFrom::Start(meta.sigs_offset))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            file.read_exact(&mut raw_sigs)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
        }

        let mut pos = 0usize;
        let mut sig_pos = 0usize;
        let mut prev_hash = hex::encode(meta.prev_hash);
        let mut entries = Vec::with_capacity(meta.entry_count as usize);

        for offset in 0..meta.entry_count as usize {
            let entry_flags = *raw_payload
                .get(pos)
                .ok_or_else(|| format!("Truncated log archive block {}", self.path.display()))?;
            pos += 1;
            if (entry_flags & !(ENTRY_FLAG_EXTERNAL_SIG | ENTRY_FLAG_EXTERNAL_COSIG | ENTRY_FLAG_EXPLICIT_HASH)) != 0 {
                return Err(format!(
                    "{}: Unsupported log entry flags {entry_flags}. Upgrade ket.",
                    self.path.display()
                ));
            }

            let external_sig = if (entry_flags & ENTRY_FLAG_EXTERNAL_SIG) != 0 {
                let len = read_u32_le(&raw_payload, pos)? as usize;
                pos += 4;
                let sig_slice = raw_sigs.get(sig_pos..sig_pos + len).ok_or_else(|| {
                    format!("Truncated signature stream in {}", self.path.display())
                })?;
                sig_pos += len;
                Some(B64.encode(sig_slice))
            } else {
                None
            };

            let external_cosig = if (entry_flags & ENTRY_FLAG_EXTERNAL_COSIG) != 0 {
                let len = read_u32_le(&raw_payload, pos)? as usize;
                pos += 4;
                let sig_slice = raw_sigs.get(sig_pos..sig_pos + len).ok_or_else(|| {
                    format!("Truncated co-signature stream in {}", self.path.display())
                })?;
                sig_pos += len;
                Some(B64.encode(sig_slice))
            } else {
                None
            };

            let explicit_hash = if (entry_flags & ENTRY_FLAG_EXPLICIT_HASH) != 0 {
                let slice = raw_payload.get(pos..pos + 64).ok_or_else(|| {
                    format!("Truncated explicit hash in {}", self.path.display())
                })?;
                pos += 64;
                Some(hex::encode(slice))
            } else {
                None
            };

            let patch_json_len = read_u32_le(&raw_payload, pos)? as usize;
            pos += 4;
            let patch_slice = raw_payload.get(pos..pos + patch_json_len).ok_or_else(|| {
                format!("Truncated patch payload in {}", self.path.display())
            })?;
            pos += patch_json_len;

            let mut patch: CausalPatch = serde_json::from_slice(patch_slice)
                .map_err(|e| format!("Corrupt sealed log patch in {}: {e}", self.path.display()))?;
            if let Some(sig) = external_sig {
                patch.signature = Some(sig);
            }
            if let Some(cosig) = external_cosig {
                let auth = patch.authorization.as_mut().ok_or_else(|| {
                    format!(
                        "Corrupt sealed log entry in {}: missing authorization for co-signature",
                        self.path.display()
                    )
                })?;
                auth.cosignature = Some(cosig);
            }

            let entry_hash = match explicit_hash {
                Some(hash) => {
                    if !PatchLogStore::verify_entry_hash_matches(&prev_hash, &patch, &hash)? {
                        return Err(format!(
                            "Corrupt sealed log entry {} in {}: hash mismatch",
                            meta.start_index as usize + offset,
                            self.path.display()
                        ));
                    }
                    hash
                }
                None => PatchLogStore::compute_entry_hash(&prev_hash, &patch)?,
            };

            let index = meta.start_index as usize + offset;
            entries.push(LogEntry {
                index,
                prev_hash: prev_hash.clone(),
                entry_hash: entry_hash.clone(),
                patch,
            });
            prev_hash = entry_hash;
        }

        if pos != raw_payload.len() || sig_pos != raw_sigs.len() {
            return Err(format!(
                "Corrupt log archive {}: trailing bytes in block",
                self.path.display()
            ));
        }
        if prev_hash != hex::encode(meta.tip_hash) {
            return Err(format!(
                "Corrupt log archive {}: block tip hash mismatch",
                self.path.display()
            ));
        }
        Ok(entries)
    }

    pub(crate) fn read_all_entries(&self) -> Result<Vec<LogEntry>, String> {
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut out = Vec::with_capacity(self.entry_count);
        for meta in &self.blocks {
            out.extend(self.decode_block(&mut file, meta)?);
        }
        Ok(out)
    }

    pub(crate) fn read_entries_by_index(
        &self,
        indices: &BTreeSet<usize>,
    ) -> Result<BTreeMap<usize, LogEntry>, String> {
        if indices.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut needed_blocks: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &idx in indices {
            if idx >= self.entry_count {
                continue;
            }
            let block_idx = self
                .blocks
                .binary_search_by(|b| {
                    let start = b.start_index as usize;
                    let end = start + b.entry_count as usize;
                    if idx < start {
                        std::cmp::Ordering::Greater
                    } else if idx >= end {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .map_err(|_| format!("Sealed log index {idx} out of block bounds"))?;
            needed_blocks.entry(block_idx).or_default().push(idx);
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

    pub(crate) fn into_loader(self) -> SealedLogLoader {
        Arc::new(move || self.read_all_entries())
    }
}

/// Return the path to `.ket/log.klog`.
pub fn log_pack_path(ket_dir: &Path) -> PathBuf {
    ket_dir.join(LOG_PACK_FILE)
}

/// Open `.ket/log.klog` if present, verifying its header, schema version, and `SHA-512` footer.
pub(crate) fn open_optional_log_pack(ket_dir: &Path) -> Result<Option<LogPackIndex>, String> {
    let path = log_pack_path(ket_dir);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_symlink() => {
            return Err(format!("Refusing symlink {}", path.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    LogPackIndex::open(&path).map(Some)
}

/// Resolve a `log.jsonl` tail chained after `sealed_pack`, tolerating the exact crash-window
/// case where `log.klog` was published right before `log.jsonl` was truncated.
pub(crate) fn reconcile_tail_entries_with_sealed(
    sealed_pack: &LogPackIndex,
    tail_entries: Vec<LogEntry>,
) -> Result<Vec<LogEntry>, String> {
    if tail_entries.is_empty() {
        return Ok(Vec::new());
    }
    let sealed_count = sealed_pack.entry_count;
    let sealed_tip = sealed_pack.tip_hash_hex();
    let first = &tail_entries[0];
    if first.index == sealed_count && first.prev_hash == sealed_tip {
        return Ok(tail_entries);
    }
    if first.index == 0 && tail_entries.len() >= sealed_count {
        if let Some(overlap_tip) = tail_entries.get(sealed_count - 1) {
            if overlap_tip.index == sealed_count - 1 && overlap_tip.entry_hash == sealed_tip {
                return Ok(tail_entries[sealed_count..].to_vec());
            }
        }
    }
    Err(format!(
        "Audit log tail at index {} disagrees with sealed log archive ({sealed_count} entries)",
        first.index
    ))
}

/// Read combined audit log entries from `.ket/log.klog` (if present) plus `.ket/log.jsonl`
/// without mutating either file (used by read-only snapshots, daemon replay, and `ket fsck`).
pub fn read_combined_log_entries_readonly(ket_dir: &Path) -> Result<Vec<LogEntry>, String> {
    let sealed = open_optional_log_pack(ket_dir)?;
    let log_path = ket_dir.join("log.jsonl");
    let raw_tail = match fs::read(&log_path) {
        Ok(bytes) => {
            let line_offset = sealed.as_ref().map_or(0, |s| s.entry_count);
            let (entries, _, _) = parse_json_lines_slice::<LogEntry>(&log_path, &bytes, line_offset)?;
            entries
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("Read {}: {e}", log_path.display())),
    };
    match sealed {
        None => Ok(raw_tail),
        Some(pack) => {
            let tail = reconcile_tail_entries_with_sealed(&pack, raw_tail)?;
            let mut all = pack.read_all_entries()?;
            all.extend(tail);
            Ok(all)
        }
    }
}

/// Open a `PatchLogStore` spanning `.ket/log.klog` (if present) and `.ket/log.jsonl` under lock,
/// recovering torn trailing JSONL lines and crash-overlap states safely.
pub(crate) fn open_combined_log_locked(
    ket_dir: &Path,
    _lock: &WorkspaceLock,
) -> Result<PatchLogStore, String> {
    let log_path = ket_dir.join("log.jsonl");
    let sealed = open_optional_log_pack(ket_dir)?;
    let raw_tail = read_json_lines::<LogEntry>(&log_path)?;
    match sealed {
        None => Ok(PatchLogStore::from_entries(log_path, raw_tail)),
        Some(pack) => {
            let tail = reconcile_tail_entries_with_sealed(&pack, raw_tail)?;
            let entry_count = pack.entry_count;
            let tip_hash = pack.tip_hash_hex();
            Ok(PatchLogStore::from_sealed_and_tail(
                log_path,
                entry_count,
                tip_hash,
                pack.into_loader(),
                tail,
            ))
        }
    }
}

/// Unified sealed audit log archive supporting both `KETL1` (pure v1) and `KETL2` (v2/mixed).
#[derive(Debug, Clone)]
pub enum SealedAuditLog {
    /// Legacy pure-v1 sealed archive (`KETL1`).
    Ketl1(LogPackIndex),
    /// Mixed v1/v2 sealed archive (`KETL2`) with embedded bidirectional indexes.
    Ketl2(crate::log_pack_v2::LogPackV2Index),
}

impl SealedAuditLog {
    /// Total number of sealed audit log entries.
    pub const fn entry_count(&self) -> usize {
        match self {
            Self::Ketl1(p) => p.entry_count,
            Self::Ketl2(p) => p.entry_count,
        }
    }

    /// Return the full-file SHA-512 digest hex of `.ket/log.klog`.
    pub fn file_sha512_hex(&self) -> &str {
        match self {
            Self::Ketl1(p) => &p.file_sha512_hex,
            Self::Ketl2(p) => &p.file_sha512_hex,
        }
    }

    /// Return the tip `entry_hash` of the final sealed entry.
    pub fn tip_hash_hex(&self) -> String {
        match self {
            Self::Ketl1(p) => p.tip_hash_hex(),
            Self::Ketl2(p) => p.tip_hash_hex(),
        }
    }

    /// Return `true` when this archive uses the `KETL2` format.
    pub const fn is_ketl2(&self) -> bool {
        matches!(self, Self::Ketl2(_))
    }

    /// Decode all sealed entries as unified [`ket_crypto::change_set::AuditLogEntry`] records.
    pub fn read_all_audit_entries(&self) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, String> {
        match self {
            Self::Ketl1(p) => Ok(p
                .read_all_entries()?
                .into_iter()
                .map(ket_crypto::change_set::AuditLogEntry::V1)
                .collect()),
            Self::Ketl2(p) => p.read_all_entries(),
        }
    }

    /// Return `(block_id, entry_offset_in_block)` for a sealed `log_index`.
    pub fn block_location_for_log_index(&self, log_index: usize) -> Option<(u32, u32)> {
        match self {
            Self::Ketl1(p) => {
                if log_index >= p.entry_count {
                    return None;
                }
                let block_idx = p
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
                let start = p.blocks[block_idx].start_index as usize;
                Some((block_idx as u32, (log_index - start) as u32))
            }
            Self::Ketl2(p) => p.block_location_for_log_index(log_index),
        }
    }
}

/// Open `.ket/log.klog` if present, dispatching automatically to `KETL1` or `KETL2` while
/// rejecting unknown magic bytes or future schema versions fail-closed.
pub fn open_optional_audit_log_pack(ket_dir: &Path) -> Result<Option<SealedAuditLog>, String> {
    let path = log_pack_path(ket_dir);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_symlink() => {
            return Err(format!("Refusing symlink {}", path.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    let mut file = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|e| format!("Truncated log archive {}: {e}", path.display()))?;
    if &magic == LOG_PACK_MAGIC {
        LogPackIndex::open(&path).map(|p| Some(SealedAuditLog::Ketl1(p)))
    } else if &magic == crate::log_pack_v2::KETL2_MAGIC {
        crate::log_pack_v2::LogPackV2Index::open(&path).map(|p| Some(SealedAuditLog::Ketl2(p)))
    } else {
        Err(format!(
            "{}: Unsupported log archive magic. Upgrade ket.",
            path.display()
        ))
    }
}

/// Reconcile a mixed v1/v2 `log.jsonl` tail chained after `sealed`, tolerating the exact
/// crash-window case where `log.klog` was published right before `log.jsonl` was truncated.
pub fn reconcile_audit_tail_entries_with_sealed(
    sealed: &SealedAuditLog,
    tail_entries: Vec<ket_crypto::change_set::AuditLogEntry>,
) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, String> {
    if tail_entries.is_empty() {
        return Ok(Vec::new());
    }
    let sealed_count = sealed.entry_count();
    let sealed_tip = sealed.tip_hash_hex();
    let first = &tail_entries[0];
    if first.index() == sealed_count && first.prev_hash() == sealed_tip {
        return Ok(tail_entries);
    }
    if first.index() == 0 && tail_entries.len() >= sealed_count {
        if let Some(overlap_tip) = tail_entries.get(sealed_count - 1) {
            if overlap_tip.index() == sealed_count - 1 && overlap_tip.entry_hash() == sealed_tip {
                return Ok(tail_entries[sealed_count..].to_vec());
            }
        }
    }
    Err(format!(
        "Audit log tail at index {} disagrees with sealed log archive ({sealed_count} entries)",
        first.index()
    ))
}

/// Read combined mixed v1/v2 audit log entries from `.ket/log.klog` (`KETL1`/`KETL2`) plus
/// `.ket/log.jsonl` without mutating either file.
pub fn read_combined_audit_log_entries_readonly(
    ket_dir: &Path,
) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, String> {
    let sealed = open_optional_audit_log_pack(ket_dir)?;
    let log_path = ket_dir.join("log.jsonl");
    let raw_tail = match fs::read(&log_path) {
        Ok(bytes) => {
            let line_offset = sealed.as_ref().map_or(0, SealedAuditLog::entry_count);
            let (entries, _, _) = ket_crypto::change_set::parse_audit_log_jsonl_slice(
                &log_path,
                &bytes,
                line_offset,
            )?;
            entries
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("Read {}: {e}", log_path.display())),
    };
    match sealed {
        None => Ok(raw_tail),
        Some(pack) => {
            let tail = reconcile_audit_tail_entries_with_sealed(&pack, raw_tail)?;
            let mut all = pack.read_all_audit_entries()?;
            all.extend(tail);
            Ok(all)
        }
    }
}

pub(crate) type CombinedAuditLog = (
    Option<SealedAuditLog>,
    Vec<ket_crypto::change_set::AuditLogEntry>,
    Vec<ket_crypto::change_set::AuditLogEntry>,
);

/// Open combined mixed v1/v2 audit log entries under `.ket/lock`, recovering torn trailing
/// JSONL lines and crash-overlap states safely.
pub(crate) fn open_combined_audit_log_locked(
    ket_dir: &Path,
    _lock: &WorkspaceLock,
) -> Result<CombinedAuditLog, String> {
    let log_path = ket_dir.join("log.jsonl");
    let sealed = open_optional_audit_log_pack(ket_dir)?;
    let raw_tail = ket_crypto::change_set::read_audit_log_jsonl_locked(&log_path)?;
    match sealed {
        None => Ok((None, raw_tail.clone(), raw_tail)),
        Some(pack) => {
            let tail = reconcile_audit_tail_entries_with_sealed(&pack, raw_tail)?;
            let mut all = pack.read_all_audit_entries()?;
            all.extend(tail.iter().cloned());
            Ok((Some(pack), tail, all))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{ActorType, GraphOp, LandingAuthorization, Principal};
    use ket_crypto::{
        sign_landing_approval, sign_patch, KeyRegistry,
    };

    fn make_signed_entries(count: usize) -> (KeyRegistry, Vec<LogEntry>) {
        let mut reg = KeyRegistry::default();
        let kp = reg.generate_for("alice").unwrap();
        let cosigner = reg.generate_for("bob").unwrap();
        let mut store = PatchLogStore::from_entries(PathBuf::new(), Vec::new());
        for i in 0..count {
            let mut patch = CausalPatch {
                id: format!("p_{i}_alice"),
                author: "alice".into(),
                intent: format!("edit {i}"),
                goal_id: None,
                base_frontier: format!("F{i}"),
                parents: if i == 0 {
                    vec![]
                } else {
                    vec![format!("p_{}_alice", i - 1)]
                },
                assumes: vec![],
                mutates: vec![GraphOp::MutateBody {
                    node_id: "fn_target".into(),
                    new_body: format!("pub fn target() -> i32 {{ {i} }}"),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                witnesses: vec![],
                principal: Some(Principal {
                    actor_id: "alice".into(),
                    actor_type: ActorType::Human,
                    delegated_by: "alice".into(),
                    session_id: None,
                }),
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: i % 5 == 0,
                authorization: None,
                metadata: BTreeMap::new(),
            };
            if patch.co_signed {
                let digest = ket_crypto::patch_digest_sha512(&patch).unwrap();
                let mut auth = LandingAuthorization {
                    version: 1,
                    patch_digest_sha512: digest,
                    workspace_id: "ket-ws-v1:test".into(),
                    target_track: "dev".into(),
                    solve_mode: "immediate".into(),
                    cosigner_id: Some("bob".into()),
                    cosignature: None,
                };
                sign_landing_approval(&mut auth, &cosigner).unwrap();
                patch.authorization = Some(auth);
            }
            sign_patch(&mut patch, &kp).unwrap();
            store.stage(patch).unwrap();
        }
        (reg, store.entries.to_vec())
    }

    #[test]
    fn sealed_log_roundtrips_losslessly_compresses_and_rejects_corruption_or_future_schema() {
        let dir = tempfile::tempdir().unwrap();
        let (reg, entries) = make_signed_entries(80);
        let jsonl_len: usize = entries
            .iter()
            .map(|e| ket_crypto::schema::encode(e).unwrap().len() + 1)
            .sum();

        let pack_path = dir.path().join(LOG_PACK_FILE);
        let written = write_log_pack(&pack_path, &entries).unwrap();
        assert_eq!(written.entry_count, 80);
        assert!(
            written.bytes_written < jsonl_len * 75 / 100,
            "expected sealed log ({}) to be significantly smaller than JSONL ({jsonl_len})",
            written.bytes_written
        );

        let idx = LogPackIndex::open(&pack_path).unwrap();
        let decoded = idx.read_all_entries().unwrap();
        assert_eq!(decoded, entries);

        let verify_store = PatchLogStore::from_entries(PathBuf::new(), decoded);
        let report = verify_store.verify_integrity(Some(&reg));
        assert!(report.ok, "{:?}", report.errors);

        let wanted = BTreeSet::from([0usize, 63, 64, 79]);
        let subset = idx.read_entries_by_index(&wanted).unwrap();
        assert_eq!(subset.len(), 4);
        for &i in &wanted {
            assert_eq!(subset[&i], entries[i]);
        }

        let mut tampered = fs::read(&pack_path).unwrap();
        tampered[40] ^= 0xFF;
        let bad_path = dir.path().join("tampered.klog");
        fs::write(&bad_path, &tampered).unwrap();
        assert!(LogPackIndex::open(&bad_path).unwrap_err().contains("SHA-512"));

        let mut future = fs::read(&pack_path).unwrap();
        future[8..12].copy_from_slice(&99u32.to_le_bytes());
        let future_path = dir.path().join("future.klog");
        fs::write(&future_path, &future).unwrap();
        let err = LogPackIndex::open(&future_path).unwrap_err();
        assert!(err.contains("schemaVersion") && err.contains("Upgrade"), "{err}");
    }

    #[test]
    fn crash_overlap_between_sealed_pack_and_untruncated_jsonl_recovers_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let (_, entries) = make_signed_entries(10);
        let pack_path = dir.path().join(LOG_PACK_FILE);
        write_log_pack(&pack_path, &entries[..6]).unwrap();

        let idx = LogPackIndex::open(&pack_path).unwrap();
        let overlap_recovered = reconcile_tail_entries_with_sealed(&idx, entries.clone()).unwrap();
        assert_eq!(overlap_recovered, entries[6..]);

        let normal_tail = reconcile_tail_entries_with_sealed(&idx, entries[6..].to_vec()).unwrap();
        assert_eq!(normal_tail, entries[6..]);
    }
}
