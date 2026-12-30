//! Content-addressed, zstd-blocked, binary-searchable chunk and manifest packfiles under
//! `.ket/objects/chunks/packs/<sha512>.kcpack`.
//!
//! Eliminates thousands of loose small `.chunk` and manifest `.json` files and their APFS/ext4
//! block-allocation overhead during large workspace ingestion while preserving exact `SHA-512`
//! addressing, `O(log N)` random lookup, per-block raw fallback for incompressible binaries
//! (PNG/JPEG/WOFF2/archives), `0o600` Unix permissions, fail-closed `schemaVersion` checking,
//! and exhaustive parallel `ket fsck` verification.

use crate::storage_codec::{validate_sha512_hex, ChunkManifest};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Minimum number of newly batched chunks and manifests before writing a `.kcpack` archive.
pub const CHUNK_PACK_THRESHOLD: usize = 16;

const PACK_MAGIC: &[u8; 8] = b"KETCPK1\0";
const PACK_FOOTER_MAGIC: &[u8; 8] = b"KCK1END\0";
const PACK_SCHEMA_VERSION: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 4 + 4 + 4 + 8;
const BLOCK_META_LEN: usize = 8 + 4 + 4 + 4;
const INDEX_ENTRY_LEN: usize = 1 + 64 + 4 + 4 + 4;
const FOOTER_LEN: usize = 64 + 8;
const BLOCK_FLAG_ZSTD: u32 = 1;
const TARGET_BLOCK_BYTES: usize = 512 * 1024;
const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
const MAX_PACK_WORKERS: usize = 16;

/// Entry discriminator stored inside a `.kcpack` index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ChunkPackEntryKind {
    Chunk = 0,
    Manifest = 1,
}

impl ChunkPackEntryKind {
    fn from_u8(tag: u8) -> Result<Self, String> {
        match tag {
            0 => Ok(Self::Chunk),
            1 => Ok(Self::Manifest),
            other => Err(format!("Unsupported chunk pack entry kind {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockMeta {
    file_offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
    block_flags: u32,
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    kind: ChunkPackEntryKind,
    sha512: [u8; 64],
    block_idx: u32,
    offset_in_block: u32,
    raw_len: u32,
}

/// Parsed in-memory index of a `.ket/objects/chunks/packs/<sha512>.kcpack` archive.
#[derive(Debug, Clone)]
pub struct ChunkPackIndex {
    pub pack_id: String,
    pub path: PathBuf,
    blocks: Vec<BlockMeta>,
    entries: Vec<IndexEntry>,
}

/// Cached catalog of `.ket/objects/chunks/packs/*.kcpack` archives for `O(log N)` lookup.
#[derive(Debug, Default)]
pub(crate) struct ChunkPackCatalog {
    packs: Vec<ChunkPackIndex>,
    loaded_ids: HashMap<String, usize>,
    initialized: bool,
}

impl ChunkPackCatalog {
    pub(crate) fn refresh(&mut self, packs_dir: &Path) -> Result<(), String> {
        self.initialized = true;
        if !packs_dir.try_exists().map_err(|e| e.to_string())? || !packs_dir.is_dir() {
            return Ok(());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(packs_dir).map_err(|e| format!("{}: {e}", packs_dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("kcpack") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_sha512_hex(stem).is_ok() && !self.loaded_ids.contains_key(stem) {
                names.push((stem.to_owned(), path));
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        for (pack_id, path) in names {
            let index = ChunkPackIndex::open(&path, &pack_id)?;
            let slot = self.packs.len();
            self.packs.push(index);
            self.loaded_ids.insert(pack_id, slot);
        }
        Ok(())
    }

    pub(crate) fn contains_entry(
        &mut self,
        packs_dir: &Path,
        kind: ChunkPackEntryKind,
        sha512: &[u8; 64],
    ) -> Result<bool, String> {
        if !self.initialized {
            self.refresh(packs_dir)?;
        }
        if self.packs.iter().any(|p| p.find_entry(kind, sha512).is_some()) {
            return Ok(true);
        }
        self.refresh(packs_dir)?;
        Ok(self.packs.iter().any(|p| p.find_entry(kind, sha512).is_some()))
    }

    pub(crate) fn lookup_entry_bytes(
        &mut self,
        packs_dir: &Path,
        kind: ChunkPackEntryKind,
        sha512: &[u8; 64],
    ) -> Result<Option<Vec<u8>>, String> {
        if !self.initialized {
            self.refresh(packs_dir)?;
        }
        if let Some(pack) = self.packs.iter().find(|p| p.find_entry(kind, sha512).is_some()) {
            return pack.read_entry_bytes(kind, sha512);
        }
        self.refresh(packs_dir)?;
        if let Some(pack) = self.packs.iter().find(|p| p.find_entry(kind, sha512).is_some()) {
            return pack.read_entry_bytes(kind, sha512);
        }
        Ok(None)
    }
}

pub(crate) fn decode_sha512_hex(hex_str: &str) -> Result<[u8; 64], String> {
    validate_sha512_hex(hex_str)?;
    let decoded = hex::decode(hex_str).map_err(|e| format!("Invalid SHA-512 hex {hex_str}: {e}"))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated chunk pack header or table".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated chunk pack header or table".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_header_bytes(
    path: &Path,
    header: &[u8; HEADER_LEN],
    file_len: u64,
) -> Result<(usize, usize, u64), String> {
    if &header[0..8] != PACK_MAGIC {
        return Err(format!("Corrupt chunk pack {}: invalid magic", path.display()));
    }
    let version = read_u32_le(header, 8)?;
    if version == 0 || version > PACK_SCHEMA_VERSION {
        return Err(format!(
            "{}: Unsupported chunk pack schemaVersion {version}. Upgrade ket.",
            path.display()
        ));
    }
    let flags = read_u32_le(header, 12)?;
    if flags != 0 {
        return Err(format!(
            "{}: Unsupported chunk pack flags {flags}. Upgrade ket.",
            path.display()
        ));
    }
    let entry_count = read_u32_le(header, 16)? as usize;
    let block_count = read_u32_le(header, 20)? as usize;
    let index_offset = read_u64_le(header, 24)?;
    let block_table_bytes = (block_count as u64)
        .checked_mul(BLOCK_META_LEN as u64)
        .ok_or_else(|| format!("Corrupt chunk pack {}: block table overflow", path.display()))?;
    let entry_table_bytes = (entry_count as u64)
        .checked_mul(INDEX_ENTRY_LEN as u64)
        .ok_or_else(|| format!("Corrupt chunk pack {}: index overflow", path.display()))?;
    let expected_end = index_offset
        .checked_add(block_table_bytes)
        .and_then(|v| v.checked_add(entry_table_bytes))
        .and_then(|v| v.checked_add(FOOTER_LEN as u64))
        .ok_or_else(|| format!("Corrupt chunk pack {}: size overflow", path.display()))?;
    if index_offset < HEADER_LEN as u64 || expected_end != file_len {
        return Err(format!(
            "Corrupt chunk pack {}: layout mismatch (index_offset={index_offset}, expected_end={expected_end}, file_len={file_len})",
            path.display()
        ));
    }
    Ok((entry_count, block_count, index_offset))
}

type ParsedChunkPackTables = (Vec<BlockMeta>, Vec<IndexEntry>, [u8; 64]);

fn parse_tables_and_footer(
    path: &Path,
    expected_pack_id: &str,
    index_offset: u64,
    entry_count: usize,
    block_count: usize,
    tail: &[u8],
) -> Result<ParsedChunkPackTables, String> {
    let mut pos = 0usize;
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let file_offset = read_u64_le(tail, pos)?;
        let stored_len = read_u32_le(tail, pos + 8)?;
        let uncompressed_len = read_u32_le(tail, pos + 12)?;
        let block_flags = read_u32_le(tail, pos + 16)?;
        pos += BLOCK_META_LEN;
        if (block_flags & !BLOCK_FLAG_ZSTD) != 0 {
            return Err(format!(
                "{}: Unsupported chunk pack block flags {block_flags}. Upgrade ket.",
                path.display()
            ));
        }
        if uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES {
            return Err(format!(
                "Corrupt chunk pack {}: block exceeds maximum uncompressed size",
                path.display()
            ));
        }
        let block_end = file_offset
            .checked_add(u64::from(stored_len))
            .ok_or_else(|| format!("Corrupt chunk pack {}: block offset overflow", path.display()))?;
        if file_offset < HEADER_LEN as u64 || block_end > index_offset {
            return Err(format!(
                "Corrupt chunk pack {}: block range out of bounds",
                path.display()
            ));
        }
        blocks.push(BlockMeta {
            file_offset,
            stored_len,
            uncompressed_len,
            block_flags,
        });
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_key: Option<(ChunkPackEntryKind, [u8; 64])> = None;
    for _ in 0..entry_count {
        let kind_byte = *tail
            .get(pos)
            .ok_or_else(|| format!("Truncated chunk pack {}", path.display()))?;
        let kind = ChunkPackEntryKind::from_u8(kind_byte)?;
        let mut sha512 = [0u8; 64];
        sha512.copy_from_slice(
            tail.get(pos + 1..pos + 65)
                .ok_or_else(|| format!("Truncated chunk pack {}", path.display()))?,
        );
        let block_idx = read_u32_le(tail, pos + 65)?;
        let offset_in_block = read_u32_le(tail, pos + 69)?;
        let raw_len = read_u32_le(tail, pos + 73)?;
        pos += INDEX_ENTRY_LEN;

        let cur_key = (kind, sha512);
        if let Some(prev) = prev_key {
            if cur_key <= prev {
                return Err(format!(
                    "Corrupt chunk pack {}: index not strictly sorted",
                    path.display()
                ));
            }
        }
        prev_key = Some(cur_key);

        let block = blocks.get(block_idx as usize).ok_or_else(|| {
            format!(
                "Corrupt chunk pack {}: entry block_idx {block_idx} out of range",
                path.display()
            )
        })?;
        let end = offset_in_block
            .checked_add(raw_len)
            .ok_or_else(|| format!("Corrupt chunk pack {}: blob range overflow", path.display()))?;
        if end > block.uncompressed_len {
            return Err(format!(
                "Corrupt chunk pack {}: blob range exceeds uncompressed block",
                path.display()
            ));
        }
        entries.push(IndexEntry {
            kind,
            sha512,
            block_idx,
            offset_in_block,
            raw_len,
        });
    }

    let footer = tail
        .get(pos..pos + FOOTER_LEN)
        .ok_or_else(|| format!("Truncated chunk pack footer {}", path.display()))?;
    if &footer[64..72] != PACK_FOOTER_MAGIC {
        return Err(format!(
            "Corrupt chunk pack {}: invalid footer magic",
            path.display()
        ));
    }
    let mut footer_sha512 = [0u8; 64];
    footer_sha512.copy_from_slice(&footer[0..64]);
    let expected_bytes = decode_sha512_hex(expected_pack_id)?;
    if footer_sha512 != expected_bytes {
        return Err(format!(
            "SHA-512 mismatch in chunk pack footer for {}",
            path.display()
        ));
    }
    Ok((blocks, entries, footer_sha512))
}

fn decompress_block(meta: BlockMeta, stored: &[u8]) -> Result<Vec<u8>, String> {
    let expected_len = meta.uncompressed_len as usize;
    if expected_len > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err("Chunk pack block exceeds maximum uncompressed size".into());
    }
    if (meta.block_flags & BLOCK_FLAG_ZSTD) != 0 {
        let out = crate::zstd_decompress_block(stored, expected_len)
            .map_err(|e| format!("Corrupt zstd chunk pack block: {e}"))?;
        if out.len() != expected_len {
            return Err(format!(
                "Chunk pack block size mismatch: expected {expected_len}, got {}",
                out.len()
            ));
        }
        Ok(out)
    } else {
        if stored.len() != expected_len {
            return Err(format!(
                "Raw chunk pack block size mismatch: expected {expected_len}, got {}",
                stored.len()
            ));
        }
        Ok(stored.to_vec())
    }
}

impl ChunkPackIndex {
    /// Open and validate the header, index tables, and footer of a `.kcpack` archive.
    pub fn open(path: &Path, expected_pack_id: &str) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < (HEADER_LEN + FOOTER_LEN) as u64 {
            return Err(format!("Truncated chunk pack {}", path.display()));
        }
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let (entry_count, block_count, index_offset) =
            parse_header_bytes(path, &header, file_len)?;
        let tail_len = usize::try_from(file_len - index_offset)
            .map_err(|_| format!("Chunk pack index too large: {}", path.display()))?;
        let mut tail = vec![0u8; tail_len];
        file.seek(SeekFrom::Start(index_offset))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.read_exact(&mut tail)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let (blocks, entries, _) = parse_tables_and_footer(
            path,
            expected_pack_id,
            index_offset,
            entry_count,
            block_count,
            &tail,
        )?;
        Ok(Self {
            pack_id: expected_pack_id.to_owned(),
            path: path.to_path_buf(),
            blocks,
            entries,
        })
    }

    /// Return all chunk `SHA-512` hex addresses stored in this archive.
    pub fn chunk_hashes_hex(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.kind == ChunkPackEntryKind::Chunk)
            .map(|e| hex::encode(e.sha512))
            .collect()
    }

    /// Return all manifest `SHA-512` hex addresses stored in this archive.
    pub fn manifest_hashes_hex(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.kind == ChunkPackEntryKind::Manifest)
            .map(|e| hex::encode(e.sha512))
            .collect()
    }

    fn find_entry(&self, kind: ChunkPackEntryKind, sha512: &[u8; 64]) -> Option<IndexEntry> {
        self.entries
            .binary_search_by(|e| (e.kind, e.sha512).cmp(&(kind, *sha512)))
            .ok()
            .map(|idx| self.entries[idx])
    }

    pub(crate) fn read_entry_bytes(
        &self,
        kind: ChunkPackEntryKind,
        sha512: &[u8; 64],
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(entry) = self.find_entry(kind, sha512) else {
            return Ok(None);
        };
        let block = self.blocks[entry.block_idx as usize];
        let mut file =
            File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.seek(SeekFrom::Start(block.file_offset))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut stored = vec![0u8; block.stored_len as usize];
        file.read_exact(&mut stored)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let raw_block = decompress_block(block, &stored)?;
        let start = entry.offset_in_block as usize;
        let end = start + entry.raw_len as usize;
        let slice = raw_block.get(start..end).ok_or_else(|| {
            format!(
                "Corrupt chunk pack {}: slice out of range",
                self.path.display()
            )
        })?;
        let actual: [u8; 64] = Sha512::digest(slice).into();
        if &actual != sha512 {
            return Err(format!(
                "SHA-512 mismatch for packed chunk entry {} in {}",
                hex::encode(sha512),
                self.path.display()
            ));
        }
        Ok(Some(slice.to_vec()))
    }
}

struct PreparedChunkBlock {
    stored: Vec<u8>,
    uncompressed_len: u32,
    block_flags: u32,
    entries: Vec<IndexEntry>,
}

type ChunkPackItem<'a> = (ChunkPackEntryKind, [u8; 64], &'a [u8]);

fn partition_items<'a>(items: &'a [ChunkPackItem<'a>]) -> Vec<&'a [ChunkPackItem<'a>]> {
    let mut slices = Vec::new();
    let mut start = 0usize;
    let mut acc = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let len = item.2.len();
        if idx > start && (acc + len > TARGET_BLOCK_BYTES || len >= TARGET_BLOCK_BYTES) {
            slices.push(&items[start..idx]);
            start = idx;
            acc = 0;
        }
        acc += len;
        if len >= TARGET_BLOCK_BYTES {
            slices.push(&items[start..=idx]);
            start = idx + 1;
            acc = 0;
        }
    }
    if start < items.len() {
        slices.push(&items[start..]);
    }
    slices
}

fn build_chunk_block(
    slice: &[(ChunkPackEntryKind, [u8; 64], &[u8])],
) -> Result<PreparedChunkBlock, String> {
    let total_raw: usize = slice.iter().map(|i| i.2.len()).sum();
    if total_raw > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err(format!(
            "Chunk pack block of {total_raw} bytes exceeds maximum uncompressed size"
        ));
    }
    let mut raw_buf = Vec::with_capacity(total_raw);
    let mut entries = Vec::with_capacity(slice.len());
    for &(kind, sha512, bytes) in slice {
        let offset = u32::try_from(raw_buf.len())
            .map_err(|_| "Chunk pack block offset overflow".to_string())?;
        let raw_len = u32::try_from(bytes.len())
            .map_err(|_| "Chunk pack entry length overflow".to_string())?;
        raw_buf.extend_from_slice(bytes);
        entries.push(IndexEntry {
            kind,
            sha512,
            block_idx: 0,
            offset_in_block: offset,
            raw_len,
        });
    }
    let uncompressed_len = u32::try_from(raw_buf.len())
        .map_err(|_| "Chunk pack uncompressed block exceeds u32".to_string())?;
    let compressed = crate::zstd_compress_block(&raw_buf, ZSTD_LEVEL)?;
    let (stored, block_flags) = if compressed.len() < raw_buf.len() {
        (compressed, BLOCK_FLAG_ZSTD)
    } else {
        (raw_buf, 0)
    };
    Ok(PreparedChunkBlock {
        stored,
        uncompressed_len,
        block_flags,
        entries,
    })
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("Sync directory {}: {e}", dir.display()))
}

#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn ensure_directory(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    let parent = dir.parent().filter(|p| !p.as_os_str().is_empty() && *p != dir);
    #[cfg(unix)]
    if let Some(parent) = parent {
        ensure_directory(parent)?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    if let Some(parent) = parent {
        sync_directory(parent)?;
    }
    Ok(())
}

fn write_pack_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_directory(dir)?;
    let err = |e: io::Error| format!("Atomic chunk pack write {}: {e}", path.display());
    let mut tmp = tempfile::Builder::new()
        .prefix(".ket-kcpack-tmp-")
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

/// Build and durably publish a content-addressed `.ket/objects/chunks/packs/<sha512>.kcpack`
/// archive containing `chunks` and `manifests`, compressing blocks in parallel with automatic
/// raw fallback for incompressible payloads.
pub(crate) fn build_and_write_chunk_pack(
    packs_dir: &Path,
    chunks: &[(String, Vec<u8>)],
    manifests: &[(String, Vec<u8>)],
) -> Result<String, String> {
    let mut chunk_items: Vec<(ChunkPackEntryKind, [u8; 64], &[u8])> =
        Vec::with_capacity(chunks.len());
    for (hash, bytes) in chunks {
        chunk_items.push((
            ChunkPackEntryKind::Chunk,
            decode_sha512_hex(hash)?,
            bytes.as_slice(),
        ));
    }
    chunk_items.sort_unstable_by_key(|a| (a.2.len(), a.1));

    let mut manifest_items: Vec<(ChunkPackEntryKind, [u8; 64], &[u8])> =
        Vec::with_capacity(manifests.len());
    for (hash, bytes) in manifests {
        manifest_items.push((
            ChunkPackEntryKind::Manifest,
            decode_sha512_hex(hash)?,
            bytes.as_slice(),
        ));
    }
    manifest_items.sort_unstable_by_key(|a| a.1);

    let mut slices = partition_items(&chunk_items);
    slices.extend(partition_items(&manifest_items));

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_PACK_WORKERS)
        .min(slices.len().max(1));

    let prepared_blocks: Vec<PreparedChunkBlock> = if workers <= 1 {
        slices
            .iter()
            .map(|s| build_chunk_block(s))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let chunk_size = slices.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = slices
                .chunks(chunk_size)
                .map(|worker_slices| {
                    scope.spawn(move || {
                        worker_slices
                            .iter()
                            .map(|s| build_chunk_block(s))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(slices.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Chunk pack worker thread panicked".to_string())??;
                all.extend(part);
            }
            Ok::<_, String>(all)
        })?
    };

    let block_count = prepared_blocks.len();
    let total_stored: usize = prepared_blocks.iter().map(|b| b.stored.len()).sum();
    let total_entries: usize = prepared_blocks.iter().map(|b| b.entries.len()).sum();

    let mut block_metas = Vec::with_capacity(block_count);
    let mut index_entries = Vec::with_capacity(total_entries);
    let mut cur_offset = HEADER_LEN as u64;
    for (block_idx, block) in prepared_blocks.iter().enumerate() {
        let stored_len = u32::try_from(block.stored.len())
            .map_err(|_| "Stored chunk pack block exceeds u32".to_string())?;
        block_metas.push(BlockMeta {
            file_offset: cur_offset,
            stored_len,
            uncompressed_len: block.uncompressed_len,
            block_flags: block.block_flags,
        });
        cur_offset += u64::from(stored_len);
        for mut entry in block.entries.iter().copied() {
            entry.block_idx = block_idx as u32;
            index_entries.push(entry);
        }
    }

    index_entries.sort_unstable_by_key(|a| (a.kind, a.sha512));
    index_entries.dedup_by(|a, b| a.kind == b.kind && a.sha512 == b.sha512);
    let entry_count = index_entries.len();

    let index_offset = cur_offset;
    let total_size = HEADER_LEN
        + total_stored
        + block_count * BLOCK_META_LEN
        + entry_count * INDEX_ENTRY_LEN
        + FOOTER_LEN;
    let mut buf = Vec::with_capacity(total_size);
    buf.extend_from_slice(PACK_MAGIC);
    buf.extend_from_slice(&PACK_SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(entry_count as u32).to_le_bytes());
    buf.extend_from_slice(&(block_count as u32).to_le_bytes());
    buf.extend_from_slice(&index_offset.to_le_bytes());

    for block in &prepared_blocks {
        buf.extend_from_slice(&block.stored);
    }
    for meta in &block_metas {
        buf.extend_from_slice(&meta.file_offset.to_le_bytes());
        buf.extend_from_slice(&meta.stored_len.to_le_bytes());
        buf.extend_from_slice(&meta.uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&meta.block_flags.to_le_bytes());
    }
    for entry in &index_entries {
        buf.push(entry.kind as u8);
        buf.extend_from_slice(&entry.sha512);
        buf.extend_from_slice(&entry.block_idx.to_le_bytes());
        buf.extend_from_slice(&entry.offset_in_block.to_le_bytes());
        buf.extend_from_slice(&entry.raw_len.to_le_bytes());
    }
    let pack_sha512: [u8; 64] = Sha512::digest(&buf).into();
    buf.extend_from_slice(&pack_sha512);
    buf.extend_from_slice(PACK_FOOTER_MAGIC);

    let pack_id = hex::encode(pack_sha512);
    let pack_path = packs_dir.join(format!("{pack_id}.kcpack"));
    if !pack_path.is_file() {
        write_pack_atomic(&pack_path, &buf)?;
    }
    Ok(pack_id)
}

/// Exhaustively verify a `.kcpack` archive for `ket fsck`.
///
/// Validates header, schema version, full-file `SHA-512`, sorted index, every block,
/// every chunk/manifest `SHA-512`, and structural JSON validity of every packed `ChunkManifest`.
///
/// Returns `(entry_count, manifest_hashes)`.
pub fn verify_chunk_pack_exhaustive(
    path: &Path,
    expected_pack_id: &str,
) -> Result<(usize, Vec<String>), String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated chunk pack {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let (entry_count, block_count, index_offset) =
        parse_header_bytes(path, &header, raw.len() as u64)?;
    let (blocks, entries, footer_sha512) = parse_tables_and_footer(
        path,
        expected_pack_id,
        index_offset,
        entry_count,
        block_count,
        &raw[index_offset as usize..],
    )?;
    let computed_sha512: [u8; 64] = Sha512::digest(&raw[..raw.len() - FOOTER_LEN]).into();
    if computed_sha512 != footer_sha512 {
        return Err(format!(
            "SHA-512 mismatch for chunk pack {}",
            path.display()
        ));
    }

    let mut per_block: Vec<Vec<IndexEntry>> = vec![Vec::new(); block_count];
    let mut manifest_hashes = Vec::new();
    for &entry in &entries {
        per_block[entry.block_idx as usize].push(entry);
        if entry.kind == ChunkPackEntryKind::Manifest {
            manifest_hashes.push(hex::encode(entry.sha512));
        }
    }

    let verify_block = |block_idx: usize| -> Result<(), String> {
        let meta = blocks[block_idx];
        let start = meta.file_offset as usize;
        let end = start + meta.stored_len as usize;
        let raw_block = decompress_block(meta, &raw[start..end])?;
        for entry in &per_block[block_idx] {
            let s = entry.offset_in_block as usize;
            let e = s + entry.raw_len as usize;
            let slice = &raw_block[s..e];
            let actual: [u8; 64] = Sha512::digest(slice).into();
            if actual != entry.sha512 {
                return Err(format!(
                    "SHA-512 mismatch for packed chunk entry {} in {}",
                    hex::encode(entry.sha512),
                    path.display()
                ));
            }
            if entry.kind == ChunkPackEntryKind::Manifest {
                let mf: ChunkManifest = serde_json::from_slice(slice).map_err(|err| {
                    format!(
                        "Corrupt packed chunk manifest {} in {}: {err}",
                        hex::encode(entry.sha512),
                        path.display()
                    )
                })?;
                mf.validate_structure()?;
            }
        }
        Ok(())
    };

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_PACK_WORKERS)
        .min(block_count.max(1));
    if workers <= 1 {
        for idx in 0..block_count {
            verify_block(idx)?;
        }
    } else {
        let chunk_size = block_count.div_ceil(workers);
        let block_indices: Vec<usize> = (0..block_count).collect();
        std::thread::scope(|scope| {
            let handles: Vec<_> = block_indices
                .chunks(chunk_size)
                .map(|indices| {
                    scope.spawn(move || {
                        for &idx in indices {
                            verify_block(idx)?;
                        }
                        Ok::<_, String>(())
                    })
                })
                .collect();
            for handle in handles {
                handle
                    .join()
                    .map_err(|_| "Chunk pack fsck worker panicked".to_string())??;
            }
            Ok::<_, String>(())
        })?;
    }

    Ok((entry_count, manifest_hashes))
}
