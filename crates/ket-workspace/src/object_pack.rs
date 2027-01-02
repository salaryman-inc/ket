//! Content-addressed, zstd-blocked, binary-searchable object packfiles under
//! `.ket/objects/packs/<sha384>.kpack`.
//!
//! Eliminates hundreds of thousands of loose per-node files during large workspace
//! creation while preserving exact `SHA-384` node blob addressing, `O(log N)` random
//! single-blob lookup (`get_node_blob` / `hydrate_subset`), parallel full hydration,
//! fail-closed `schemaVersion` checking, `0o600` Unix permissions, and exhaustive
//! `ket fsck` verification.

use crate::checkpoint_codec::CompactHeaderOwned;
use crate::object_store::{ContentObjectStore, NodeHeader};
use ket_core::{
    compute_root_from_shard_summaries, compute_shard_summary_from_leaves, hash_contract_bytes,
    prehash_semantic_node, prehash_semantic_node_with_digest, CacheMetricsSnapshot, CacheSlotId,
    GraphAuxMeta, MerkleShardLeaf, MerkleShardSummary, PrehashedMerkleEntry, ScopedNodeInterner,
    SemanticGraph, SemanticNode, SharedBoundedCache, SharedStr, WorkspaceCacheBudgets,
    WorkspaceCachePool,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use ket_crypto::persistence::{ensure_directory, sync_directory};
use ket_crypto::{fast_sha384, fast_sha512, schema, FastSha384};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Minimum number of newly written public blobs before packing into `.ket/objects/packs/`.
pub(crate) const PACK_OBJECT_THRESHOLD: usize = 2048;

const PACK_MAGIC: &[u8; 8] = b"KETOPK1\0";
const PACK_FOOTER_MAGIC: &[u8; 8] = b"KPK1END\0";
const PACK_SCHEMA_VERSION: u32 = 1;
const FLAG_ZSTD: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 4 + 4 + 4 + 8;
const BLOCK_META_LEN: usize = 8 + 4 + 4;
const INDEX_ENTRY_LEN: usize = 48 + 4 + 4 + 4;
const FOOTER_LEN: usize = 48 + 8;
const TARGET_BLOCK_BYTES: usize = 512 * 1024;
const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
const MAX_PACK_WORKERS: usize = 32;
const MAX_PACK_BUILD_WORKERS: usize = 8;

#[derive(Debug, Clone, Copy)]
struct BlockMeta {
    file_offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    sha384: [u8; 48],
    block_idx: u32,
    offset_in_block: u32,
    raw_len: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PackIndexEntry {
    pub(crate) sha384: [u8; 48],
    pub(crate) block_idx: u32,
    pub(crate) offset_in_block: u32,
    pub(crate) raw_len: u32,
}

#[derive(Debug)]
pub(crate) struct KpackLayoutForGraph {
    pub(crate) flags: u32,
    pub(crate) blocks: Vec<crate::graph_store::KpackBlockInfo>,
    pub(crate) entries: Vec<PackIndexEntry>,
}

/// Read and validate the header, block table, and sorted blob index of a `.kpack` file for
/// streaming `.kgraph` construction without loading compressed pack payloads into memory.
pub(crate) fn read_kpack_layout_for_graph(
    path: &Path,
    expected_pack_id: &str,
) -> Result<KpackLayoutForGraph, String> {
    let idx = ObjectPackIndex::open(path, expected_pack_id)?;
    let blocks = idx
        .blocks
        .into_iter()
        .map(|b| crate::graph_store::KpackBlockInfo {
            file_offset: b.file_offset,
            compressed_len: b.compressed_len,
            uncompressed_len: b.uncompressed_len,
        })
        .collect();
    let entries = idx
        .entries
        .into_iter()
        .map(|e| PackIndexEntry {
            sha384: e.sha384,
            block_idx: e.block_idx,
            offset_in_block: e.offset_in_block,
            raw_len: e.raw_len,
        })
        .collect();
    Ok(KpackLayoutForGraph {
        flags: idx.flags,
        blocks,
        entries,
    })
}

/// Parsed in-memory index of a `.ket/objects/packs/<sha384>.kpack` file.
#[derive(Debug, Clone)]
pub(crate) struct ObjectPackIndex {
    pub(crate) pack_id: String,
    pub(crate) path: PathBuf,
    flags: u32,
    blocks: Vec<BlockMeta>,
    entries: Vec<IndexEntry>,
}

/// Exact pack layout emitted during pack construction so `.kgraph` can be built directly
/// from in-memory nodes without re-reading or re-decoding the `.kpack`.
#[derive(Debug)]
pub(crate) struct KpackDirectLayout {
    pub(crate) flags: u32,
    pub(crate) file_len: u64,
    pub(crate) blocks: Vec<crate::graph_store::KpackBlockInfo>,
    pub(crate) node_locs: Vec<crate::graph_store::NodeLocEntry>,
}

/// Controls which per-node header metadata [`build_and_write_object_pack`] produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackHeaderMode {
    /// Do not compute contract hashes or headers (e.g., GC repackaging).
    None,
    /// Return raw `SHA-384` contract and blob digests indexed into the input slice.
    CompactHashes,
    /// Materialize full hex-encoded [`NodeHeader`] entries.
    FullHeaders,
}

/// Raw `SHA-384` digests for a single node packed by [`build_and_write_object_pack`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PackedNodeHashes {
    pub(crate) node_idx: usize,
    pub(crate) contract_sha384: [u8; 48],
    pub(crate) blob_sha384: [u8; 48],
}

/// Result returned when building and durably publishing an object packfile.
#[derive(Debug)]
pub(crate) struct WrittenObjectPack {
    pub(crate) pack_id: String,
    pub(crate) headers: Vec<NodeHeader>,
    pub(crate) compact_hashes: Vec<PackedNodeHashes>,
    pub(crate) entry_count: usize,
    pub(crate) bytes_written: usize,
    pub(crate) direct_layout: KpackDirectLayout,
}

impl ObjectPackIndex {
    pub(crate) fn approx_heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.pack_id.capacity()
            + self.path.as_os_str().len()
            + self.blocks.capacity() * std::mem::size_of::<BlockMeta>()
            + self.entries.capacity() * std::mem::size_of::<IndexEntry>()
    }
}

/// Bounded, evictable catalog of `.ket/objects/packs/*.kpack` files for `O(log N)` random blob lookups.
#[derive(Debug)]
pub(crate) struct PackCatalog {
    known_packs: Vec<(String, PathBuf)>,
    cache: SharedBoundedCache<String, ObjectPackIndex>,
    initialized: bool,
}

impl Default for PackCatalog {
    fn default() -> Self {
        Self::new(WorkspaceCacheBudgets::from_env().pack_catalog_bytes)
    }
}

impl PackCatalog {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            known_packs: Vec::new(),
            cache: SharedBoundedCache::new(CacheSlotId::PackCatalog, max_bytes),
            initialized: false,
        }
    }

    pub(crate) fn set_max_bytes(&self, max_bytes: usize) {
        self.cache.set_max_bytes(max_bytes);
    }

    pub(crate) fn attach_cache_pool(&self, pool: &Arc<WorkspaceCachePool>) {
        self.cache.attach_pool(pool);
    }

    pub(crate) fn cache_metrics(&self, shared_holders: usize) -> CacheMetricsSnapshot {
        self.cache.snapshot("pack_catalog", shared_holders)
    }

    pub(crate) fn invalidate(&mut self) {
        self.known_packs.clear();
        self.known_packs.shrink_to_fit();
        self.cache.invalidate_all();
        self.initialized = false;
    }

    pub(crate) fn refresh(&mut self, packs_dir: &Path) -> Result<(), String> {
        self.initialized = true;
        if !packs_dir.try_exists().map_err(|e| e.to_string())? || !packs_dir.is_dir() {
            self.known_packs.clear();
            return Ok(());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(packs_dir).map_err(|e| format!("{}: {e}", packs_dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("kpack") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_valid_sha384_hex(stem) {
                names.push((stem.to_owned(), path));
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        self.known_packs = names;
        Ok(())
    }

    fn load_pack(&self, pack_id: &str, path: &Path) -> Result<Arc<ObjectPackIndex>, String> {
        let key = pack_id.to_owned();
        if let Some(hit) = self.cache.get(&key) {
            return Ok(hit);
        }
        let est_bytes = fs::metadata(path).map_or(64 * 1024, |m| {
            usize::try_from((m.len() / 8).clamp(4096, 4 * 1024 * 1024)).unwrap_or(64 * 1024)
        });
        let reservation = self.cache.reserve_in_flight(est_bytes);
        let t0 = Instant::now();
        let index = ObjectPackIndex::open(path, pack_id)?;
        let approx_bytes = index.approx_heap_bytes();
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(index);
        self.cache.record_miss_and_insert(
            key,
            Arc::clone(&arc),
            approx_bytes,
            approx_bytes as u64,
            elapsed_us,
            reservation,
        );
        Ok(arc)
    }

    pub(crate) fn has_any_packs(&mut self, packs_dir: &Path) -> Result<bool, String> {
        if !self.initialized {
            self.refresh(packs_dir)?;
        }
        Ok(!self.known_packs.is_empty())
    }

    pub(crate) fn find_pack_for_hash(&self, hash: &[u8; 48]) -> Result<Option<Arc<ObjectPackIndex>>, String> {
        for (pack_id, path) in &self.known_packs {
            let pack = self.load_pack(pack_id, path)?;
            if pack.find_entry(hash).is_some() {
                return Ok(Some(pack));
            }
        }
        Ok(None)
    }

    pub(crate) fn lookup_blob_bytes(
        &mut self,
        packs_dir: &Path,
        hash: &[u8; 48],
    ) -> Result<Option<Vec<u8>>, String> {
        if !self.initialized {
            self.refresh(packs_dir)?;
        }
        if let Some(pack) = self.find_pack_for_hash(hash)? {
            return pack.read_blob_bytes(hash);
        }
        self.refresh(packs_dir)?;
        if let Some(pack) = self.find_pack_for_hash(hash)? {
            return pack.read_blob_bytes(hash);
        }
        Ok(None)
    }

    /// Visit indexes in catalog order, once per batch even if they exceed the
    /// cache budget. Only the current index needs to stay live during a scan.
    pub(crate) fn visit_matches(
        &self,
        pending: &mut Vec<usize>,
        hash: impl Fn(usize) -> [u8; 48],
        mut visit: impl FnMut(&ObjectPackIndex, &[usize]) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut matched = Vec::new();
        for (id, path) in &self.known_packs {
            if pending.is_empty() {
                break;
            }
            let pack = self.load_pack(id, path)?;
            matched.clear();
            pending.retain(|&i| {
                if pack.find_entry(&hash(i)).is_some() {
                    matched.push(i);
                    false
                } else {
                    true
                }
            });
            if !matched.is_empty() {
                visit(&pack, &matched)?;
            }
        }
        Ok(())
    }

    pub(crate) fn load_many_blobs(
        &mut self,
        packs_dir: &Path,
        hashes: &[[u8; 48]],
    ) -> Result<HashMap<[u8; 48], Vec<u8>>, String> {
        if hashes.is_empty() {
            return Ok(HashMap::new());
        }
        if !self.initialized {
            self.refresh(packs_dir)?;
        }
        let mut pending: Vec<_> = (0..hashes.len()).collect();
        let mut out = HashMap::with_capacity(hashes.len());
        let mut read = |pack: &ObjectPackIndex, indices: &[usize]| {
            let batch: Vec<_> = indices.iter().map(|&i| hashes[i]).collect();
            out.extend(pack.read_blobs_batched(&batch)?);
            Ok(())
        };
        self.visit_matches(&mut pending, |i| hashes[i], &mut read)?;
        if !pending.is_empty() {
            self.refresh(packs_dir)?;
            self.visit_matches(&mut pending, |i| hashes[i], read)?;
        }
        Ok(out)
    }
}

pub(crate) fn is_valid_sha384_hex(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn decode_sha384_hex(hex_str: &str) -> Result<[u8; 48], String> {
    if !is_valid_sha384_hex(hex_str) {
        return Err(format!("Invalid SHA-384 object address {hex_str}"));
    }
    let decoded = hex::decode(hex_str).map_err(|e| format!("Invalid SHA-384 hex {hex_str}: {e}"))?;
    let mut out = [0u8; 48];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated object pack header or table".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated object pack header or table".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_header_bytes(
    path: &Path,
    header: &[u8; HEADER_LEN],
    file_len: u64,
) -> Result<(u32, usize, usize, u64), String> {
    if &header[0..8] != PACK_MAGIC {
        return Err(format!("Corrupt object pack {}: invalid magic", path.display()));
    }
    let version = read_u32_le(header, 8)?;
    if version == 0 || version > PACK_SCHEMA_VERSION {
        return Err(format!(
            "{}: Unsupported object pack schemaVersion {version}. Upgrade ket.",
            path.display()
        ));
    }
    let flags = read_u32_le(header, 12)?;
    if (flags & !FLAG_ZSTD) != 0 {
        return Err(format!(
            "{}: Unsupported object pack flags {flags}. Upgrade ket.",
            path.display()
        ));
    }
    let entry_count = read_u32_le(header, 16)? as usize;
    let block_count = read_u32_le(header, 20)? as usize;
    let index_offset = read_u64_le(header, 24)?;
    let block_table_bytes = (block_count as u64)
        .checked_mul(BLOCK_META_LEN as u64)
        .ok_or_else(|| format!("Corrupt object pack {}: block table overflow", path.display()))?;
    let entry_table_bytes = (entry_count as u64)
        .checked_mul(INDEX_ENTRY_LEN as u64)
        .ok_or_else(|| format!("Corrupt object pack {}: index overflow", path.display()))?;
    let expected_end = index_offset
        .checked_add(block_table_bytes)
        .and_then(|v| v.checked_add(entry_table_bytes))
        .and_then(|v| v.checked_add(FOOTER_LEN as u64))
        .ok_or_else(|| format!("Corrupt object pack {}: size overflow", path.display()))?;
    if index_offset < HEADER_LEN as u64 || expected_end != file_len {
        return Err(format!(
            "Corrupt object pack {}: layout mismatch (index_offset={index_offset}, expected_end={expected_end}, file_len={file_len})",
            path.display()
        ));
    }
    Ok((flags, entry_count, block_count, index_offset))
}

type ParsedPackTables = (Vec<BlockMeta>, Vec<IndexEntry>, [u8; 48]);

fn parse_tables_and_footer(
    path: &Path,
    expected_pack_id: &str,
    index_offset: u64,
    entry_count: usize,
    block_count: usize,
    tail: &[u8],
) -> Result<ParsedPackTables, String> {
    let mut pos = 0usize;
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let file_offset = read_u64_le(tail, pos)?;
        let compressed_len = read_u32_le(tail, pos + 8)?;
        let uncompressed_len = read_u32_le(tail, pos + 12)?;
        pos += BLOCK_META_LEN;
        if uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES {
            return Err(format!(
                "Corrupt object pack {}: block exceeds maximum uncompressed size",
                path.display()
            ));
        }
        let block_end = file_offset
            .checked_add(u64::from(compressed_len))
            .ok_or_else(|| format!("Corrupt object pack {}: block offset overflow", path.display()))?;
        if file_offset < HEADER_LEN as u64 || block_end > index_offset {
            return Err(format!(
                "Corrupt object pack {}: block range out of bounds",
                path.display()
            ));
        }
        blocks.push(BlockMeta {
            file_offset,
            compressed_len,
            uncompressed_len,
        });
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_hash: Option<[u8; 48]> = None;
    for _ in 0..entry_count {
        let mut sha384 = [0u8; 48];
        sha384.copy_from_slice(
            tail.get(pos..pos + 48)
                .ok_or_else(|| format!("Truncated object pack {}", path.display()))?,
        );
        let block_idx = read_u32_le(tail, pos + 48)?;
        let offset_in_block = read_u32_le(tail, pos + 52)?;
        let raw_len = read_u32_le(tail, pos + 56)?;
        pos += INDEX_ENTRY_LEN;

        if let Some(prev) = prev_hash {
            if sha384 <= prev {
                return Err(format!(
                    "Corrupt object pack {}: index not strictly sorted",
                    path.display()
                ));
            }
        }
        prev_hash = Some(sha384);

        let block = blocks.get(block_idx as usize).ok_or_else(|| {
            format!(
                "Corrupt object pack {}: entry block_idx {block_idx} out of range",
                path.display()
            )
        })?;
        let end = offset_in_block
            .checked_add(raw_len)
            .ok_or_else(|| format!("Corrupt object pack {}: blob range overflow", path.display()))?;
        if end > block.uncompressed_len {
            return Err(format!(
                "Corrupt object pack {}: blob range exceeds uncompressed block",
                path.display()
            ));
        }
        entries.push(IndexEntry {
            sha384,
            block_idx,
            offset_in_block,
            raw_len,
        });
    }

    let footer = tail
        .get(pos..pos + FOOTER_LEN)
        .ok_or_else(|| format!("Truncated object pack footer {}", path.display()))?;
    if &footer[48..56] != PACK_FOOTER_MAGIC {
        return Err(format!(
            "Corrupt object pack {}: invalid footer magic",
            path.display()
        ));
    }
    let mut footer_sha384 = [0u8; 48];
    footer_sha384.copy_from_slice(&footer[0..48]);
    let expected_bytes = decode_sha384_hex(expected_pack_id)?;
    if footer_sha384 != expected_bytes {
        return Err(format!(
            "SHA-384 mismatch in object pack footer for {}",
            path.display()
        ));
    }
    Ok((blocks, entries, footer_sha384))
}

fn decompress_block_into(
    flags: u32,
    compressed: &[u8],
    uncompressed_len: u32,
    decompressor: &mut ket_lang::ZstdBlockDecompressor,
    dst: &mut Vec<u8>,
) -> Result<(), String> {
    let expected_len = uncompressed_len as usize;
    if expected_len > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err("Object pack block exceeds maximum uncompressed size".into());
    }
    if (flags & FLAG_ZSTD) != 0 {
        decompressor
            .decompress_into(compressed, dst, expected_len)
            .map_err(|e| format!("Corrupt zstd object pack block: {e}"))
    } else {
        if compressed.len() != expected_len {
            return Err(format!(
                "Raw object pack block size mismatch: expected {expected_len}, got {}",
                compressed.len()
            ));
        }
        dst.clear();
        dst.extend_from_slice(compressed);
        Ok(())
    }
}

fn decompress_block(flags: u32, compressed: &[u8], uncompressed_len: u32) -> Result<Vec<u8>, String> {
    let expected_len = uncompressed_len as usize;
    if expected_len > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err("Object pack block exceeds maximum uncompressed size".into());
    }
    if (flags & FLAG_ZSTD) != 0 {
        let out = ket_lang::zstd_decompress_block(compressed, expected_len)
            .map_err(|e| format!("Corrupt zstd object pack block: {e}"))?;
        if out.len() != expected_len {
            return Err(format!(
                "Object pack block size mismatch: expected {expected_len}, got {}",
                out.len()
            ));
        }
        Ok(out)
    } else {
        if compressed.len() != expected_len {
            return Err(format!(
                "Raw object pack block size mismatch: expected {expected_len}, got {}",
                compressed.len()
            ));
        }
        Ok(compressed.to_vec())
    }
}

impl ObjectPackIndex {
    pub(crate) fn open(path: &Path, expected_pack_id: &str) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if file_len < (HEADER_LEN + FOOTER_LEN) as u64 {
            return Err(format!("Truncated object pack {}", path.display()));
        }
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let (flags, entry_count, block_count, index_offset) =
            parse_header_bytes(path, &header, file_len)?;
        let tail_len = usize::try_from(file_len - index_offset)
            .map_err(|_| format!("Object pack index too large: {}", path.display()))?;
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
            flags,
            blocks,
            entries,
        })
    }

    pub(crate) fn blob_hashes_hex(&self) -> Vec<String> {
        self.entries.iter().map(|e| hex::encode(e.sha384)).collect()
    }

    fn find_entry(&self, hash: &[u8; 48]) -> Option<IndexEntry> {
        self.entries
            .binary_search_by(|e| e.sha384.cmp(hash))
            .ok()
            .map(|idx| self.entries[idx])
    }

    pub(crate) fn read_blob_bytes(&self, hash: &[u8; 48]) -> Result<Option<Vec<u8>>, String> {
        let Some(entry) = self.find_entry(hash) else {
            return Ok(None);
        };
        let block = self.blocks[entry.block_idx as usize];
        let mut file = File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.seek(SeekFrom::Start(block.file_offset))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut compressed = vec![0u8; block.compressed_len as usize];
        file.read_exact(&mut compressed)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let raw_block = decompress_block(self.flags, &compressed, block.uncompressed_len)?;
        let start = entry.offset_in_block as usize;
        let end = start + entry.raw_len as usize;
        let slice = raw_block
            .get(start..end)
            .ok_or_else(|| format!("Corrupt object pack {}: slice out of range", self.path.display()))?;
        let actual: [u8; 48] = fast_sha384(slice);
        if &actual != hash {
            return Err(format!(
                "SHA-384 mismatch for packed object {} in {}",
                hex::encode(hash),
                self.path.display()
            ));
        }
        Ok(Some(slice.to_vec()))
    }

    pub(crate) fn read_blobs_batched(
        &self,
        hashes: &[[u8; 48]],
    ) -> Result<HashMap<[u8; 48], Vec<u8>>, String> {
        let mut by_block: HashMap<u32, Vec<IndexEntry>> = HashMap::new();
        for hash in hashes {
            if let Some(entry) = self.find_entry(hash) {
                by_block.entry(entry.block_idx).or_default().push(entry);
            }
        }
        if by_block.is_empty() {
            return Ok(HashMap::new());
        }
        let mut block_ids: Vec<u32> = by_block.keys().copied().collect();
        block_ids.sort_unstable();
        let mut file = File::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut out = HashMap::with_capacity(hashes.len());
        let mut compressed = Vec::new();
        for block_idx in block_ids {
            let block = self.blocks[block_idx as usize];
            compressed.resize(block.compressed_len as usize, 0);
            file.seek(SeekFrom::Start(block.file_offset))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            file.read_exact(&mut compressed)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            let raw_block = decompress_block(self.flags, &compressed, block.uncompressed_len)?;
            for entry in &by_block[&block_idx] {
                let start = entry.offset_in_block as usize;
                let end = start + entry.raw_len as usize;
                let slice = raw_block.get(start..end).ok_or_else(|| {
                    format!(
                        "Corrupt object pack {}: slice out of range",
                        self.path.display()
                    )
                })?;
                let actual: [u8; 48] = fast_sha384(slice);
                if actual != entry.sha384 {
                    return Err(format!(
                        "SHA-384 mismatch for packed object {} in {}",
                        hex::encode(entry.sha384),
                        self.path.display()
                    ));
                }
                out.insert(entry.sha384, slice.to_vec());
            }
        }
        Ok(out)
    }
}

fn worker_count_for(items: usize) -> usize {
    if items <= 1 {
        return 1;
    }
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_PACK_WORKERS)
        .min(items)
}

fn estimated_node_bytes(node: &SemanticNode) -> usize {
    let layout_est = node.source_layout.as_ref().map_or(0, |l| {
        160 + l.prefix.len()
            + l.suffix.len()
            + l.file_header.as_ref().map_or(0, String::len)
            + l.header_sep.as_ref().map_or(0, SharedStr::len)
            + l.file_suffix.as_ref().map_or(0, SharedStr::len)
            + l.module_node_ids.len() * 48
            + l.import_deps.len() * 140
    });
    256 + node.body.len()
        + node.contract.signature.len()
        + node.edges.len() * 48
        + node.symbol_spans.len() * 64
        + node.external_imports.len() * 96
        + layout_est
}

struct PreparedEntry {
    index: IndexEntry,
    node_idx: usize,
    header: Option<NodeHeader>,
    compact_hash: Option<PackedNodeHashes>,
}

struct PreparedBlock {
    compressed: Vec<u8>,
    uncompressed_len: u32,
    entries: Vec<PreparedEntry>,
}

fn partition_nodes_into_blocks<'a>(
    nodes: &'a [(usize, &'a SemanticNode)],
) -> Vec<&'a [(usize, &'a SemanticNode)]> {
    let mut slices = Vec::new();
    let mut start = 0usize;
    let mut acc = 0usize;
    for (idx, (_, node)) in nodes.iter().enumerate() {
        let est = estimated_node_bytes(node);
        if idx > start && acc + est > TARGET_BLOCK_BYTES {
            slices.push(&nodes[start..idx]);
            start = idx;
            acc = 0;
        }
        acc += est;
    }
    if start < nodes.len() {
        slices.push(&nodes[start..]);
    }
    slices
}

fn build_block_slice_with_buf(
    slice: &[(usize, &SemanticNode)],
    header_mode: PackHeaderMode,
    raw_buf: &mut Vec<u8>,
) -> Result<PreparedBlock, String> {
    raw_buf.clear();
    let mut entries = Vec::with_capacity(slice.len());
    for &(node_idx, node) in slice {
        let offset = raw_buf.len();
        if ket_lang::legacy_binary_asset_digest(node).is_some() {
            serde_json::to_writer(&mut *raw_buf, &ContentObjectStore::stored_node(node))
                .map_err(|e| e.to_string())?;
        } else {
            serde_json::to_writer(&mut *raw_buf, node).map_err(|e| e.to_string())?;
        }
        let raw_slice = &raw_buf[offset..];
        let raw_len = u32::try_from(raw_slice.len())
            .map_err(|_| format!("Node {} exceeds 4 GiB pack blob limit", node.id))?;
        let offset_u32 = u32::try_from(offset)
            .map_err(|_| format!("Block overflow serializing node {}", node.id))?;
        let sha384: [u8; 48] = fast_sha384(raw_slice);
        let (header, compact_hash) = match header_mode {
            PackHeaderMode::None => (None, None),
            PackHeaderMode::CompactHashes => (
                None,
                Some(PackedNodeHashes {
                    node_idx,
                    contract_sha384: hash_contract_bytes(&node.contract),
                    blob_sha384: sha384,
                }),
            ),
            PackHeaderMode::FullHeaders => (
                Some(NodeHeader {
                    id: node.id.clone(),
                    module: node.module.to_string(),
                    name: node.name.clone(),
                    kind: node.kind.clone(),
                    language: node.language.to_string(),
                    contract_hash: hex::encode(hash_contract_bytes(&node.contract)),
                    blob_hash: hex::encode(sha384),
                }),
                None,
            ),
        };
        entries.push(PreparedEntry {
            index: IndexEntry {
                sha384,
                block_idx: 0,
                offset_in_block: offset_u32,
                raw_len,
            },
            node_idx,
            header,
            compact_hash,
        });
    }
    let uncompressed_len = u32::try_from(raw_buf.len())
        .map_err(|_| "Uncompressed object pack block exceeds u32".to_string())?;
    if raw_buf.len() > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err(format!(
            "Single node block of {} bytes exceeds maximum pack block size",
            raw_buf.len()
        ));
    }
    let compressed = ket_lang::zstd_compress_block(raw_buf, ZSTD_LEVEL)
        .map_err(|e| format!("zstd pack compress: {e}"))?;
    Ok(PreparedBlock {
        compressed,
        uncompressed_len,
        entries,
    })
}

struct HashingWriter<W> {
    inner: W,
    hasher: FastSha384,
    written: usize,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: FastSha384::new(),
            written: 0,
        }
    }

    fn write_hashed(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.hasher.update(bytes);
        self.inner.write_all(bytes)?;
        self.written += bytes.len();
        Ok(())
    }

    fn finish_with_footer(mut self) -> io::Result<([u8; 48], usize, W)> {
        let sha: [u8; 48] = self.hasher.finalize();
        self.inner.write_all(&sha)?;
        self.inner.write_all(PACK_FOOTER_MAGIC)?;
        self.inner.flush()?;
        self.written += FOOTER_LEN;
        Ok((sha, self.written, self.inner))
    }
}

/// Build and durably publish a content-addressed `.ket/objects/packs/<sha384>.kpack` archive
/// for `nodes` in parallel across CPU cores.
pub(crate) fn build_and_write_object_pack(
    packs_dir: &Path,
    nodes: &[&SemanticNode],
    header_mode: PackHeaderMode,
) -> Result<WrittenObjectPack, String> {
    let t_sort = std::time::Instant::now();
    let mut ordered_nodes: Vec<(usize, &SemanticNode)> = nodes.iter().copied().enumerate().collect();
    ordered_nodes.sort_unstable_by(|(_, a), (_, b)| {
        (
            a.module.as_str(),
            a.file_path.as_deref().unwrap_or(""),
            a.order_rank.unwrap_or(i64::MAX),
            a.id.as_str(),
        )
            .cmp(&(
                b.module.as_str(),
                b.file_path.as_deref().unwrap_or(""),
                b.order_rank.unwrap_or(i64::MAX),
                b.id.as_str(),
            ))
    });
    let slices = partition_nodes_into_blocks(&ordered_nodes);
    ket_core::startup_profile_span(
        "kpack.sort_partition",
        t_sort,
        &format!("nodes={} blocks={}", ordered_nodes.len(), slices.len()),
    );
    let t_blocks = std::time::Instant::now();
    let workers = worker_count_for(slices.len()).min(MAX_PACK_BUILD_WORKERS);

    let mut prepared_blocks: Vec<PreparedBlock> = if workers == 1 {
        let mut raw_buf = Vec::with_capacity(TARGET_BLOCK_BYTES + 4096);
        slices
            .iter()
            .map(|s| build_block_slice_with_buf(s, header_mode, &mut raw_buf))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let chunk_size = slices.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = slices
                .chunks(chunk_size)
                .map(|worker_slices| {
                    scope.spawn(move || {
                        let mut raw_buf = Vec::with_capacity(TARGET_BLOCK_BYTES + 4096);
                        worker_slices
                            .iter()
                            .map(|s| build_block_slice_with_buf(s, header_mode, &mut raw_buf))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(slices.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Object pack worker thread panicked".to_string())??;
                all.extend(part);
            }
            Ok::<_, String>(all)
        })?
    };
    ket_core::startup_profile_span(
        "kpack.encode_hash_compress",
        t_blocks,
        &format!("workers={workers} blocks={}", prepared_blocks.len()),
    );

    let t_assemble = std::time::Instant::now();
    let block_count = prepared_blocks.len();
    let total_entries: usize = prepared_blocks.iter().map(|b| b.entries.len()).sum();

    let mut block_metas = Vec::with_capacity(block_count);
    let mut index_entries = Vec::with_capacity(total_entries);
    let mut headers = if header_mode == PackHeaderMode::FullHeaders {
        Vec::with_capacity(total_entries)
    } else {
        Vec::new()
    };
    let mut compact_hashes = if header_mode == PackHeaderMode::CompactHashes {
        Vec::with_capacity(total_entries)
    } else {
        Vec::new()
    };
    let mut node_locs = Vec::with_capacity(total_entries);

    let mut cur_offset = HEADER_LEN as u64;
    for (block_idx, block) in prepared_blocks.iter_mut().enumerate() {
        let compressed_len = u32::try_from(block.compressed.len())
            .map_err(|_| "Compressed block exceeds u32".to_string())?;
        block_metas.push(BlockMeta {
            file_offset: cur_offset,
            compressed_len,
            uncompressed_len: block.uncompressed_len,
        });
        cur_offset += u64::from(compressed_len);
        for mut prepared in std::mem::take(&mut block.entries) {
            prepared.index.block_idx = block_idx as u32;
            node_locs.push(crate::graph_store::NodeLocEntry {
                node_id: nodes[prepared.node_idx].id.clone(),
                block_idx: prepared.index.block_idx,
                offset_in_block: prepared.index.offset_in_block,
                raw_len: prepared.index.raw_len,
                sha384: prepared.index.sha384,
            });
            index_entries.push(prepared.index);
            if let Some(header) = prepared.header {
                headers.push(header);
            }
            if let Some(ch) = prepared.compact_hash {
                compact_hashes.push(ch);
            }
        }
    }

    index_entries.sort_unstable_by_key(|a| a.sha384);
    index_entries.dedup_by(|a, b| a.sha384 == b.sha384);
    let entry_count = index_entries.len();
    let index_offset = cur_offset;
    ket_core::startup_profile_span(
        "kpack.assemble_index",
        t_assemble,
        &format!("entries={entry_count}"),
    );

    let t_write = std::time::Instant::now();
    ensure_directory(packs_dir)?;
    let err = |e: io::Error| format!("Atomic pack write in {}: {e}", packs_dir.display());
    let tmp = tempfile::Builder::new()
        .prefix(".ket-pack-tmp-")
        .tempfile_in(packs_dir)
        .map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }

    let (pack_sha384, total_written) = {
        let mut writer = HashingWriter::new(BufWriter::with_capacity(256 * 1024, tmp.as_file()));
        writer.write_hashed(PACK_MAGIC).map_err(err)?;
        writer
            .write_hashed(&PACK_SCHEMA_VERSION.to_le_bytes())
            .map_err(err)?;
        writer.write_hashed(&FLAG_ZSTD.to_le_bytes()).map_err(err)?;
        writer
            .write_hashed(&(entry_count as u32).to_le_bytes())
            .map_err(err)?;
        writer
            .write_hashed(&(block_count as u32).to_le_bytes())
            .map_err(err)?;
        writer
            .write_hashed(&index_offset.to_le_bytes())
            .map_err(err)?;

        for block in prepared_blocks {
            writer.write_hashed(&block.compressed).map_err(err)?;
        }
        for meta in &block_metas {
            writer
                .write_hashed(&meta.file_offset.to_le_bytes())
                .map_err(err)?;
            writer
                .write_hashed(&meta.compressed_len.to_le_bytes())
                .map_err(err)?;
            writer
                .write_hashed(&meta.uncompressed_len.to_le_bytes())
                .map_err(err)?;
        }
        for entry in &index_entries {
            writer.write_hashed(&entry.sha384).map_err(err)?;
            writer
                .write_hashed(&entry.block_idx.to_le_bytes())
                .map_err(err)?;
            writer
                .write_hashed(&entry.offset_in_block.to_le_bytes())
                .map_err(err)?;
            writer
                .write_hashed(&entry.raw_len.to_le_bytes())
                .map_err(err)?;
        }
        let (sha, written, _) = writer.finish_with_footer().map_err(err)?;
        (sha, written)
    };
    ket_core::startup_profile_span(
        "kpack.write_and_hash",
        t_write,
        &format!("bytes={total_written}"),
    );

    let t_sync = std::time::Instant::now();
    let pack_id = hex::encode(pack_sha384);
    let pack_path = packs_dir.join(format!("{pack_id}.kpack"));
    let bytes_written = if pack_path.is_file() {
        drop(tmp);
        0
    } else {
        tmp.as_file().sync_all().map_err(err)?;
        let sibling = tmp.into_temp_path().keep().map_err(|e| err(e.error))?;
        if let Err(e) = fs::rename(&sibling, &pack_path) {
            let _ = fs::remove_file(&sibling);
            return Err(format!("Atomic pack write {}: {e}", pack_path.display()));
        }
        sync_directory(packs_dir)?;
        total_written
    };
    ket_core::startup_profile_span("kpack.sync_rename", t_sync, "");

    let direct_blocks = block_metas
        .into_iter()
        .map(|b| crate::graph_store::KpackBlockInfo {
            file_offset: b.file_offset,
            compressed_len: b.compressed_len,
            uncompressed_len: b.uncompressed_len,
        })
        .collect();

    Ok(WrittenObjectPack {
        pack_id,
        headers,
        compact_hashes,
        entry_count,
        bytes_written,
        direct_layout: KpackDirectLayout {
            flags: FLAG_ZSTD,
            file_len: total_written as u64,
            blocks: direct_blocks,
            node_locs,
        },
    })
}

/// Result returned when streaming a staged node spool directly into a durable `.kpack` file.
#[derive(Debug)]
pub(crate) struct StreamedObjectPack {
    pub(crate) pack_id: String,
    pub(crate) merkle_root_hex: String,
    pub(crate) node_count: usize,
    pub(crate) compact_headers: Vec<CompactHeaderOwned>,
    pub(crate) bytes_written: usize,
}

#[derive(Clone, Copy)]
enum SpoolPackSource<'a> {
    Spool(usize),
    Added(&'a str),
}

struct BuiltWaveBlock {
    compressed: Vec<u8>,
    uncompressed_len: u32,
    entries: Vec<(u32, u32, [u8; 48])>,
    headers: Vec<CompactHeaderOwned>,
    leaves: Vec<(usize, MerkleShardLeaf)>,
}

enum WaveNodeInput {
    RawSpool(Vec<u8>),
    Owned(Box<SemanticNode>),
}

/// Stream public nodes from a [`ket_lang::StagedNodeSpool`] + [`ket_lang::StagedCrossFileLinks`]
/// directly into a content-addressed `.ket/objects/packs/<sha384>.kpack` file in bounded memory,
/// using bounded wave-parallel serialization, hashing, and zstd compression across `max_workers`
/// threads without ever retaining all blocks or node bodies simultaneously in RAM.
pub(crate) fn build_and_write_object_pack_streaming_from_spool(
    packs_dir: &Path,
    spool: &mut ket_lang::StagedNodeSpool,
    links: &ket_lang::StagedCrossFileLinks,
    max_workers: usize,
    cancel: Option<&AtomicBool>,
) -> Result<StreamedObjectPack, String> {
    let mut order = Vec::with_capacity(spool.len() + links.added_nodes.len());
    for (idx, rec) in spool.records().iter().enumerate() {
        if links.added_nodes.contains_key(&rec.id) {
            continue;
        }
        order.push((
            SpoolPackSource::Spool(idx),
            rec.raw_len as usize,
            rec.module.clone(),
            rec.file_path.clone(),
            rec.order_rank,
            rec.id.clone(),
        ));
    }
    for (id, node) in &links.added_nodes {
        order.push((
            SpoolPackSource::Added(id.as_str()),
            estimated_node_bytes(node),
            node.module.clone(),
            node.file_path.clone(),
            node.order_rank,
            node.id.clone(),
        ));
    }
    order.sort_unstable_by(|a, b| {
        (
            a.2.as_str(),
            a.3.as_deref().unwrap_or(""),
            a.4.unwrap_or(i64::MAX),
            a.5.as_str(),
        )
            .cmp(&(
                b.2.as_str(),
                b.3.as_deref().unwrap_or(""),
                b.4.unwrap_or(i64::MAX),
                b.5.as_str(),
            ))
    });

    let node_count = order.len();
    let mut block_ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut cur_est = 0usize;
    for (i, item) in order.iter().enumerate() {
        if i > start && cur_est.saturating_add(item.1) > TARGET_BLOCK_BYTES {
            block_ranges.push((start, i));
            start = i;
            cur_est = 0;
        }
        cur_est = cur_est.saturating_add(item.1);
        if cur_est >= TARGET_BLOCK_BYTES {
            block_ranges.push((start, i + 1));
            start = i + 1;
            cur_est = 0;
        }
    }
    if start < node_count {
        block_ranges.push((start, node_count));
    }

    ensure_directory(packs_dir)?;
    let err = |e: io::Error| format!("Atomic streaming pack write in {}: {e}", packs_dir.display());
    let mut tmp = tempfile::Builder::new()
        .prefix(".ket-pack-tmp-")
        .tempfile_in(packs_dir)
        .map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }

    let placeholder_hdr = [0u8; HEADER_LEN];
    tmp.as_file_mut().write_all(&placeholder_hdr).map_err(err)?;

    let mut block_metas: Vec<BlockMeta> = Vec::with_capacity(block_ranges.len());
    let mut index_entries: Vec<IndexEntry> = Vec::with_capacity(node_count);
    let mut compact_headers: Vec<CompactHeaderOwned> = Vec::with_capacity(node_count);
    let mut shard_leaves: Vec<Vec<MerkleShardLeaf>> = (0..256).map(|_| Vec::new()).collect();
    let mut cur_offset = HEADER_LEN as u64;

    let build_one_block = |items: Vec<WaveNodeInput>| -> Result<BuiltWaveBlock, String> {
        let mut raw_buf = Vec::with_capacity(TARGET_BLOCK_BYTES + 4096);
        let mut merkle_scratch = Vec::with_capacity(8192);
        let mut entries = Vec::with_capacity(items.len());
        let mut headers = Vec::with_capacity(items.len());
        let mut leaves = Vec::with_capacity(items.len());

        for item in items {
            let (mut node, pre_serialized) = match item {
                WaveNodeInput::RawSpool(raw_json) => {
                    let parsed: SemanticNode = serde_json::from_slice(&raw_json)
                        .map_err(|e| format!("Decode staged node from spool: {e}"))?;
                    (parsed, Some(raw_json))
                }
                WaveNodeInput::Owned(n) => (*n, None),
            };
            let has_delta = links.node_deltas.contains_key(&node.id);
            if has_delta {
                links.apply_to_node(&mut node);
            }
            let offset = raw_buf.len();
            if ket_lang::legacy_binary_asset_digest(&node).is_some() {
                node.compact();
                serde_json::to_writer(&mut raw_buf, &ContentObjectStore::stored_node(&node))
                    .map_err(|e| e.to_string())?;
            } else if !has_delta {
                if let Some(raw_json) = pre_serialized {
                    raw_buf.extend_from_slice(&raw_json);
                } else {
                    node.compact();
                    serde_json::to_writer(&mut raw_buf, &node).map_err(|e| e.to_string())?;
                }
            } else {
                node.compact();
                serde_json::to_writer(&mut raw_buf, &node).map_err(|e| e.to_string())?;
            }
            let raw_slice = &raw_buf[offset..];
            let raw_len = u32::try_from(raw_slice.len())
                .map_err(|_| format!("Node {} exceeds 4 GiB pack blob limit", node.id))?;
            let offset_u32 = u32::try_from(offset)
                .map_err(|_| format!("Block overflow serializing node {}", node.id))?;
            let blob_sha384: [u8; 48] = fast_sha384(raw_slice);
            let contract_sha384: [u8; 48] = hash_contract_bytes(&node.contract);

            let id = node.id.clone();
            let module = node.module.clone();
            let name = node.name.clone();
            let kind = node.kind.clone();
            let language = node.language.clone();

            let (_, value_digest, entry) =
                prehash_semantic_node_with_digest(Arc::new(node), &mut merkle_scratch, fast_sha512);
            leaves.push((
                entry.key_hash[0] as usize,
                MerkleShardLeaf {
                    key_hash: entry.key_hash,
                    key: entry.key,
                    value_digest,
                    leaf_hash: entry.leaf_hash,
                },
            ));
            headers.push(CompactHeaderOwned {
                id,
                module,
                name,
                kind,
                language,
                contract_sha384,
                blob_sha384,
            });
            entries.push((offset_u32, raw_len, blob_sha384));
        }

        let uncompressed_len = u32::try_from(raw_buf.len())
            .map_err(|_| "Uncompressed object pack block exceeds u32".to_string())?;
        if raw_buf.len() > MAX_UNCOMPRESSED_BLOCK_BYTES {
            return Err(format!(
                "Single node block of {} bytes exceeds maximum pack block size",
                raw_buf.len()
            ));
        }
        let compressed = ket_lang::zstd_compress_block(&raw_buf, ZSTD_LEVEL)
            .map_err(|e| format!("zstd pack compress: {e}"))?;
        Ok(BuiltWaveBlock {
            compressed,
            uncompressed_len,
            entries,
            headers,
            leaves,
        })
    };

    let workers = max_workers.clamp(1, 8);
    let wave_blocks = workers.max(1);
    let mut file_writer = BufWriter::with_capacity(256 * 1024, tmp.as_file_mut());

    for wave in block_ranges.chunks(wave_blocks) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Ingestion cancelled while writing object pack".into());
        }

        let mut spool_reads: Vec<(u32, usize, usize, usize)> = Vec::new();
        let mut wave_slots: Vec<Vec<Option<WaveNodeInput>>> = Vec::with_capacity(wave.len());
        for (b_local, &(s, e)) in wave.iter().enumerate() {
            let mut slot = Vec::with_capacity(e - s);
            for (pos, item) in order[s..e].iter().enumerate() {
                match item.0 {
                    SpoolPackSource::Spool(rec_idx) => {
                        let block_idx = spool.records()[rec_idx].block_idx;
                        spool_reads.push((block_idx, rec_idx, b_local, pos));
                        slot.push(None);
                    }
                    SpoolPackSource::Added(id) => {
                        let node = links
                            .added_nodes
                            .get(id)
                            .ok_or_else(|| format!("Missing added resource node {id}"))?
                            .clone();
                        slot.push(Some(WaveNodeInput::Owned(Box::new(node))));
                    }
                }
            }
            wave_slots.push(slot);
        }
        spool_reads.sort_unstable_by_key(|&(b_idx, rec_idx, _, _)| (b_idx, rec_idx));
        for (_, rec_idx, b_local, pos) in spool_reads {
            let mut raw = Vec::new();
            spool.read_node_raw_into(rec_idx, &mut raw)?;
            wave_slots[b_local][pos] = Some(WaveNodeInput::RawSpool(raw));
        }

        let wave_node_lists: Vec<Vec<WaveNodeInput>> = wave_slots
            .into_iter()
            .map(|slot| slot.into_iter().map(Option::unwrap).collect())
            .collect();

        let built_wave: Vec<BuiltWaveBlock> = if workers == 1 || wave_node_lists.len() == 1 {
            let mut out = Vec::with_capacity(wave_node_lists.len());
            for list in wave_node_lists {
                out.push(build_one_block(list)?);
            }
            out
        } else {
            let build_ref = &build_one_block;
            std::thread::scope(|scope| {
                let handles: Vec<_> = wave_node_lists
                    .into_iter()
                    .map(|list| scope.spawn(move || build_ref(list)))
                    .collect();
                let mut out = Vec::with_capacity(handles.len());
                for h in handles {
                    out.push(
                        h.join()
                            .map_err(|_| "Streaming pack block worker panicked".to_string())??,
                    );
                }
                Ok::<_, String>(out)
            })?
        };

        for built in built_wave {
            let compressed_len = u32::try_from(built.compressed.len())
                .map_err(|_| "Compressed block exceeds u32".to_string())?;
            let block_idx = u32::try_from(block_metas.len())
                .map_err(|_| "Object pack block count overflow".to_string())?;
            file_writer.write_all(&built.compressed).map_err(err)?;
            block_metas.push(BlockMeta {
                file_offset: cur_offset,
                compressed_len,
                uncompressed_len: built.uncompressed_len,
            });
            cur_offset = cur_offset.saturating_add(u64::from(compressed_len));
            for (offset_in_block, raw_len, sha384) in built.entries {
                index_entries.push(IndexEntry {
                    sha384,
                    block_idx,
                    offset_in_block,
                    raw_len,
                });
            }
            compact_headers.extend(built.headers);
            for (byte_idx, leaf) in built.leaves {
                shard_leaves[byte_idx].push(leaf);
            }
        }
    }
    file_writer.flush().map_err(err)?;
    drop(file_writer);

    index_entries.sort_unstable_by_key(|a| a.sha384);
    index_entries.dedup_by(|a, b| a.sha384 == b.sha384);
    let entry_count = index_entries.len();
    let block_count = block_metas.len();
    let index_offset = cur_offset;

    {
        let mut table_writer = BufWriter::with_capacity(256 * 1024, tmp.as_file_mut());
        for meta in &block_metas {
            table_writer
                .write_all(&meta.file_offset.to_le_bytes())
                .map_err(err)?;
            table_writer
                .write_all(&meta.compressed_len.to_le_bytes())
                .map_err(err)?;
            table_writer
                .write_all(&meta.uncompressed_len.to_le_bytes())
                .map_err(err)?;
        }
        for entry in &index_entries {
            table_writer.write_all(&entry.sha384).map_err(err)?;
            table_writer
                .write_all(&entry.block_idx.to_le_bytes())
                .map_err(err)?;
            table_writer
                .write_all(&entry.offset_in_block.to_le_bytes())
                .map_err(err)?;
            table_writer
                .write_all(&entry.raw_len.to_le_bytes())
                .map_err(err)?;
        }
        table_writer.flush().map_err(err)?;
    }

    let mut header_bytes = [0u8; HEADER_LEN];
    header_bytes[0..8].copy_from_slice(PACK_MAGIC);
    header_bytes[8..12].copy_from_slice(&PACK_SCHEMA_VERSION.to_le_bytes());
    header_bytes[12..16].copy_from_slice(&FLAG_ZSTD.to_le_bytes());
    header_bytes[16..20].copy_from_slice(&(entry_count as u32).to_le_bytes());
    header_bytes[20..24].copy_from_slice(&(block_count as u32).to_le_bytes());
    header_bytes[24..32].copy_from_slice(&index_offset.to_le_bytes());

    let file = tmp.as_file_mut();
    file.seek(SeekFrom::Start(0)).map_err(err)?;
    file.write_all(&header_bytes).map_err(err)?;
    file.flush().map_err(err)?;
    file.seek(SeekFrom::Start(0)).map_err(err)?;

    let mut hasher = FastSha384::new();
    let mut hash_buf = vec![0u8; 256 * 1024];
    let mut hashed_bytes = 0usize;
    loop {
        let n = file.read(&mut hash_buf).map_err(err)?;
        if n == 0 {
            break;
        }
        hasher.update(&hash_buf[..n]);
        hashed_bytes = hashed_bytes.saturating_add(n);
    }
    let pack_sha384: [u8; 48] = hasher.finalize();
    file.write_all(&pack_sha384).map_err(err)?;
    file.write_all(PACK_FOOTER_MAGIC).map_err(err)?;
    file.flush().map_err(err)?;
    let total_written = hashed_bytes.saturating_add(FOOTER_LEN);

    let pack_id = hex::encode(pack_sha384);
    let pack_path = packs_dir.join(format!("{pack_id}.kpack"));
    let bytes_written = if pack_path.is_file() {
        drop(tmp);
        0
    } else {
        tmp.as_file().sync_all().map_err(err)?;
        let sibling = tmp.into_temp_path().keep().map_err(|e| err(e.error))?;
        if let Err(e) = fs::rename(&sibling, &pack_path) {
            let _ = fs::remove_file(&sibling);
            return Err(format!("Atomic pack write {}: {e}", pack_path.display()));
        }
        sync_directory(packs_dir)?;
        total_written
    };

    let mut shard_summaries: Box<[MerkleShardSummary; 256]> =
        vec![MerkleShardSummary::default(); 256]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    if workers > 1 && node_count >= 2048 {
        let leaves_slice = shard_leaves.as_slice();
        let chunk_sz = 256usize.div_ceil(workers);
        let computed: Vec<(usize, MerkleShardSummary)> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk_start in (0..256).step_by(chunk_sz) {
                let chunk_end = (chunk_start + chunk_sz).min(256);
                handles.push(scope.spawn(move || {
                    let mut local = Vec::new();
                    for (offset, leaves) in leaves_slice[chunk_start..chunk_end].iter().enumerate() {
                        if !leaves.is_empty() {
                            let idx = chunk_start + offset;
                            local.push((
                                idx,
                                compute_shard_summary_from_leaves(leaves, fast_sha512),
                            ));
                        }
                    }
                    local
                }));
            }
            let mut all = Vec::new();
            for h in handles {
                all.extend(h.join().expect("merkle shard summary worker panicked"));
            }
            all
        });
        for (idx, summary) in computed {
            shard_summaries[idx] = summary;
        }
    } else {
        for (idx, leaves) in shard_leaves.iter().enumerate() {
            if !leaves.is_empty() {
                shard_summaries[idx] = compute_shard_summary_from_leaves(leaves, fast_sha512);
            }
        }
    }
    let merkle_root_hex = hex::encode(compute_root_from_shard_summaries(
        &shard_summaries,
        fast_sha512,
    ));

    compact_headers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(StreamedObjectPack {
        pack_id,
        merkle_root_hex,
        node_count,
        compact_headers,
        bytes_written,
    })
}

/// Stream `.kpack` blocks with at most one outstanding block per worker,
/// invoking `process_block` in parallel on each decoded block and delivering results in exact
/// deterministic block order to `on_wave_output` without retaining full pack contents in RAM.
pub(crate) fn stream_kpack_blocks_wave_parallel<T, F, M>(
    pack_path: &Path,
    expected_pack_id: &str,
    max_workers: usize,
    cancel: Option<&AtomicBool>,
    process_block: F,
    mut on_wave_output: M,
) -> Result<(), String>
where
    T: Send,
    F: Fn(&[SemanticNode]) -> Result<T, String> + Sync,
    M: FnMut(T) -> Result<(), String>,
{
    let layout = read_kpack_layout_for_graph(pack_path, expected_pack_id)?;
    let block_count = layout.blocks.len();
    if block_count == 0 {
        return Ok(());
    }
    let mut per_block: Vec<Vec<(u32, u32)>> = vec![Vec::new(); block_count];
    for entry in &layout.entries {
        per_block[entry.block_idx as usize].push((entry.offset_in_block, entry.raw_len));
    }
    let file = crate::graph_store::PositionalFile::open(pack_path)?;
    let workers = max_workers.clamp(1, 8).min(block_count);
    let decode = |idx: usize, decoder: &mut ket_lang::ZstdBlockDecompressor| {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Ingestion cancelled while streaming object pack".into());
        }
        let meta = layout.blocks[idx];
        let comp = file.read_vec_at(meta.file_offset, meta.compressed_len as usize)?;
        let mut raw = Vec::with_capacity(meta.uncompressed_len as usize);
        decompress_block_into(layout.flags, &comp, meta.uncompressed_len, decoder, &mut raw)?;
        let mut nodes = Vec::with_capacity(per_block[idx].len());
        for &(off, len) in &per_block[idx] {
            let start = off as usize;
            let bytes = raw.get(start..start + len as usize)
                .ok_or_else(|| format!("Invalid packed node range in {}", pack_path.display()))?;
            nodes.push(serde_json::from_slice(bytes).map_err(|err| {
                format!("Corrupt packed node in {}: {err}", pack_path.display())
            })?);
        }
        process_block(&nodes)
    };

    if workers == 1 {
        let mut decoder = ket_lang::ZstdBlockDecompressor::new()?;
        for idx in 0..block_count {
            on_wave_output(decode(idx, &mut decoder)?)?;
        }
        return Ok(());
    }

    std::thread::scope(|scope| {
        let mut receivers = Vec::with_capacity(workers);
        let mut handles = Vec::with_capacity(workers);
        for lane in 0..workers {
            let (tx, rx) = std::sync::mpsc::sync_channel(0);
            receivers.push(rx);
            let decode = &decode;
            handles.push(scope.spawn(move || {
                let mut decoder = ket_lang::ZstdBlockDecompressor::new()?;
                for idx in (lane..block_count).step_by(workers) {
                    let result = decode(idx, &mut decoder)?;
                    if tx.send(result).is_err() {
                        break;
                    }
                }
                Ok::<_, String>(())
            }));
        }
        let output = (0..block_count).try_for_each(|idx| {
            let item = receivers[idx % workers].recv()
                .map_err(|_| "Object pack reader stopped early".to_string())?;
            on_wave_output(item)
        });
        drop(receivers);
        for handle in handles {
            handle.join().map_err(|_| "Object pack reader panicked".to_string())??;
        }
        output
    })
}

/// Sequentially stream and decode every [`SemanticNode`] from a verified `.kpack` archive one
/// 512 KiB block at a time, using a single reusable decompression buffer so peak memory stays
/// strictly bounded regardless of total repository node count.
#[allow(dead_code)]
pub(crate) fn stream_nodes_from_kpack_sequential(
    pack_path: &Path,
    expected_pack_id: &str,
    cancel: Option<&AtomicBool>,
    mut on_node: impl FnMut(SemanticNode) -> Result<(), String>,
) -> Result<(), String> {
    let layout = read_kpack_layout_for_graph(pack_path, expected_pack_id)?;
    let mut per_block: Vec<Vec<(u32, u32, [u8; 48])>> = vec![Vec::new(); layout.blocks.len()];
    for entry in &layout.entries {
        per_block[entry.block_idx as usize].push((
            entry.offset_in_block,
            entry.raw_len,
            entry.sha384,
        ));
    }
    let mut file = File::open(pack_path).map_err(|e| format!("{}: {e}", pack_path.display()))?;
    let mut decompressor = ket_lang::ZstdBlockDecompressor::new()?;
    let mut comp_buf = Vec::new();
    let mut raw_buf = Vec::with_capacity(TARGET_BLOCK_BYTES + 4096);

    for (b_idx, meta) in layout.blocks.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Ingestion cancelled while streaming object pack".into());
        }
        let items = &per_block[b_idx];
        if items.is_empty() {
            continue;
        }
        file.seek(SeekFrom::Start(meta.file_offset))
            .map_err(|e| format!("{}: {e}", pack_path.display()))?;
        comp_buf.resize(meta.compressed_len as usize, 0);
        file.read_exact(&mut comp_buf)
            .map_err(|e| format!("{}: {e}", pack_path.display()))?;
        decompress_block_into(
            layout.flags,
            &comp_buf,
            meta.uncompressed_len,
            &mut decompressor,
            &mut raw_buf,
        )?;
        for &(off, len, expected_sha) in items {
            let s = off as usize;
            let e = s + len as usize;
            let slice = raw_buf
                .get(s..e)
                .ok_or_else(|| format!("Corrupt object pack {}: slice out of range", pack_path.display()))?;
            if fast_sha384(slice) != expected_sha {
                return Err(format!(
                    "SHA-384 mismatch streaming packed object from {}",
                    pack_path.display()
                ));
            }
            let mut node: SemanticNode = serde_json::from_slice(slice)
                .map_err(|err| format!("Corrupt packed node JSON: {err}"))?;
            node.compact();
            on_node(node)?;
        }
    }
    Ok(())
}

/// Read, integrity-verify, and parallel-decode all [`SemanticNode`]s from a `.kpack` file.
pub(crate) fn read_all_nodes_from_pack_parallel(
    path: &Path,
    expected_pack_id: &str,
) -> Result<Vec<Arc<SemanticNode>>, String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated object pack {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let (flags, entry_count, block_count, index_offset) =
        parse_header_bytes(path, &header, raw.len() as u64)?;
    let (blocks, entries, footer_sha384) = parse_tables_and_footer(
        path,
        expected_pack_id,
        index_offset,
        entry_count,
        block_count,
        &raw[index_offset as usize..],
    )?;

    let mut per_block: Vec<Vec<(u32, u32)>> = vec![Vec::new(); block_count];
    for entry in &entries {
        per_block[entry.block_idx as usize].push((entry.offset_in_block, entry.raw_len));
    }

    let raw_slice = raw.as_slice();
    let hashed_prefix = &raw_slice[..raw_slice.len() - FOOTER_LEN];
    let blocks_ref = blocks.as_slice();
    let per_block_ref = per_block.as_slice();

    let decode_block_idx = |block_idx: usize, interner: &mut ScopedNodeInterner| -> Result<Vec<Arc<SemanticNode>>, String> {
        let meta = blocks_ref[block_idx];
        let start = meta.file_offset as usize;
        let end = start + meta.compressed_len as usize;
        let raw_block = decompress_block(flags, &raw_slice[start..end], meta.uncompressed_len)?;
        let ranges = &per_block_ref[block_idx];
        let mut out = Vec::with_capacity(ranges.len());
        for &(off, len) in ranges {
            let s = off as usize;
            let e = s + len as usize;
            let mut node: SemanticNode = serde_json::from_slice(&raw_block[s..e])
                .map_err(|err| format!("Corrupt packed node in {}: {err}", path.display()))?;
            crate::object_store::compact_node(&mut node);
            interner.intern_node(&mut node);
            out.push(Arc::new(node));
        }
        Ok(out)
    };

    let workers = worker_count_for(block_count);
    let next_block = AtomicUsize::new(0);
    let (hash_ok, decoded) = std::thread::scope(|scope| {
        let hash_handle = scope.spawn(move || fast_sha384(hashed_prefix) == footer_sha384);
        let decoded = if workers == 1 {
            let mut interner = ScopedNodeInterner::new();
            let mut all = Vec::with_capacity(entry_count);
            for idx in 0..block_count {
                all.extend(decode_block_idx(idx, &mut interner)?);
            }
            Ok::<_, String>(all)
        } else {
            let next_ref = &next_block;
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(move || {
                        let mut interner = ScopedNodeInterner::new();
                        let mut part = Vec::new();
                        loop {
                            let start = next_ref.fetch_add(4, Ordering::Relaxed);
                            if start >= block_count {
                                break;
                            }
                            let end = (start + 4).min(block_count);
                            for idx in start..end {
                                part.extend(decode_block_idx(idx, &mut interner)?);
                            }
                        }
                        Ok::<_, String>(part)
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(entry_count);
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Object pack hydration worker panicked".to_string())??;
                all.extend(part);
            }
            Ok(all)
        };
        let ok = hash_handle
            .join()
            .map_err(|_| "Object pack hash worker panicked".to_string())?;
        Ok::<_, String>((ok, decoded))
    })?;
    drop(raw);
    if !hash_ok {
        return Err(format!(
            "SHA-384 mismatch for object pack {}",
            path.display()
        ));
    }
    decoded
}

type ParsedPackCsr = (Vec<BlockMeta>, Vec<usize>, Vec<(u32, u32)>, [u8; 48]);

fn parse_tables_and_footer_csr(
    path: &Path,
    expected_pack_id: &str,
    index_offset: u64,
    entry_count: usize,
    block_count: usize,
    tail: &[u8],
) -> Result<ParsedPackCsr, String> {
    let mut pos = 0usize;
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let file_offset = read_u64_le(tail, pos)?;
        let compressed_len = read_u32_le(tail, pos + 8)?;
        let uncompressed_len = read_u32_le(tail, pos + 12)?;
        pos += BLOCK_META_LEN;
        if uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES {
            return Err(format!(
                "Corrupt object pack {}: block exceeds maximum uncompressed size",
                path.display()
            ));
        }
        let block_end = file_offset
            .checked_add(u64::from(compressed_len))
            .ok_or_else(|| format!("Corrupt object pack {}: block offset overflow", path.display()))?;
        if file_offset < HEADER_LEN as u64 || block_end > index_offset {
            return Err(format!(
                "Corrupt object pack {}: block range out of bounds",
                path.display()
            ));
        }
        blocks.push(BlockMeta {
            file_offset,
            compressed_len,
            uncompressed_len,
        });
    }

    let entries_start = pos;
    let entries_byte_len = entry_count
        .checked_mul(INDEX_ENTRY_LEN)
        .ok_or_else(|| format!("Corrupt object pack {}: index overflow", path.display()))?;
    let entries_bytes = tail
        .get(entries_start..entries_start + entries_byte_len)
        .ok_or_else(|| format!("Truncated object pack {}", path.display()))?;
    pos += entries_byte_len;

    let mut block_counts = vec![0usize; block_count];
    let mut prev_hash: Option<&[u8]> = None;
    for chunk in entries_bytes.as_chunks::<INDEX_ENTRY_LEN>().0 {
        let sha = &chunk[..48];
        if let Some(prev) = prev_hash {
            if sha <= prev {
                return Err(format!(
                    "Corrupt object pack {}: index not strictly sorted",
                    path.display()
                ));
            }
        }
        prev_hash = Some(sha);
        let block_idx = u32::from_le_bytes([chunk[48], chunk[49], chunk[50], chunk[51]]) as usize;
        let offset_in_block = u32::from_le_bytes([chunk[52], chunk[53], chunk[54], chunk[55]]);
        let raw_len = u32::from_le_bytes([chunk[56], chunk[57], chunk[58], chunk[59]]);
        let block = blocks.get(block_idx).ok_or_else(|| {
            format!(
                "Corrupt object pack {}: entry block_idx {block_idx} out of range",
                path.display()
            )
        })?;
        let end = offset_in_block
            .checked_add(raw_len)
            .ok_or_else(|| format!("Corrupt object pack {}: blob range overflow", path.display()))?;
        if end > block.uncompressed_len {
            return Err(format!(
                "Corrupt object pack {}: blob range exceeds uncompressed block",
                path.display()
            ));
        }
        block_counts[block_idx] += 1;
    }

    let footer = tail
        .get(pos..pos + FOOTER_LEN)
        .ok_or_else(|| format!("Truncated object pack footer {}", path.display()))?;
    if &footer[48..56] != PACK_FOOTER_MAGIC {
        return Err(format!(
            "Corrupt object pack {}: invalid footer magic",
            path.display()
        ));
    }
    let mut footer_sha384 = [0u8; 48];
    footer_sha384.copy_from_slice(&footer[0..48]);
    let expected_bytes = decode_sha384_hex(expected_pack_id)?;
    if footer_sha384 != expected_bytes {
        return Err(format!(
            "SHA-384 mismatch in object pack footer for {}",
            path.display()
        ));
    }

    let mut block_starts = Vec::with_capacity(block_count + 1);
    let mut cursor = 0usize;
    for &c in &block_counts {
        block_starts.push(cursor);
        cursor += c;
    }
    block_starts.push(cursor);
    let mut write_pos = block_starts[..block_count].to_vec();
    let mut flat_ranges = vec![(0u32, 0u32); entry_count];
    for chunk in entries_bytes.as_chunks::<INDEX_ENTRY_LEN>().0 {
        let block_idx = u32::from_le_bytes([chunk[48], chunk[49], chunk[50], chunk[51]]) as usize;
        let offset_in_block = u32::from_le_bytes([chunk[52], chunk[53], chunk[54], chunk[55]]);
        let raw_len = u32::from_le_bytes([chunk[56], chunk[57], chunk[58], chunk[59]]);
        let slot = write_pos[block_idx];
        flat_ranges[slot] = (offset_in_block, raw_len);
        write_pos[block_idx] = slot + 1;
    }

    Ok((blocks, block_starts, flat_ranges, footer_sha384))
}

/// Read, integrity-verify, parallel-decode, and directly construct a [`SemanticGraph`] from
/// a `.kpack` file by fusing JSON decoding, asset hydration, and hardware SHA-512 Merkle
/// pre-hashing in a single cache-hot parallel pass while concurrently verifying full-file SHA-384.
pub(crate) fn read_and_build_graph_from_pack_parallel<F>(
    path: &Path,
    expected_pack_id: &str,
    store_root: &Path,
    hydrate_asset: F,
) -> Result<SemanticGraph, String>
where
    F: Fn(SemanticNode) -> Result<SemanticNode, String> + Sync,
{
    type WorkerOutput = (Vec<Vec<PrehashedMerkleEntry<SemanticNode>>>, GraphAuxMeta);

    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated object pack {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let (flags, entry_count, block_count, index_offset) =
        parse_header_bytes(path, &header, raw.len() as u64)?;
    let (blocks, block_starts, flat_ranges, footer_sha384) = parse_tables_and_footer_csr(
        path,
        expected_pack_id,
        index_offset,
        entry_count,
        block_count,
        &raw[index_offset as usize..],
    )?;

    let raw_slice = raw.as_slice();
    let hashed_prefix = &raw_slice[..raw_slice.len() - FOOTER_LEN];
    let blocks_ref = blocks.as_slice();
    let block_starts_ref = block_starts.as_slice();
    let flat_ranges_ref = flat_ranges.as_slice();
    let hydrate_ref = &hydrate_asset;
    let workers = worker_count_for(block_count);
    let next_block = AtomicUsize::new(0);

    let (hash_ok, partials) = std::thread::scope(|scope| {
        let hash_handle = scope.spawn(move || fast_sha384(hashed_prefix) == footer_sha384);

        let run_worker = || -> Result<WorkerOutput, String> {
            let mut local_buckets: Vec<Vec<PrehashedMerkleEntry<SemanticNode>>> =
                (0..256).map(|_| Vec::new()).collect();
            let mut local_aux = GraphAuxMeta::default();
            let mut interner = ScopedNodeInterner::new();
            let mut scratch = Vec::with_capacity(8192);
            let mut decompressor = ket_lang::ZstdBlockDecompressor::new()?;
            let mut raw_block = Vec::with_capacity(TARGET_BLOCK_BYTES + 64 * 1024);
            loop {
                let start_idx = next_block.fetch_add(2, Ordering::Relaxed);
                if start_idx >= block_count {
                    break;
                }
                let end_idx = (start_idx + 2).min(block_count);
                for block_idx in start_idx..end_idx {
                    let meta = blocks_ref[block_idx];
                    let start = meta.file_offset as usize;
                    let end = start + meta.compressed_len as usize;
                    decompress_block_into(
                        flags,
                        &raw_slice[start..end],
                        meta.uncompressed_len,
                        &mut decompressor,
                        &mut raw_block,
                    )?;
                    let r_start = block_starts_ref[block_idx];
                    let r_end = block_starts_ref[block_idx + 1];
                    for &(off, len) in &flat_ranges_ref[r_start..r_end] {
                        let s = off as usize;
                        let e = s + len as usize;
                        let mut node: SemanticNode = serde_json::from_slice(&raw_block[s..e])
                            .map_err(|err| {
                                format!("Corrupt packed node in {}: {err}", path.display())
                            })?;
                        crate::object_store::compact_node(&mut node);
                        interner.intern_node(&mut node);
                        let node = hydrate_ref(node)?;
                        let (_, entry) =
                            prehash_semantic_node(Arc::new(node), &mut scratch, fast_sha512);
                        let byte_bucket = entry.key_hash[0] as usize;
                        local_aux.record_node(&entry.key, &entry.value);
                        local_buckets[byte_bucket].push(entry);
                    }
                }
            }
            Ok((local_buckets, local_aux))
        };

        let partials = if workers == 1 {
            vec![run_worker()?]
        } else {
            let handles: Vec<_> = (0..workers)
                .map(|_| scope.spawn(run_worker))
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(
                    handle
                        .join()
                        .map_err(|_| "Object pack hydration worker panicked".to_string())??,
                );
            }
            out
        };

        let ok = hash_handle
            .join()
            .map_err(|_| "Object pack hash worker panicked".to_string())?;
        Ok::<_, String>((ok, partials))
    })?;
    drop(flat_ranges);
    drop(block_starts);
    drop(blocks);
    drop(raw);

    if !hash_ok {
        return Err(format!(
            "SHA-384 mismatch for object pack {}",
            path.display()
        ));
    }

    let mut worker_shards = Vec::with_capacity(partials.len());
    let mut aux_meta = GraphAuxMeta::default();
    for (local_buckets, local_aux) in partials {
        aux_meta.merge(local_aux);
        worker_shards.push(local_buckets);
    }
    Ok(
        SemanticGraph::from_prehashed_byte_shards(worker_shards, aux_meta, fast_sha512)
            .with_store_root(store_root),
    )
}

/// Exhaustively verify an object packfile for `ket fsck`: validates header, schema version,
/// full-file `SHA-384`, sorted index, every block, and every blob's `SHA-384` + JSON decode.
pub(crate) fn verify_pack_exhaustive(
    path: &Path,
    expected_pack_id: &str,
) -> Result<usize, String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated object pack {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let (flags, entry_count, block_count, index_offset) =
        parse_header_bytes(path, &header, raw.len() as u64)?;
    let (blocks, entries, footer_sha384) = parse_tables_and_footer(
        path,
        expected_pack_id,
        index_offset,
        entry_count,
        block_count,
        &raw[index_offset as usize..],
    )?;
    let computed_sha384: [u8; 48] = fast_sha384(&raw[..raw.len() - FOOTER_LEN]);
    if computed_sha384 != footer_sha384 {
        return Err(format!(
            "SHA-384 mismatch for object pack {}",
            path.display()
        ));
    }

    let mut per_block: Vec<Vec<IndexEntry>> = vec![Vec::new(); block_count];
    for &entry in &entries {
        per_block[entry.block_idx as usize].push(entry);
    }

    let verify_block = |block_idx: usize| -> Result<(), String> {
        let meta = blocks[block_idx];
        let start = meta.file_offset as usize;
        let end = start + meta.compressed_len as usize;
        let raw_block = decompress_block(flags, &raw[start..end], meta.uncompressed_len)?;
        for entry in &per_block[block_idx] {
            let s = entry.offset_in_block as usize;
            let e = s + entry.raw_len as usize;
            let slice = &raw_block[s..e];
            let actual: [u8; 48] = fast_sha384(slice);
            if actual != entry.sha384 {
                return Err(format!(
                    "SHA-384 mismatch for packed object {} in {}",
                    hex::encode(entry.sha384),
                    path.display()
                ));
            }
            let _: SemanticNode = schema::decode(slice).map_err(|err| {
                format!(
                    "Corrupt packed object {} in {}: {err}",
                    hex::encode(entry.sha384),
                    path.display()
                )
            })?;
        }
        Ok(())
    };

    let workers = worker_count_for(block_count);
    if workers == 1 {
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
                    .map_err(|_| "Object pack fsck worker panicked".to_string())??;
            }
            Ok::<_, String>(())
        })?;
    }

    Ok(entry_count)
}

#[cfg(test)]
mod ordered_reader_tests {
    use super::*;

    #[test]
    fn preserves_block_order_and_unblocks_workers_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let nodes: Vec<SemanticNode> = (0..9)
            .map(|i| {
                serde_json::from_value(serde_json::json!({
                    "id": format!("n{i}"), "name": format!("item{i}"), "module": "m",
                    "kind": ket_core::NodeKind::Function, "body": "x".repeat(TARGET_BLOCK_BYTES)
                }))
                .unwrap()
            })
            .collect();
        let pack = build_and_write_object_pack(
            dir.path(),
            &nodes.iter().collect::<Vec<_>>(),
            PackHeaderMode::None,
        )
        .unwrap();
        let path = dir.path().join(format!("{}.kpack", pack.pack_id));
        for workers in [1, 3, 8] {
            let mut ids = Vec::new();
            stream_kpack_blocks_wave_parallel(
                &path,
                &pack.pack_id,
                workers,
                None,
                |block| Ok(block[0].id.clone()),
                |id| {
                    ids.push(id);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(ids, nodes.iter().map(|n| n.id.clone()).collect::<Vec<_>>());
        }
        for fail_in_worker in [false, true] {
            let err = stream_kpack_blocks_wave_parallel(
                &path,
                &pack.pack_id,
                3,
                None,
                |block| {
                    if fail_in_worker && block[0].id == "n1" {
                        return Err("worker error".into());
                    }
                    Ok(())
                },
                |()| if fail_in_worker { Ok(()) } else { Err("sink error".into()) },
            )
            .unwrap_err();
            assert_eq!(err, if fail_in_worker { "worker error" } else { "sink error" });
        }
    }
}
