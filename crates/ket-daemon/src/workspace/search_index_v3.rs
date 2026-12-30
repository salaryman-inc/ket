//! File-backed sectioned v3 search index (`seg-<hash>.v3.bin` + atomic pointer manifest
//! `index.v1.bin`) with bounded positional block reads, per-block SHA-256 integrity checks,
//! lazy module/file bucket loading, and byte-budget LRU caching.

use super::search_index::{
    BaseDocMeta, FileBucket, ModuleBucket, TrigramEntry, BASE_FORMAT_VERSION_V3, INDEX_MAGIC,
    NONE_IDX, SEARCH_FLAG_EXTERNAL_SEG, SEARCH_FLAG_ZSTD, SEARCH_ZSTD_LEVEL,
};
use crate::graph_store::PositionalFile;
use ket_core::{BoundedArcLru, CacheMetricsSnapshot, NodeId, ArenaSpan, CompactStrArena, CompactStrArenaBuilder, WorkspaceCacheBudgets};
use ket_crypto::fast_sha256;
use ket_crypto::persistence::{ensure_directory, sync_directory};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const SEG_MAGIC: &[u8; 8] = b"KETSSEG3";
const SEG_PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 4 + 4 + 4 + 8 + 32;
const MAX_SEG_HEADER_COMP_BYTES: usize = 32 * 1024 * 1024;
const MAX_SEG_HEADER_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_SEG_BLOCK_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const DOC_BLOCK_SIZE: usize = 2048;
const TRIGRAM_BLOCK_TARGET_BYTES: usize = 96 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SearchBucketKey {
    Modules,
    Files,
}

#[derive(Debug)]
enum SearchBucketEntry {
    Modules(LoadedModules),
    Files(LoadedFiles),
}

/// Pinned handle to cached module buckets keeping `BoundedArcLru` reader accounting exact.
#[derive(Debug, Clone)]
pub(super) struct LoadedModulesHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for LoadedModulesHandle {
    type Target = LoadedModules;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::Modules(ref m) => m,
            SearchBucketEntry::Files(_) => unreachable!("LoadedModulesHandle holds Modules"),
        }
    }
}

/// Pinned handle to cached file buckets keeping `BoundedArcLru` reader accounting exact.
#[derive(Debug, Clone)]
pub(super) struct LoadedFilesHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for LoadedFilesHandle {
    type Target = LoadedFiles;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::Files(ref f) => f,
            SearchBucketEntry::Modules(_) => unreachable!("LoadedFilesHandle holds Files"),
        }
    }
}

/// Decoded module bucket section loaded lazily on first module filter or ACL check.
#[derive(Debug)]
pub(super) struct LoadedModules {
    pub(super) string_arena: Vec<u8>,
    pub(super) modules: Vec<ModuleBucket>,
    pub(super) module_doc_ids: Vec<u32>,
}

impl LoadedModules {
    #[inline]
    pub(super) fn arena_str(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start + len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    #[inline]
    pub(super) fn module_raw(&self, idx: usize) -> &str {
        let m = &self.modules[idx];
        self.arena_str(m.raw_off, m.raw_len)
    }

    #[inline]
    pub(super) fn module_slash(&self, idx: usize) -> &str {
        let m = &self.modules[idx];
        self.arena_str(m.slash_off, m.slash_len)
    }

    #[inline]
    pub(super) fn module_docs(&self, idx: usize) -> &[u32] {
        let m = &self.modules[idx];
        let start = m.doc_ids_off as usize;
        &self.module_doc_ids[start..start + m.doc_ids_len as usize]
    }
}

/// Decoded file bucket section loaded lazily on first file filter.
#[derive(Debug)]
pub(super) struct LoadedFiles {
    pub(super) string_arena: Vec<u8>,
    pub(super) files: Vec<FileBucket>,
    pub(super) file_doc_ids: Vec<u32>,
}

impl LoadedFiles {
    #[inline]
    pub(super) fn arena_str(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start + len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    #[inline]
    pub(super) fn file_path(&self, idx: usize) -> &str {
        let f = &self.files[idx];
        self.arena_str(f.path_off, f.path_len)
    }

    #[inline]
    pub(super) fn file_docs(&self, idx: usize) -> &[u32] {
        let f = &self.files[idx];
        let start = f.doc_ids_off as usize;
        &self.file_doc_ids[start..start + f.doc_ids_len as usize]
    }
}

/// Decoded block of up to `DOC_BLOCK_SIZE` consecutive base documents with a self-contained string arena.
#[derive(Debug)]
pub(super) struct DecodedDocBlock {
    pub(super) first_doc_id: u32,
    pub(super) string_arena: Vec<u8>,
    pub(super) docs: Vec<BaseDocMeta>,
    pub(super) module_spans: Vec<(u32, u32)>,
}

impl DecodedDocBlock {
    #[inline]
    pub(super) fn arena_str(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start + len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    #[inline]
    pub(super) fn local_idx(&self, doc_id: u32) -> Option<usize> {
        let rel = doc_id.checked_sub(self.first_doc_id)? as usize;
        (rel < self.docs.len()).then_some(rel)
    }

    #[inline]
    pub(super) fn doc_meta(&self, local_idx: usize) -> &BaseDocMeta {
        &self.docs[local_idx]
    }

    #[inline]
    pub(super) fn doc_node_id(&self, local_idx: usize) -> &str {
        let d = &self.docs[local_idx];
        self.arena_str(d.node_id_off, d.node_id_len)
    }

    #[inline]
    pub(super) fn doc_name(&self, local_idx: usize) -> &str {
        let d = &self.docs[local_idx];
        self.arena_str(d.name_off, d.name_len)
    }

    #[inline]
    pub(super) fn doc_module_raw(&self, local_idx: usize) -> &str {
        let (off, len) = self.module_spans[local_idx];
        self.arena_str(off, len)
    }
}

/// Decoded block of sorted trigram entries with self-contained posting bytes and bitset words.
#[derive(Debug)]
pub(super) struct DecodedTrigramBlock {
    pub(super) entries: Vec<TrigramEntry>,
    pub(super) posting_bytes: Vec<u8>,
    pub(super) bitset_words: Vec<u64>,
    pub(super) bitset_word_len: usize,
}

impl DecodedTrigramBlock {
    pub(super) fn lookup(&self, trigram: u32) -> Option<&TrigramEntry> {
        self.entries
            .binary_search_by_key(&trigram, |e| e.trigram)
            .ok()
            .map(|idx| &self.entries[idx])
    }
}

/// Resolved trigram posting handle borrowing directly from a cached [`DecodedTrigramBlock`].
#[derive(Debug, Clone)]
pub(super) struct BackedTrigramPosting {
    pub(super) entry: TrigramEntry,
    pub(super) block: Arc<DecodedTrigramBlock>,
}

impl BackedTrigramPosting {
    #[inline]
    pub(super) fn bitset_words(&self) -> &[u64] {
        let start = self.entry.offset as usize;
        &self.block.bitset_words[start..start + self.block.bitset_word_len]
    }

    #[inline]
    pub(super) fn varint_bytes(&self) -> &[u8] {
        let start = self.entry.offset as usize;
        &self.block.posting_bytes[start..start + self.entry.byte_len as usize]
    }
}

#[derive(Debug, Clone, Copy)]
struct SectionDesc {
    file_offset: u64,
    comp_len: u32,
    uncomp_len: u32,
    sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct DocBlockDesc {
    first_doc_id: u32,
    doc_count: u32,
    first_module_raw: ArenaSpan,
    first_name: ArenaSpan,
    first_node_id: ArenaSpan,
    desc: SectionDesc,
}

#[derive(Debug, Clone, Copy)]
struct TrigramBlockDesc {
    first_trigram: u32,
    last_trigram: u32,
    desc: SectionDesc,
}

/// Header metadata unpacked from a verified v3 search index segment.
#[derive(Debug)]
pub(super) struct OpenedV3Segment {
    pub(super) base_merkle_root: String,
    pub(super) doc_count: usize,
    pub(super) bitset_word_len: usize,
    pub(super) scopes: Vec<String>,
    pub(super) opaque_scope_indices: Vec<u32>,
    pub(super) secret_scope_indices: Vec<u32>,
    pub(super) opaque_doc_count: u32,
    pub(super) render_error_docs: Vec<u32>,
    pub(super) body_only_sig_dependents: BTreeMap<NodeId, Vec<NodeId>>,
    pub(super) backed: Arc<BackedBaseSegment>,
}

/// Immutable, generation-safe file-backed search base segment using bounded positional block reads.
#[derive(Debug)]
pub(super) struct BackedBaseSegment {
    file: PositionalFile,
    flags: u32,
    doc_count: usize,
    bitset_word_len: usize,
    scope_count: usize,
    module_count: usize,
    file_count: usize,
    modules_section: Option<SectionDesc>,
    files_section: Option<SectionDesc>,
    doc_dir_arena: CompactStrArena,
    doc_blocks: Vec<DocBlockDesc>,
    trigram_blocks: Vec<TrigramBlockDesc>,
    bucket_cache: Mutex<BoundedArcLru<SearchBucketKey, SearchBucketEntry>>,
    doc_cache: Mutex<BoundedArcLru<usize, DecodedDocBlock>>,
    trigram_cache: Mutex<BoundedArcLru<usize, DecodedTrigramBlock>>,
}

impl BackedBaseSegment {
    pub(super) const fn directory_bytes(&self) -> u64 {
        let doc_dir = self.doc_dir_arena.byte_len()
            + self.doc_blocks.len() * std::mem::size_of::<DocBlockDesc>();
        let tg_dir = self.trigram_blocks.capacity() * std::mem::size_of::<TrigramBlockDesc>();
        (std::mem::size_of::<Self>() + doc_dir + tg_dir) as u64
    }

    pub(super) fn apply_cache_budgets(&self, budgets: &WorkspaceCacheBudgets) {
        self.doc_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.search_doc_block_bytes);
        self.trigram_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.search_trigram_block_bytes);
        self.bucket_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.search_bucket_bytes);
    }

    pub(super) fn invalidate_caches(&self) {
        self.doc_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.trigram_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.bucket_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
    }

    pub(super) fn cache_metrics(&self, shared_holders: usize) -> Vec<CacheMetricsSnapshot> {
        vec![
            self.doc_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("search_doc_blocks", shared_holders),
            self.trigram_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("search_trigram_blocks", shared_holders),
            self.bucket_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("search_buckets", shared_holders),
        ]
    }

    #[cfg(test)]
    pub(super) fn approx_memory_bytes(&self) -> usize {
        let dir_bytes = self.directory_bytes() as usize;
        let bucket_bytes = self
            .bucket_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resident_bytes();
        dir_bytes + bucket_bytes + 4096
    }

    pub(super) const fn doc_block_count(&self) -> usize {
        self.doc_blocks.len()
    }

    fn read_verified_section(&self, desc: SectionDesc) -> Result<Vec<u8>, String> {
        let comp = self
            .file
            .read_vec_at(desc.file_offset, desc.comp_len as usize)?;
        if fast_sha256(&comp) != desc.sha256 {
            return Err(format!(
                "SHA-256 mismatch in search index segment {} at offset {}",
                self.file.path().display(),
                desc.file_offset
            ));
        }
        decompress_search_block(self.flags, &comp, desc.uncomp_len as usize)
    }

    pub(super) fn load_modules(&self) -> Result<LoadedModulesHandle, String> {
        {
            let mut cache = self
                .bucket_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&SearchBucketKey::Modules) {
                return Ok(LoadedModulesHandle(hit));
            }
        }
        let t0 = Instant::now();
        let (loaded, raw_len) = if let Some(desc) = self.modules_section {
            let raw = self.read_verified_section(desc)?;
            let raw_len = raw.len() as u64;
            (parse_modules_section(&raw, self.doc_count)?, raw_len)
        } else {
            (
                LoadedModules {
                    string_arena: Vec::new(),
                    modules: Vec::new(),
                    module_doc_ids: Vec::new(),
                },
                0,
            )
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = loaded.string_arena.capacity()
            + loaded.modules.capacity() * std::mem::size_of::<ModuleBucket>()
            + loaded.module_doc_ids.capacity() * 4
            + 128;
        let entry_arc = Arc::new(SearchBucketEntry::Modules(loaded));
        let mut cache = self
            .bucket_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&SearchBucketKey::Modules, raw_len, elapsed_us);
        cache.insert(SearchBucketKey::Modules, Arc::clone(&entry_arc), approx_bytes);
        Ok(LoadedModulesHandle(entry_arc))
    }

    pub(super) fn load_files(&self) -> Result<LoadedFilesHandle, String> {
        {
            let mut cache = self
                .bucket_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&SearchBucketKey::Files) {
                return Ok(LoadedFilesHandle(hit));
            }
        }
        let t0 = Instant::now();
        let (loaded, raw_len) = if let Some(desc) = self.files_section {
            let raw = self.read_verified_section(desc)?;
            let raw_len = raw.len() as u64;
            (parse_files_section(&raw, self.doc_count)?, raw_len)
        } else {
            (
                LoadedFiles {
                    string_arena: Vec::new(),
                    files: Vec::new(),
                    file_doc_ids: Vec::new(),
                },
                0,
            )
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = loaded.string_arena.capacity()
            + loaded.files.capacity() * std::mem::size_of::<FileBucket>()
            + loaded.file_doc_ids.capacity() * 4
            + 128;
        let entry_arc = Arc::new(SearchBucketEntry::Files(loaded));
        let mut cache = self
            .bucket_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&SearchBucketKey::Files, raw_len, elapsed_us);
        cache.insert(SearchBucketKey::Files, Arc::clone(&entry_arc), approx_bytes);
        Ok(LoadedFilesHandle(entry_arc))
    }

    pub(super) fn load_doc_block(&self, block_idx: usize) -> Result<Arc<DecodedDocBlock>, String> {
        {
            let mut cache = self
                .doc_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&block_idx) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let block_desc = self
            .doc_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Doc block {block_idx} out of range"))?;
        let raw = self.read_verified_section(block_desc.desc)?;
        let raw_len = raw.len() as u64;
        let decoded = parse_doc_block(
            &raw,
            block_desc.first_doc_id,
            block_desc.doc_count as usize,
            self.module_count,
            self.file_count,
            self.scope_count,
        )?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = decoded.string_arena.capacity()
            + decoded.docs.capacity() * std::mem::size_of::<BaseDocMeta>()
            + decoded.module_spans.capacity() * 8
            + 128;
        let arc = Arc::new(decoded);
        let mut cache = self
            .doc_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&block_idx, raw_len, elapsed_us);
        cache.insert(block_idx, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    pub(super) fn lookup_trigram(&self, trigram: u32) -> Result<Option<BackedTrigramPosting>, String> {
        if self.trigram_blocks.is_empty() {
            return Ok(None);
        }
        let pos = self
            .trigram_blocks
            .partition_point(|b| b.first_trigram <= trigram);
        if pos == 0 {
            return Ok(None);
        }
        let block_idx = pos - 1;
        let bdesc = self.trigram_blocks[block_idx];
        if trigram > bdesc.last_trigram {
            return Ok(None);
        }
        let block = {
            let hit = {
                let mut cache = self
                    .trigram_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.get(&block_idx)
            };
            if let Some(b) = hit {
                b
            } else {
                let t0 = Instant::now();
                let raw = self.read_verified_section(bdesc.desc)?;
                let raw_len = raw.len() as u64;
                let parsed = parse_trigram_block(&raw, self.bitset_word_len)?;
                let elapsed_us = t0.elapsed().as_micros() as u64;
                let approx_bytes = parsed.entries.capacity() * std::mem::size_of::<TrigramEntry>()
                    + parsed.posting_bytes.capacity()
                    + parsed.bitset_words.capacity() * 8
                    + 128;
                let arc = Arc::new(parsed);
                let mut cache = self
                    .trigram_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.record_miss(&block_idx, raw_len, elapsed_us);
                cache.insert(block_idx, Arc::clone(&arc), approx_bytes);
                arc
            }
        };
        Ok(block.lookup(trigram).copied().map(|entry| BackedTrigramPosting {
            entry,
            block,
        }))
    }

    pub(super) fn find_doc_by_canonical(
        &self,
        module: &str,
        name: &str,
        node_id: &str,
    ) -> Result<Option<u32>, String> {
        if self.doc_blocks.is_empty() {
            return Ok(None);
        }
        let pos = self.doc_blocks.partition_point(|b| {
            (
                self.doc_dir_arena.get(b.first_module_raw),
                self.doc_dir_arena.get(b.first_name),
                self.doc_dir_arena.get(b.first_node_id),
            ) <= (module, name, node_id)
        });
        if pos == 0 {
            return Ok(None);
        }
        let block = self.load_doc_block(pos - 1)?;
        let found = (0..block.docs.len())
            .collect::<Vec<_>>()
            .binary_search_by(|&local_idx| {
                let dm = block.doc_module_raw(local_idx);
                let dn = block.doc_name(local_idx);
                let did = block.doc_node_id(local_idx);
                (dm, dn, did).cmp(&(module, name, node_id))
            })
            .ok()
            .map(|local_idx| block.first_doc_id + local_idx as u32);
        Ok(found)
    }

    pub(super) fn canonical_insert_position(
        &self,
        module: &str,
        name: &str,
        node_id: &str,
    ) -> Result<u32, String> {
        if self.doc_blocks.is_empty() {
            return Ok(0);
        }
        let pos = self.doc_blocks.partition_point(|b| {
            (
                self.doc_dir_arena.get(b.first_module_raw),
                self.doc_dir_arena.get(b.first_name),
                self.doc_dir_arena.get(b.first_node_id),
            ) < (module, name, node_id)
        });
        if pos == 0 {
            return Ok(0);
        }
        let block = self.load_doc_block(pos - 1)?;
        let mut lo = 0usize;
        let mut hi = block.docs.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let dm = block.doc_module_raw(mid);
            let dn = block.doc_name(mid);
            let did = block.doc_node_id(mid);
            if (dm, dn, did) < (module, name, node_id) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(block.first_doc_id + lo as u32)
    }
}

/// Open and strictly verify a v3 search index from its pointer manifest `index.v1.bin`.
pub(super) fn open_v3_from_manifest(manifest_path: &Path) -> Option<OpenedV3Segment> {
    let meta = fs::symlink_metadata(manifest_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES as u64 {
        return None;
    }
    let raw = fs::read(manifest_path).ok()?;
    if raw.len() < 8 + 4 + 4 + 8 + 32 {
        return None;
    }
    if &raw[..8] != INDEX_MAGIC {
        return None;
    }
    let payload_end = raw.len() - 32;
    if fast_sha256(&raw[..payload_end]) != raw[payload_end..] {
        return None;
    }
    let mut mr = ByteReader::new(&raw[8..payload_end]);
    let version = mr.read_u32().ok()?;
    if version != BASE_FORMAT_VERSION_V3 {
        return None;
    }
    let flags = mr.read_u32().ok()?;
    if (flags & !(SEARCH_FLAG_ZSTD | SEARCH_FLAG_EXTERNAL_SEG)) != 0
        || (flags & SEARCH_FLAG_EXTERNAL_SEG) == 0
    {
        return None;
    }
    let _uncompressed_len = mr.read_u64().ok()?;
    let seg_filename = mr.read_string().ok()?;
    if !is_safe_segment_filename(&seg_filename) {
        return None;
    }
    let expected_seg_len = mr.read_u64().ok()?;
    let expected_seg_hdr_sha = mr.read_fixed::<32>().ok()?;
    let manifest_merkle = mr.read_string().ok()?;
    if mr.remaining() != 0 {
        return None;
    }

    let dir = manifest_path.parent()?;
    let seg_path = dir.join(&seg_filename);
    let file = PositionalFile::open(&seg_path).ok()?;
    if file.len() != expected_seg_len || file.len() < SEG_PREAMBLE_LEN as u64 {
        return None;
    }
    let mut preamble = [0u8; SEG_PREAMBLE_LEN];
    file.read_exact_at(0, &mut preamble).ok()?;
    if &preamble[..8] != SEG_MAGIC {
        return None;
    }
    let seg_ver = u32::from_le_bytes(preamble[8..12].try_into().unwrap());
    if seg_ver != BASE_FORMAT_VERSION_V3 {
        return None;
    }
    let seg_flags = u32::from_le_bytes(preamble[12..16].try_into().unwrap());
    if (seg_flags & !SEARCH_FLAG_ZSTD) != 0 {
        return None;
    }
    let doc_count = u32::from_le_bytes(preamble[16..20].try_into().unwrap()) as usize;
    let hdr_comp_len = u32::from_le_bytes(preamble[20..24].try_into().unwrap()) as usize;
    let hdr_uncomp_len = u32::from_le_bytes(preamble[24..28].try_into().unwrap()) as usize;
    let reserved = u32::from_le_bytes(preamble[28..32].try_into().unwrap());
    if reserved != 0
        || hdr_comp_len > MAX_SEG_HEADER_COMP_BYTES
        || hdr_uncomp_len > MAX_SEG_HEADER_UNCOMP_BYTES
    {
        return None;
    }
    let declared_len = u64::from_le_bytes(preamble[32..40].try_into().unwrap());
    if declared_len != file.len() {
        return None;
    }
    let seg_hdr_sha: [u8; 32] = preamble[40..72].try_into().unwrap();
    if seg_hdr_sha != expected_seg_hdr_sha {
        return None;
    }

    let hdr_comp = file.read_vec_at(SEG_PREAMBLE_LEN as u64, hdr_comp_len).ok()?;
    let mut hasher = ket_crypto::FastSha256::new();
    hasher.update(&preamble[0..40]);
    hasher.update(&hdr_comp);
    if hasher.finalize() != seg_hdr_sha {
        return None;
    }

    let hdr_raw = decompress_search_block(seg_flags, &hdr_comp, hdr_uncomp_len).ok()?;
    let mut r = ByteReader::new(&hdr_raw);
    let base_merkle_root = r.read_string().ok()?;
    if base_merkle_root != manifest_merkle {
        return None;
    }
    let opaque_doc_count = r.read_u32().ok()?;
    let module_count = r.read_u32().ok()? as usize;
    let file_count = r.read_u32().ok()? as usize;
    let scope_count = r.read_u32().ok()? as usize;
    let mut scopes = Vec::with_capacity(scope_count.min(4096));
    for _ in 0..scope_count {
        scopes.push(r.read_string().ok()?);
    }
    let opaque_scope_indices = r.read_u32_vec().ok()?;
    let secret_scope_indices = r.read_u32_vec().ok()?;
    let render_error_docs = r.read_u32_vec().ok()?;
    if opaque_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
        || secret_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
        || render_error_docs.iter().any(|&d| (d as usize) >= doc_count)
    {
        return None;
    }
    let dep_map_len = r.read_u32().ok()? as usize;
    let mut body_only_sig_dependents = BTreeMap::new();
    for _ in 0..dep_map_len {
        let target = r.read_string().ok()?;
        let dep_count = r.read_u32().ok()? as usize;
        let mut deps = Vec::with_capacity(dep_count.min(r.remaining() / 4));
        for _ in 0..dep_count {
            deps.push(r.read_string().ok()?);
        }
        body_only_sig_dependents.insert(target, deps);
    }

    let data_start = (SEG_PREAMBLE_LEN + hdr_comp_len) as u64;
    let file_len = file.len();
    let modules_section = read_opt_section_desc(&mut r, data_start, file_len).ok()?;
    let files_section = read_opt_section_desc(&mut r, data_start, file_len).ok()?;

    let doc_block_count = r.read_u32().ok()? as usize;
    let mut doc_blocks = Vec::with_capacity(doc_block_count.min(65_536));
    let mut doc_dir_builder = CompactStrArenaBuilder::with_capacity(doc_block_count.min(65_536) * 96);
    let mut expected_doc_id = 0u32;
    for _ in 0..doc_block_count {
        let first_doc_id = r.read_u32().ok()?;
        let block_doc_count = r.read_u32().ok()?;
        if first_doc_id != expected_doc_id || block_doc_count == 0 {
            return None;
        }
        expected_doc_id = expected_doc_id.checked_add(block_doc_count)?;
        let first_module_raw = doc_dir_builder.push(&r.read_string().ok()?).ok()?;
        let first_name = doc_dir_builder.push(&r.read_string().ok()?).ok()?;
        let first_node_id = doc_dir_builder.push(&r.read_string().ok()?).ok()?;
        let desc = read_section_desc(&mut r, data_start, file_len).ok()?;
        doc_blocks.push(DocBlockDesc {
            first_doc_id,
            doc_count: block_doc_count,
            first_module_raw,
            first_name,
            first_node_id,
            desc,
        });
    }
    let doc_dir_arena = doc_dir_builder.finish();
    if expected_doc_id as usize != doc_count {
        return None;
    }

    let tg_block_count = r.read_u32().ok()? as usize;
    let mut trigram_blocks = Vec::with_capacity(tg_block_count.min(131_072));
    let mut prev_last_tg: Option<u32> = None;
    for _ in 0..tg_block_count {
        let first_trigram = r.read_u32().ok()?;
        let last_trigram = r.read_u32().ok()?;
        if first_trigram > last_trigram {
            return None;
        }
        if let Some(prev) = prev_last_tg {
            if first_trigram <= prev {
                return None;
            }
        }
        prev_last_tg = Some(last_trigram);
        let desc = read_section_desc(&mut r, data_start, file_len).ok()?;
        trigram_blocks.push(TrigramBlockDesc {
            first_trigram,
            last_trigram,
            desc,
        });
    }
    if r.remaining() != 0 {
        return None;
    }

    let budgets = WorkspaceCacheBudgets::from_env();
    let bitset_word_len = doc_count.div_ceil(64);
    let backed = Arc::new(BackedBaseSegment {
        file,
        flags: seg_flags,
        doc_count,
        bitset_word_len,
        scope_count,
        module_count,
        file_count,
        modules_section,
        files_section,
        doc_dir_arena,
        doc_blocks,
        trigram_blocks,
        bucket_cache: Mutex::new(BoundedArcLru::new(budgets.search_bucket_bytes)),
        doc_cache: Mutex::new(BoundedArcLru::new(budgets.search_doc_block_bytes)),
        trigram_cache: Mutex::new(BoundedArcLru::new(budgets.search_trigram_block_bytes)),
    });

    Some(OpenedV3Segment {
        base_merkle_root,
        doc_count,
        bitset_word_len,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        opaque_doc_count,
        render_error_docs,
        body_only_sig_dependents,
        backed,
    })
}

struct PendingDocBlock {
    first_doc_id: u32,
    doc_count: u32,
    first_module_raw: String,
    first_name: String,
    first_node_id: String,
    section_idx: usize,
}

struct PendingTrigramBlock {
    first_trigram: u32,
    last_trigram: u32,
    section_idx: usize,
}

/// Persist an in-memory search base segment into an immutable v3 generation file
/// (`seg-<hash>.v3.bin`) and atomically swap the pointer manifest (`index.v1.bin`).
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v3_segment(
    manifest_path: &Path,
    base_merkle_root: &str,
    string_arena: &[u8],
    docs: &[BaseDocMeta],
    modules: &[ModuleBucket],
    module_doc_ids: &[u32],
    files: &[FileBucket],
    file_doc_ids: &[u32],
    scopes: &[String],
    opaque_scope_indices: &[u32],
    secret_scope_indices: &[u32],
    opaque_doc_count: u32,
    render_error_docs: &[u32],
    body_only_sig_dependents: &BTreeMap<NodeId, Vec<NodeId>>,
    trigram_entries: &[TrigramEntry],
    posting_bytes: &[u8],
    bitset_words: &[u64],
    bitset_word_len: usize,
) -> Result<PathBuf, String> {
    let dir = manifest_path
        .parent()
        .ok_or_else(|| format!("Invalid search index path {}", manifest_path.display()))?;
    ensure_directory(dir)?;

    let arena_str = |off: u32, len: u32| -> &str {
        let s = off as usize;
        let e = s + len as usize;
        std::str::from_utf8(&string_arena[s..e]).unwrap_or("")
    };

    let mut raw_sections: Vec<Vec<u8>> = Vec::new();
    let mut total_uncompressed: u64 = 0;

    let modules_idx = if modules.is_empty() {
        None
    } else {
        let mut local_arena = Vec::new();
        let mut local_mods = Vec::with_capacity(modules.len());
        for m in modules {
            let raw_s = arena_str(m.raw_off, m.raw_len);
            let raw_off = local_arena.len() as u32;
            local_arena.extend_from_slice(raw_s.as_bytes());
            let slash_s = arena_str(m.slash_off, m.slash_len);
            let (slash_off, slash_len) = if slash_s == raw_s {
                (raw_off, m.raw_len)
            } else {
                let off = local_arena.len() as u32;
                local_arena.extend_from_slice(slash_s.as_bytes());
                (off, slash_s.len() as u32)
            };
            local_mods.push(ModuleBucket {
                raw_off,
                raw_len: m.raw_len,
                slash_off,
                slash_len,
                doc_ids_off: m.doc_ids_off,
                doc_ids_len: m.doc_ids_len,
                has_module_acl_nodes: m.has_module_acl_nodes,
            });
        }
        let mut buf = Vec::with_capacity(local_arena.len() + local_mods.len() * 25 + module_doc_ids.len() * 4 + 32);
        write_u32_le(&mut buf, local_arena.len() as u32);
        buf.extend_from_slice(&local_arena);
        write_u32_le(&mut buf, local_mods.len() as u32);
        for m in &local_mods {
            write_u32_le(&mut buf, m.raw_off);
            write_u32_le(&mut buf, m.raw_len);
            write_u32_le(&mut buf, m.slash_off);
            write_u32_le(&mut buf, m.slash_len);
            write_u32_le(&mut buf, m.doc_ids_off);
            write_u32_le(&mut buf, m.doc_ids_len);
            buf.push(u8::from(m.has_module_acl_nodes));
        }
        write_u32_vec_le(&mut buf, module_doc_ids);
        total_uncompressed += buf.len() as u64;
        let idx = raw_sections.len();
        raw_sections.push(buf);
        Some(idx)
    };

    let files_idx = if files.is_empty() {
        None
    } else {
        let mut local_arena = Vec::new();
        let mut local_files = Vec::with_capacity(files.len());
        for f in files {
            let path_s = arena_str(f.path_off, f.path_len);
            let path_off = local_arena.len() as u32;
            local_arena.extend_from_slice(path_s.as_bytes());
            local_files.push(FileBucket {
                path_off,
                path_len: f.path_len,
                doc_ids_off: f.doc_ids_off,
                doc_ids_len: f.doc_ids_len,
            });
        }
        let mut buf = Vec::with_capacity(local_arena.len() + local_files.len() * 16 + file_doc_ids.len() * 4 + 32);
        write_u32_le(&mut buf, local_arena.len() as u32);
        buf.extend_from_slice(&local_arena);
        write_u32_le(&mut buf, local_files.len() as u32);
        for f in &local_files {
            write_u32_le(&mut buf, f.path_off);
            write_u32_le(&mut buf, f.path_len);
            write_u32_le(&mut buf, f.doc_ids_off);
            write_u32_le(&mut buf, f.doc_ids_len);
        }
        write_u32_vec_le(&mut buf, file_doc_ids);
        total_uncompressed += buf.len() as u64;
        let idx = raw_sections.len();
        raw_sections.push(buf);
        Some(idx)
    };

    let mut pending_doc_blocks = Vec::with_capacity(docs.len().div_ceil(DOC_BLOCK_SIZE));
    for (chunk_idx, chunk) in docs.chunks(DOC_BLOCK_SIZE).enumerate() {
        let first_doc_id = (chunk_idx * DOC_BLOCK_SIZE) as u32;
        let mut local_arena = Vec::with_capacity(chunk.len() * 64);
        let mut local_docs = Vec::with_capacity(chunk.len());
        let mut mod_spans: Vec<(u32, u32)> = Vec::with_capacity(chunk.len());
        let mut mod_intern: std::collections::HashMap<u32, (u32, u32)> = std::collections::HashMap::new();
        for d in chunk {
            let nid = arena_str(d.node_id_off, d.node_id_len);
            let nid_off = local_arena.len() as u32;
            local_arena.extend_from_slice(nid.as_bytes());
            let name = arena_str(d.name_off, d.name_len);
            let name_off = local_arena.len() as u32;
            local_arena.extend_from_slice(name.as_bytes());
            let m_span = *mod_intern.entry(d.module_idx).or_insert_with(|| {
                let m = &modules[d.module_idx as usize];
                let mraw = arena_str(m.raw_off, m.raw_len);
                let off = local_arena.len() as u32;
                local_arena.extend_from_slice(mraw.as_bytes());
                (off, mraw.len() as u32)
            });
            mod_spans.push(m_span);
            local_docs.push(BaseDocMeta {
                node_id_off: nid_off,
                node_id_len: d.node_id_len,
                name_off,
                name_len: d.name_len,
                module_idx: d.module_idx,
                file_idx: d.file_idx,
                kind_bits: d.kind_bits,
                scope_idx: d.scope_idx,
                flags: d.flags,
            });
        }
        let first_mod = &modules[chunk[0].module_idx as usize];
        let first_module_raw = arena_str(first_mod.raw_off, first_mod.raw_len).to_owned();
        let first_name = arena_str(chunk[0].name_off, chunk[0].name_len).to_owned();
        let first_node_id = arena_str(chunk[0].node_id_off, chunk[0].node_id_len).to_owned();

        let mut buf = Vec::with_capacity(local_arena.len() + local_docs.len() * 41 + 16);
        write_u32_le(&mut buf, local_arena.len() as u32);
        buf.extend_from_slice(&local_arena);
        write_u32_le(&mut buf, local_docs.len() as u32);
        for (d, &(moff, mlen)) in local_docs.iter().zip(&mod_spans) {
            write_u32_le(&mut buf, d.node_id_off);
            write_u32_le(&mut buf, d.node_id_len);
            write_u32_le(&mut buf, d.name_off);
            write_u32_le(&mut buf, d.name_len);
            write_u32_le(&mut buf, d.module_idx);
            write_u32_le(&mut buf, d.file_idx);
            write_u32_le(&mut buf, d.kind_bits);
            write_u32_le(&mut buf, d.scope_idx);
            buf.push(d.flags);
            write_u32_le(&mut buf, moff);
            write_u32_le(&mut buf, mlen);
        }
        total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push(buf);
        pending_doc_blocks.push(PendingDocBlock {
            first_doc_id,
            doc_count: chunk.len() as u32,
            first_module_raw,
            first_name,
            first_node_id,
            section_idx,
        });
    }

    let mut pending_tg_blocks = Vec::new();
    let mut cur_start = 0usize;
    let mut cur_bytes = 0usize;
    let mut flush_tg_range = |start: usize, end: usize| {
        if start >= end {
            return;
        }
        let slice = &trigram_entries[start..end];
        let mut local_postings = Vec::new();
        let mut local_bitsets: Vec<u64> = Vec::new();
        let mut local_entries = Vec::with_capacity(slice.len());
        for te in slice {
            if te.is_bitset != 0 {
                let off = local_bitsets.len() as u64;
                let src_start = te.offset as usize;
                local_bitsets.extend_from_slice(&bitset_words[src_start..src_start + bitset_word_len]);
                local_entries.push(TrigramEntry {
                    trigram: te.trigram,
                    count: te.count,
                    is_bitset: 1,
                    offset: off,
                    byte_len: 0,
                });
            } else {
                let off = local_postings.len() as u64;
                let src_start = te.offset as usize;
                local_postings
                    .extend_from_slice(&posting_bytes[src_start..src_start + te.byte_len as usize]);
                local_entries.push(TrigramEntry {
                    trigram: te.trigram,
                    count: te.count,
                    is_bitset: 0,
                    offset: off,
                    byte_len: te.byte_len,
                });
            }
        }
        let mut buf = Vec::with_capacity(
            16 + local_entries.len() * 21 + local_postings.len() + local_bitsets.len() * 8,
        );
        write_u32_le(&mut buf, local_entries.len() as u32);
        for te in &local_entries {
            write_u32_le(&mut buf, te.trigram);
            write_u32_le(&mut buf, te.count);
            buf.push(te.is_bitset);
            write_u64_le(&mut buf, te.offset);
            write_u32_le(&mut buf, te.byte_len);
        }
        write_u32_le(&mut buf, local_postings.len() as u32);
        buf.extend_from_slice(&local_postings);
        write_u32_le(&mut buf, local_bitsets.len() as u32);
        for &w in &local_bitsets {
            write_u64_le(&mut buf, w);
        }
        total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push(buf);
        pending_tg_blocks.push(PendingTrigramBlock {
            first_trigram: slice[0].trigram,
            last_trigram: slice[slice.len() - 1].trigram,
            section_idx,
        });
    };

    for (idx, te) in trigram_entries.iter().enumerate() {
        let est = 21
            + if te.is_bitset != 0 {
                bitset_word_len * 8
            } else {
                te.byte_len as usize
            };
        if idx > cur_start && cur_bytes + est > TRIGRAM_BLOCK_TARGET_BYTES {
            flush_tg_range(cur_start, idx);
            cur_start = idx;
            cur_bytes = 0;
        }
        cur_bytes += est;
    }
    flush_tg_range(cur_start, trigram_entries.len());

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16)
        .min(raw_sections.len().max(1));
    let compress_one = |raw: &Vec<u8>| -> Result<(Vec<u8>, u32, [u8; 32]), String> {
        let comp = ket_lang::zstd_compress_block(raw, SEARCH_ZSTD_LEVEL)
            .map_err(|e| format!("Compress search v3 block: {e}"))?;
        let sha = fast_sha256(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Search v3 block exceeds u32 length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };
    let comp_sections: Vec<(Vec<u8>, u32, [u8; 32])> = if workers <= 1 {
        raw_sections
            .iter()
            .map(compress_one)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let chunk_size = raw_sections.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = raw_sections
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(compress_one)
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(raw_sections.len());
            for h in handles {
                let part = h
                    .join()
                    .map_err(|_| "Search v3 compress worker panicked".to_string())??;
                all.extend(part);
            }
            Ok::<_, String>(all)
        })?
    };
    drop(raw_sections);

    let mut hdr_raw = Vec::with_capacity(64 * 1024);
    let mut rel_offsets = Vec::with_capacity(comp_sections.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_sections {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }
    write_str_le(&mut hdr_raw, base_merkle_root);
    write_u32_le(&mut hdr_raw, opaque_doc_count);
    write_u32_le(&mut hdr_raw, modules.len() as u32);
    write_u32_le(&mut hdr_raw, files.len() as u32);
    write_u32_le(&mut hdr_raw, scopes.len() as u32);
    for s in scopes {
        write_str_le(&mut hdr_raw, s);
    }
    write_u32_vec_le(&mut hdr_raw, opaque_scope_indices);
    write_u32_vec_le(&mut hdr_raw, secret_scope_indices);
    write_u32_vec_le(&mut hdr_raw, render_error_docs);
    write_u32_le(&mut hdr_raw, body_only_sig_dependents.len() as u32);
    for (target, deps) in body_only_sig_dependents {
        write_str_le(&mut hdr_raw, target);
        write_u32_le(&mut hdr_raw, deps.len() as u32);
        for dep in deps {
            write_str_le(&mut hdr_raw, dep);
        }
    }
    write_opt_section_desc(&mut hdr_raw, modules_idx, &rel_offsets, &comp_sections);
    write_opt_section_desc(&mut hdr_raw, files_idx, &rel_offsets, &comp_sections);
    write_u32_le(&mut hdr_raw, pending_doc_blocks.len() as u32);
    for pb in &pending_doc_blocks {
        write_u32_le(&mut hdr_raw, pb.first_doc_id);
        write_u32_le(&mut hdr_raw, pb.doc_count);
        write_str_le(&mut hdr_raw, &pb.first_module_raw);
        write_str_le(&mut hdr_raw, &pb.first_name);
        write_str_le(&mut hdr_raw, &pb.first_node_id);
        write_section_desc(&mut hdr_raw, pb.section_idx, &rel_offsets, &comp_sections);
    }
    write_u32_le(&mut hdr_raw, pending_tg_blocks.len() as u32);
    for pt in &pending_tg_blocks {
        write_u32_le(&mut hdr_raw, pt.first_trigram);
        write_u32_le(&mut hdr_raw, pt.last_trigram);
        write_section_desc(&mut hdr_raw, pt.section_idx, &rel_offsets, &comp_sections);
    }

    let hdr_comp = ket_lang::zstd_compress_block(&hdr_raw, SEARCH_ZSTD_LEVEL)
        .map_err(|e| format!("Compress search v3 header: {e}"))?;
    let seg_file_len = (SEG_PREAMBLE_LEN + hdr_comp.len()) as u64 + rel_cur;
    total_uncompressed += hdr_raw.len() as u64;

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(SEG_MAGIC);
    preamble_prefix[8..12].copy_from_slice(&BASE_FORMAT_VERSION_V3.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&SEARCH_FLAG_ZSTD.to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&(docs.len() as u32).to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(hdr_comp.len() as u32).to_le_bytes());
    preamble_prefix[24..28].copy_from_slice(&(hdr_raw.len() as u32).to_le_bytes());
    preamble_prefix[28..32].copy_from_slice(&0u32.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&seg_file_len.to_le_bytes());

    let mut h = ket_crypto::FastSha256::new();
    h.update(&preamble_prefix);
    h.update(&hdr_comp);
    let hdr_sha256 = h.finalize();

    let seg_filename = format!("seg-{}.v3.bin", &hex::encode(hdr_sha256)[..16]);
    let seg_path = dir.join(&seg_filename);
    {
        let err = |e: io::Error| format!("Write search segment {}: {e}", seg_path.display());
        let tmp = tempfile::Builder::new()
            .prefix(".ket-sseg-tmp-")
            .tempfile_in(dir)
            .map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600));
        }
        {
            let mut w = BufWriter::with_capacity(256 * 1024, tmp.as_file());
            w.write_all(&preamble_prefix).map_err(err)?;
            w.write_all(&hdr_sha256).map_err(err)?;
            w.write_all(&hdr_comp).map_err(err)?;
            for (comp, _, _) in &comp_sections {
                w.write_all(comp).map_err(err)?;
            }
            w.flush().map_err(err)?;
        }
        tmp.as_file().sync_all().map_err(err)?;
        tmp.persist(&seg_path)
            .map_err(|e| format!("Persist search segment {}: {}", seg_path.display(), e.error))?;
    }

    let mut manifest = Vec::with_capacity(256);
    manifest.extend_from_slice(INDEX_MAGIC);
    write_u32_le(&mut manifest, BASE_FORMAT_VERSION_V3);
    write_u32_le(&mut manifest, SEARCH_FLAG_ZSTD | SEARCH_FLAG_EXTERNAL_SEG);
    write_u64_le(&mut manifest, total_uncompressed);
    write_str_le(&mut manifest, &seg_filename);
    write_u64_le(&mut manifest, seg_file_len);
    manifest.extend_from_slice(&hdr_sha256);
    write_str_le(&mut manifest, base_merkle_root);
    let m_sha = fast_sha256(&manifest);
    manifest.extend_from_slice(&m_sha);

    ket_crypto::persistence::write_atomic(manifest_path, &manifest)?;
    let _ = sync_directory(dir);

    prune_stale_search_segments(dir, &seg_filename);
    Ok(seg_path)
}

fn prune_stale_search_segments(dir: &Path, active_name: &str) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("seg-")
            && name_str.ends_with(".v3.bin")
            && name_str != active_name
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn is_safe_segment_filename(name: &str) -> bool {
    name.starts_with("seg-")
        && name.ends_with(".v3.bin")
        && name.len() <= 64
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn decompress_search_block(flags: u32, comp: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > MAX_SEG_BLOCK_UNCOMP_BYTES {
        return Err("Search index block exceeds max uncompressed size".into());
    }
    if (flags & SEARCH_FLAG_ZSTD) != 0 {
        let out = ket_lang::zstd_decompress_block(comp, expected_len)
            .map_err(|e| format!("Corrupt zstd search index block: {e}"))?;
        if out.len() != expected_len {
            return Err("Decompressed search block length mismatch".into());
        }
        Ok(out)
    } else {
        if comp.len() != expected_len {
            return Err("Raw search block length mismatch".into());
        }
        Ok(comp.to_vec())
    }
}

fn parse_modules_section(raw: &[u8], doc_count: usize) -> Result<LoadedModules, String> {
    let mut r = ByteReader::new(raw);
    let arena_len = r.read_u32()? as usize;
    let string_arena = r.read_slice(arena_len)?.to_vec();
    let arena_str = std::str::from_utf8(&string_arena)
        .map_err(|_| "Invalid UTF-8 in search modules arena".to_string())?;
    let mod_count = r.read_u32()? as usize;
    let mut modules = Vec::with_capacity(mod_count.min(r.remaining() / 25));
    for _ in 0..mod_count {
        let raw_off = r.read_u32()?;
        let raw_len = r.read_u32()?;
        let slash_off = r.read_u32()?;
        let slash_len = r.read_u32()?;
        let doc_ids_off = r.read_u32()?;
        let doc_ids_len = r.read_u32()?;
        let has_module_acl_nodes = r.read_u8()? != 0;
        check_utf8_span(arena_str, raw_off, raw_len)?;
        check_utf8_span(arena_str, slash_off, slash_len)?;
        modules.push(ModuleBucket {
            raw_off,
            raw_len,
            slash_off,
            slash_len,
            doc_ids_off,
            doc_ids_len,
            has_module_acl_nodes,
        });
    }
    let module_doc_ids = r.read_u32_vec()?;
    if r.remaining() != 0 {
        return Err("Trailing bytes in search modules section".into());
    }
    for m in &modules {
        let end = (m.doc_ids_off as usize)
            .checked_add(m.doc_ids_len as usize)
            .ok_or_else(|| "Module bucket overflow".to_string())?;
        if end > module_doc_ids.len() {
            return Err("Module bucket out of bounds".into());
        }
    }
    if module_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
        return Err("Module doc_id out of bounds".into());
    }
    Ok(LoadedModules {
        string_arena,
        modules,
        module_doc_ids,
    })
}

fn parse_files_section(raw: &[u8], doc_count: usize) -> Result<LoadedFiles, String> {
    let mut r = ByteReader::new(raw);
    let arena_len = r.read_u32()? as usize;
    let string_arena = r.read_slice(arena_len)?.to_vec();
    let arena_str = std::str::from_utf8(&string_arena)
        .map_err(|_| "Invalid UTF-8 in search files arena".to_string())?;
    let file_count = r.read_u32()? as usize;
    let mut files = Vec::with_capacity(file_count.min(r.remaining() / 16));
    for _ in 0..file_count {
        let path_off = r.read_u32()?;
        let path_len = r.read_u32()?;
        let doc_ids_off = r.read_u32()?;
        let doc_ids_len = r.read_u32()?;
        check_utf8_span(arena_str, path_off, path_len)?;
        files.push(FileBucket {
            path_off,
            path_len,
            doc_ids_off,
            doc_ids_len,
        });
    }
    let file_doc_ids = r.read_u32_vec()?;
    if r.remaining() != 0 {
        return Err("Trailing bytes in search files section".into());
    }
    for f in &files {
        let end = (f.doc_ids_off as usize)
            .checked_add(f.doc_ids_len as usize)
            .ok_or_else(|| "File bucket overflow".to_string())?;
        if end > file_doc_ids.len() {
            return Err("File bucket out of bounds".into());
        }
    }
    if file_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
        return Err("File doc_id out of bounds".into());
    }
    Ok(LoadedFiles {
        string_arena,
        files,
        file_doc_ids,
    })
}

fn parse_doc_block(
    raw: &[u8],
    first_doc_id: u32,
    expected_count: usize,
    module_count: usize,
    file_count: usize,
    scope_count: usize,
) -> Result<DecodedDocBlock, String> {
    let mut r = ByteReader::new(raw);
    let arena_len = r.read_u32()? as usize;
    let string_arena = r.read_slice(arena_len)?.to_vec();
    let arena_str = std::str::from_utf8(&string_arena)
        .map_err(|_| "Invalid UTF-8 in search doc block".to_string())?;
    let count = r.read_u32()? as usize;
    if count != expected_count {
        return Err("Search doc block count mismatch".into());
    }
    let mut docs = Vec::with_capacity(count);
    let mut module_spans = Vec::with_capacity(count);
    for _ in 0..count {
        let node_id_off = r.read_u32()?;
        let node_id_len = r.read_u32()?;
        let name_off = r.read_u32()?;
        let name_len = r.read_u32()?;
        let module_idx = r.read_u32()?;
        let file_idx = r.read_u32()?;
        let kind_bits = r.read_u32()?;
        let scope_idx = r.read_u32()?;
        let flags = r.read_u8()?;
        let moff = r.read_u32()?;
        let mlen = r.read_u32()?;
        check_utf8_span(arena_str, node_id_off, node_id_len)?;
        check_utf8_span(arena_str, name_off, name_len)?;
        check_utf8_span(arena_str, moff, mlen)?;
        if (module_idx as usize) >= module_count {
            return Err("Doc module_idx out of bounds".into());
        }
        if file_idx != NONE_IDX && (file_idx as usize) >= file_count {
            return Err("Doc file_idx out of bounds".into());
        }
        if scope_idx != NONE_IDX && (scope_idx as usize) >= scope_count {
            return Err("Doc scope_idx out of bounds".into());
        }
        docs.push(BaseDocMeta {
            node_id_off,
            node_id_len,
            name_off,
            name_len,
            module_idx,
            file_idx,
            kind_bits,
            scope_idx,
            flags,
        });
        module_spans.push((moff, mlen));
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in search doc block".into());
    }
    Ok(DecodedDocBlock {
        first_doc_id,
        string_arena,
        docs,
        module_spans,
    })
}

fn parse_trigram_block(raw: &[u8], bitset_word_len: usize) -> Result<DecodedTrigramBlock, String> {
    let mut r = ByteReader::new(raw);
    let count = r.read_u32()? as usize;
    let mut entries = Vec::with_capacity(count.min(r.remaining() / 21));
    for _ in 0..count {
        let trigram = r.read_u32()?;
        let doc_count = r.read_u32()?;
        let is_bitset = r.read_u8()?;
        let offset = r.read_u64()?;
        let byte_len = r.read_u32()?;
        entries.push(TrigramEntry {
            trigram,
            count: doc_count,
            is_bitset,
            offset,
            byte_len,
        });
    }
    let posting_len = r.read_u32()? as usize;
    let posting_bytes = r.read_slice(posting_len)?.to_vec();
    let bitset_len = r.read_u32()? as usize;
    let bitset_bytes = r.read_slice(bitset_len.checked_mul(8).ok_or("bitset overflow")?)?;
    let mut bitset_words = Vec::with_capacity(bitset_len);
    for chunk in bitset_bytes.as_chunks::<8>().0 {
        bitset_words.push(u64::from_le_bytes(*chunk));
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in search trigram block".into());
    }
    for te in &entries {
        let off = usize::try_from(te.offset).map_err(|_| "Trigram offset overflow")?;
        if te.is_bitset != 0 {
            if off
                .checked_add(bitset_word_len)
                .is_none_or(|e| e > bitset_words.len())
            {
                return Err("Trigram bitset range out of bounds".into());
            }
        } else if off
            .checked_add(te.byte_len as usize)
            .is_none_or(|e| e > posting_bytes.len())
        {
            return Err("Trigram varint range out of bounds".into());
        }
    }
    Ok(DecodedTrigramBlock {
        entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
    })
}

fn check_utf8_span(arena_str: &str, off: u32, len: u32) -> Result<(), String> {
    let start = off as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| "Arena offset overflow".to_string())?;
    if end > arena_str.len() || !arena_str.is_char_boundary(start) || !arena_str.is_char_boundary(end)
    {
        return Err("Arena string span out of bounds".into());
    }
    Ok(())
}

fn write_u32_le(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_le(dst: &mut Vec<u8>, v: u64) {
    dst.extend_from_slice(&v.to_le_bytes());
}

fn write_str_le(dst: &mut Vec<u8>, s: &str) {
    write_u32_le(dst, s.len() as u32);
    dst.extend_from_slice(s.as_bytes());
}

fn write_u32_vec_le(dst: &mut Vec<u8>, vals: &[u32]) {
    write_u32_le(dst, vals.len() as u32);
    for &v in vals {
        write_u32_le(dst, v);
    }
}

fn write_section_desc(
    dst: &mut Vec<u8>,
    idx: usize,
    offsets: &[u64],
    comp_sections: &[(Vec<u8>, u32, [u8; 32])],
) {
    let (comp, uncomp_len, sha) = &comp_sections[idx];
    write_u64_le(dst, offsets[idx]);
    write_u32_le(dst, comp.len() as u32);
    write_u32_le(dst, *uncomp_len);
    dst.extend_from_slice(sha);
}

fn write_opt_section_desc(
    dst: &mut Vec<u8>,
    idx_opt: Option<usize>,
    offsets: &[u64],
    comp_sections: &[(Vec<u8>, u32, [u8; 32])],
) {
    if let Some(idx) = idx_opt {
        dst.push(1);
        write_section_desc(dst, idx, offsets, comp_sections);
    } else {
        dst.push(0);
    }
}

fn read_section_desc(
    r: &mut ByteReader<'_>,
    data_start: u64,
    file_len: u64,
) -> Result<SectionDesc, String> {
    let rel_offset = r.read_u64()?;
    let comp_len = r.read_u32()?;
    let uncomp_len = r.read_u32()?;
    let sha256 = r.read_fixed::<32>()?;
    let file_offset = data_start
        .checked_add(rel_offset)
        .ok_or_else(|| "Section offset overflow".to_string())?;
    let end = file_offset
        .checked_add(u64::from(comp_len))
        .ok_or_else(|| "Section offset overflow".to_string())?;
    if end > file_len {
        return Err("Section offset out of bounds".into());
    }
    if uncomp_len as usize > MAX_SEG_BLOCK_UNCOMP_BYTES {
        return Err("Section exceeds max uncompressed size".into());
    }
    Ok(SectionDesc {
        file_offset,
        comp_len,
        uncomp_len,
        sha256,
    })
}

fn read_opt_section_desc(
    r: &mut ByteReader<'_>,
    data_start: u64,
    file_len: u64,
) -> Result<Option<SectionDesc>, String> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => read_section_desc(r, data_start, file_len).map(Some),
        other => Err(format!("Invalid optional section tag {other}")),
    }
}

struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "Search v3 integer overflow".to_string())?;
        if end > self.buf.len() {
            return Err("Unexpected EOF in search v3".into());
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let s = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Invalid UTF-8 string in search v3".to_string())
    }

    fn read_u32_vec(&mut self) -> Result<Vec<u32>, String> {
        let len = self.read_u32()? as usize;
        let byte_len = len
            .checked_mul(4)
            .ok_or_else(|| "u32 vec overflow".to_string())?;
        let bytes = self.read_slice(byte_len)?;
        let mut out = Vec::with_capacity(len);
        for chunk in bytes.as_chunks::<4>().0 {
            out.push(u32::from_le_bytes(*chunk));
        }
        Ok(out)
    }
}
