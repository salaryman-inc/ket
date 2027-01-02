//! File-backed sectioned search index (`seg-<hash>.v5.bin` + legacy `seg-<hash>.v4.bin` /
//! `seg-<hash>.v3.bin` via atomic pointer manifest `index.v1.bin`) with compact file/module
//! directories, front-coded doc blocks, delta-varint trigram headers, independently verifiable
//! SHA-256 blocks, dedicated overflow posting sections, bounded positional block reads,
//! byte-budget LRU caching, and structural read telemetry.

use super::discovery::{matches_file_filter, matches_module_filter, normalize_rel_path};
use super::search_index::{
    BaseDocMeta, FileBucket, ModuleBucket, TrigramEntry, BASE_FORMAT_VERSION_V3,
    BASE_FORMAT_VERSION_V4, BASE_FORMAT_VERSION_V5, INDEX_MAGIC, NONE_IDX,
    SEARCH_FLAG_EXTERNAL_SEG, SEARCH_FLAG_ZSTD, SEARCH_ZSTD_LEVEL,
};
use crate::graph_store::PositionalFile;
use ket_core::{
    ArenaSpan, CacheMetricsSnapshot, CacheSlotId, CompactStrArena, CompactStrArenaBuilder, NodeId,
    SearchReadTelemetry, SharedBoundedCache, WorkspaceCacheBudgets, WorkspaceCachePool,
};
use ket_crypto::persistence::{ensure_directory, sync_directory};
use ket_crypto::{fast_sha256, CapabilityPolicy};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const SEG_MAGIC_V3: &[u8; 8] = b"KETSSEG3";
const SEG_MAGIC_V4: &[u8; 8] = b"KETSSEG4";
const SEG_MAGIC_V5: &[u8; 8] = b"KETSSEG5";
const COMPACT_ZSTD_LEVEL_V5: i32 = 3;
const SEG_PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 4 + 4 + 4 + 8 + 32;
const MAX_SEG_HEADER_COMP_BYTES: usize = 32 * 1024 * 1024;
const MAX_SEG_HEADER_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_SEG_BLOCK_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const DOC_BLOCK_SIZE: usize = 2048;
const TRIGRAM_BLOCK_TARGET_BYTES: usize = 96 * 1024;

/// Target uncompressed byte budget per partitioned file or module bucket block.
pub(super) const BUCKET_BLOCK_TARGET_BYTES: usize = 32 * 1024;
/// Maximum file or module entries per partitioned bucket block.
pub(super) const BUCKET_BLOCK_MAX_ENTRIES: usize = 512;
/// Encoded delta-varint posting size above which an individual file/module posting list
/// is emitted as its own independently verifiable overflow section.
pub(super) const OVERFLOW_POSTING_THRESHOLD_BYTES: usize = 4 * 1024;

const POSTING_INLINE_RANGE: u8 = 0;
const POSTING_INLINE_VARINT: u8 = 1;
const POSTING_EXTERNAL_VARINT: u8 = 2;

const MOD_RAW_EXPLICIT: u8 = 0;
const MOD_RAW_SAME_AS_SLASH: u8 = 1;
const MOD_RAW_DUNDER_FROM_SLASH: u8 = 2;

const BUCKET_HEADER_FLAG_NON_CANONICAL_MOD_SLASH: u8 = 1 << 0;
const BUCKET_HEADER_FLAG_NON_CANONICAL_FILE_SLASH: u8 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SearchBucketKey {
    LegacyModules,
    LegacyFiles,
    ModuleBlock(usize),
    FileBlock(usize),
    ModuleOverflow(u32),
    FileOverflow(u32),
}

#[derive(Debug)]
enum SearchBucketEntry {
    LegacyModules(LoadedModules),
    LegacyFiles(LoadedFiles),
    ModuleBlock(DecodedModuleBlock),
    FileBlock(DecodedFileBlock),
    OverflowPosting(DecodedOverflowPosting),
}

/// Pinned handle to legacy v3 cached module buckets keeping `BoundedArcLru` accounting exact.
#[derive(Debug, Clone)]
pub(super) struct LoadedModulesHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for LoadedModulesHandle {
    type Target = LoadedModules;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::LegacyModules(ref m) => m,
            _ => unreachable!("LoadedModulesHandle holds LegacyModules"),
        }
    }
}

/// Pinned handle to legacy v3 cached file buckets keeping `BoundedArcLru` accounting exact.
#[derive(Debug, Clone)]
pub(super) struct LoadedFilesHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for LoadedFilesHandle {
    type Target = LoadedFiles;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::LegacyFiles(ref f) => f,
            _ => unreachable!("LoadedFilesHandle holds LegacyFiles"),
        }
    }
}

/// Pinned handle to a cached v4 partitioned file block.
#[derive(Debug, Clone)]
pub(super) struct FileBlockHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for FileBlockHandle {
    type Target = DecodedFileBlock;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::FileBlock(ref f) => f,
            _ => unreachable!("FileBlockHandle holds FileBlock"),
        }
    }
}

/// Pinned handle to a cached v4 partitioned module block.
#[derive(Debug, Clone)]
pub(super) struct ModuleBlockHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for ModuleBlockHandle {
    type Target = DecodedModuleBlock;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::ModuleBlock(ref m) => m,
            _ => unreachable!("ModuleBlockHandle holds ModuleBlock"),
        }
    }
}

/// Pinned handle to a cached dedicated overflow posting list.
#[derive(Debug, Clone)]
pub(super) struct OverflowPostingHandle(Arc<SearchBucketEntry>);

impl std::ops::Deref for OverflowPostingHandle {
    type Target = DecodedOverflowPosting;

    fn deref(&self) -> &Self::Target {
        match *self.0 {
            SearchBucketEntry::OverflowPosting(ref p) => p,
            _ => unreachable!("OverflowPostingHandle holds OverflowPosting"),
        }
    }
}

/// Decoded legacy v3 module bucket section loaded lazily on first module filter or ACL check.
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

/// Decoded legacy v3 file bucket section loaded lazily on first file filter.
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

/// Compact representation of a single file or module bucket's sorted `doc_id` posting list.
#[derive(Debug, Clone, Copy)]
pub(super) enum CompactPosting {
    /// Contiguous range `[first_doc_id .. first_doc_id + doc_count)`.
    InlineRange { first_doc_id: u32 },
    /// Small non-contiguous delta-varint posting slice inside the block's `inline_posting_bytes`.
    InlineVarint { byte_off: u32, byte_len: u32 },
    /// Oversized non-contiguous posting list stored in its own independently verifiable section.
    ExternalOverflow { overflow_idx: u32 },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FileBlockEntry {
    pub(super) path_off: u32,
    pub(super) path_len: u32,
    pub(super) doc_count: u32,
    pub(super) posting: CompactPosting,
}

/// Decoded v4 partitioned file block with self-contained string arena and compact inline postings.
#[derive(Debug)]
pub(super) struct DecodedFileBlock {
    pub(super) first_file_idx: u32,
    pub(super) string_arena: Vec<u8>,
    pub(super) entries: Vec<FileBlockEntry>,
    pub(super) inline_posting_bytes: Vec<u8>,
}

impl DecodedFileBlock {
    #[inline]
    pub(super) fn path(&self, entry: &FileBlockEntry) -> &str {
        let start = entry.path_off as usize;
        let end = start + entry.path_len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    const fn approx_bytes(&self) -> usize {
        self.string_arena.capacity()
            + self.entries.capacity() * std::mem::size_of::<FileBlockEntry>()
            + self.inline_posting_bytes.capacity()
            + 128
    }

    fn append_inline_varint(&self, byte_off: u32, byte_len: u32, count: u32, out: &mut Vec<u32>) {
        let start = byte_off as usize;
        let bytes = &self.inline_posting_bytes[start..start + byte_len as usize];
        decode_delta_varint_into(bytes, count, out);
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ModuleBlockEntry {
    pub(super) slash_off: u32,
    pub(super) slash_len: u32,
    pub(super) raw_off: u32,
    pub(super) raw_len: u32,
    pub(super) doc_count: u32,
    pub(super) has_module_acl_nodes: bool,
    pub(super) posting: CompactPosting,
}

/// Decoded v4 partitioned module block with self-contained string arena and compact inline postings.
#[derive(Debug)]
pub(super) struct DecodedModuleBlock {
    pub(super) first_module_idx: u32,
    pub(super) string_arena: Vec<u8>,
    pub(super) entries: Vec<ModuleBlockEntry>,
    pub(super) inline_posting_bytes: Vec<u8>,
}

impl DecodedModuleBlock {
    #[inline]
    pub(super) fn slash(&self, entry: &ModuleBlockEntry) -> &str {
        let start = entry.slash_off as usize;
        let end = start + entry.slash_len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    #[inline]
    pub(super) fn raw(&self, entry: &ModuleBlockEntry) -> &str {
        let start = entry.raw_off as usize;
        let end = start + entry.raw_len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    const fn approx_bytes(&self) -> usize {
        self.string_arena.capacity()
            + self.entries.capacity() * std::mem::size_of::<ModuleBlockEntry>()
            + self.inline_posting_bytes.capacity()
            + 128
    }

    fn append_inline_varint(&self, byte_off: u32, byte_len: u32, count: u32, out: &mut Vec<u32>) {
        let start = byte_off as usize;
        let bytes = &self.inline_posting_bytes[start..start + byte_len as usize];
        decode_delta_varint_into(bytes, count, out);
    }
}

/// Decoded dedicated overflow posting section for a single oversized file or module entry.
#[derive(Debug)]
pub(super) struct DecodedOverflowPosting {
    pub(super) doc_ids: Vec<u32>,
}

impl DecodedOverflowPosting {
    const fn approx_bytes(&self) -> usize {
        self.doc_ids.capacity() * 4 + 64
    }
}

/// Matched entry reference produced by partitioned file/module filter planning.
#[derive(Debug, Clone)]
pub(super) enum PartitionedFilterPlan {
    All,
    AnyPresent,
    Empty,
    SingleFile {
        idx: u32,
        doc_count: u32,
        posting: CompactPosting,
        block: FileBlockHandle,
    },
    SingleModule {
        idx: u32,
        doc_count: u32,
        posting: CompactPosting,
        block: ModuleBlockHandle,
    },
    Many {
        indices: Vec<u32>,
        doc_count: usize,
    },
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
struct ModuleBlockDesc {
    first_module_idx: u32,
    module_count: u32,
    first_slash: ArenaSpan,
    last_slash: ArenaSpan,
    has_any_acl_nodes: bool,
    desc: SectionDesc,
}

#[derive(Debug, Clone, Copy)]
struct FileBlockDesc {
    first_file_idx: u32,
    file_count: u32,
    first_path: ArenaSpan,
    last_path: ArenaSpan,
    desc: SectionDesc,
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

#[derive(Debug)]
enum BucketStorage {
    LegacyMonolithic {
        modules_section: Option<SectionDesc>,
        files_section: Option<SectionDesc>,
    },
    Partitioned {
        has_non_canonical_module_slash: bool,
        has_non_canonical_file_slash: bool,
        module_dir_arena: CompactStrArena,
        module_blocks: Vec<ModuleBlockDesc>,
        module_overflow_sections: Vec<SectionDesc>,
        file_dir_arena: CompactStrArena,
        file_blocks: Vec<FileBlockDesc>,
        file_overflow_sections: Vec<SectionDesc>,
    },
}

#[derive(Debug, Default)]
struct SearchReadCounters {
    file_block_hits: AtomicU64,
    file_blocks_read: AtomicU64,
    file_disk_bytes_read: AtomicU64,
    file_decoded_bytes_read: AtomicU64,
    module_block_hits: AtomicU64,
    module_blocks_read: AtomicU64,
    module_disk_bytes_read: AtomicU64,
    module_decoded_bytes_read: AtomicU64,
    overflow_posting_hits: AtomicU64,
    overflow_postings_read: AtomicU64,
    overflow_disk_bytes_read: AtomicU64,
    overflow_decoded_bytes_read: AtomicU64,
    doc_blocks_read: AtomicU64,
    doc_disk_bytes_read: AtomicU64,
    trigram_blocks_read: AtomicU64,
    trigram_disk_bytes_read: AtomicU64,
}

/// Header metadata unpacked from a verified v3 or v4 search index segment.
#[derive(Debug)]
pub(super) struct OpenedBackedSegment {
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
    format_version: u32,
    flags: u32,
    doc_count: usize,
    bitset_word_len: usize,
    scope_count: usize,
    module_count: usize,
    file_count: usize,
    buckets: BucketStorage,
    doc_dir_arena: CompactStrArena,
    doc_blocks: Vec<DocBlockDesc>,
    trigram_blocks: Vec<TrigramBlockDesc>,
    bucket_cache: SharedBoundedCache<SearchBucketKey, SearchBucketEntry>,
    doc_cache: SharedBoundedCache<usize, DecodedDocBlock>,
    trigram_cache: SharedBoundedCache<usize, DecodedTrigramBlock>,
    counters: SearchReadCounters,
}

impl BackedBaseSegment {
    pub(super) const fn is_partitioned(&self) -> bool {
        matches!(self.buckets, BucketStorage::Partitioned { .. })
    }

    #[cfg(test)]
    pub(super) const fn file_block_count(&self) -> usize {
        match &self.buckets {
            BucketStorage::LegacyMonolithic { files_section, .. } => match files_section {
                Some(_) => 1,
                None => 0,
            },
            BucketStorage::Partitioned { file_blocks, .. } => file_blocks.len(),
        }
    }

    #[cfg(test)]
    pub(super) const fn module_block_count(&self) -> usize {
        match &self.buckets {
            BucketStorage::LegacyMonolithic {
                modules_section, ..
            } => match modules_section {
                Some(_) => 1,
                None => 0,
            },
            BucketStorage::Partitioned { module_blocks, .. } => module_blocks.len(),
        }
    }

    #[cfg(test)]
    pub(super) const fn file_overflow_count(&self) -> usize {
        match &self.buckets {
            BucketStorage::LegacyMonolithic { .. } => 0,
            BucketStorage::Partitioned {
                file_overflow_sections,
                ..
            } => file_overflow_sections.len(),
        }
    }

    pub(super) const fn directory_bytes(&self) -> u64 {
        let doc_dir = self.doc_dir_arena.byte_len()
            + self.doc_blocks.capacity() * std::mem::size_of::<DocBlockDesc>();
        let tg_dir = self.trigram_blocks.capacity() * std::mem::size_of::<TrigramBlockDesc>();
        let bucket_dir = match &self.buckets {
            BucketStorage::LegacyMonolithic { .. } => 0,
            BucketStorage::Partitioned {
                module_dir_arena,
                module_blocks,
                module_overflow_sections,
                file_dir_arena,
                file_blocks,
                file_overflow_sections,
                ..
            } => {
                module_dir_arena.byte_len()
                    + module_blocks.capacity() * std::mem::size_of::<ModuleBlockDesc>()
                    + module_overflow_sections.capacity() * std::mem::size_of::<SectionDesc>()
                    + file_dir_arena.byte_len()
                    + file_blocks.capacity() * std::mem::size_of::<FileBlockDesc>()
                    + file_overflow_sections.capacity() * std::mem::size_of::<SectionDesc>()
            }
        };
        (std::mem::size_of::<Self>() + doc_dir + tg_dir + bucket_dir) as u64
    }

    pub(super) fn read_telemetry(&self) -> SearchReadTelemetry {
        let bucket_reloads = self.bucket_cache.reloads();
        let bucket_oversized_bypasses = self.bucket_cache.oversized_bypasses();
        SearchReadTelemetry {
            file_block_hits: self.counters.file_block_hits.load(Ordering::Relaxed),
            file_blocks_read: self.counters.file_blocks_read.load(Ordering::Relaxed),
            file_disk_bytes_read: self.counters.file_disk_bytes_read.load(Ordering::Relaxed),
            file_decoded_bytes_read: self
                .counters
                .file_decoded_bytes_read
                .load(Ordering::Relaxed),
            module_block_hits: self.counters.module_block_hits.load(Ordering::Relaxed),
            module_blocks_read: self.counters.module_blocks_read.load(Ordering::Relaxed),
            module_disk_bytes_read: self.counters.module_disk_bytes_read.load(Ordering::Relaxed),
            module_decoded_bytes_read: self
                .counters
                .module_decoded_bytes_read
                .load(Ordering::Relaxed),
            overflow_posting_hits: self.counters.overflow_posting_hits.load(Ordering::Relaxed),
            overflow_postings_read: self.counters.overflow_postings_read.load(Ordering::Relaxed),
            overflow_disk_bytes_read: self
                .counters
                .overflow_disk_bytes_read
                .load(Ordering::Relaxed),
            overflow_decoded_bytes_read: self
                .counters
                .overflow_decoded_bytes_read
                .load(Ordering::Relaxed),
            doc_blocks_read: self.counters.doc_blocks_read.load(Ordering::Relaxed),
            doc_disk_bytes_read: self.counters.doc_disk_bytes_read.load(Ordering::Relaxed),
            trigram_blocks_read: self.counters.trigram_blocks_read.load(Ordering::Relaxed),
            trigram_disk_bytes_read: self
                .counters
                .trigram_disk_bytes_read
                .load(Ordering::Relaxed),
            bucket_reloads,
            bucket_oversized_bypasses,
        }
    }

    pub(super) fn apply_cache_budgets(&self, budgets: &WorkspaceCacheBudgets) {
        self.doc_cache.set_max_bytes(budgets.search_doc_block_bytes);
        self.trigram_cache
            .set_max_bytes(budgets.search_trigram_block_bytes);
        self.bucket_cache.set_max_bytes(budgets.search_bucket_bytes);
    }

    pub(super) fn attach_cache_pool(&self, pool: &Arc<WorkspaceCachePool>) {
        self.doc_cache.attach_pool(pool);
        self.trigram_cache.attach_pool(pool);
        self.bucket_cache.attach_pool(pool);
    }

    pub(super) fn invalidate_caches(&self) {
        self.doc_cache.invalidate_all();
        self.trigram_cache.invalidate_all();
        self.bucket_cache.invalidate_all();
    }

    pub(super) fn cache_metrics(&self, shared_holders: usize) -> Vec<CacheMetricsSnapshot> {
        vec![
            self.doc_cache.snapshot("search_doc_blocks", shared_holders),
            self.trigram_cache
                .snapshot("search_trigram_blocks", shared_holders),
            self.bucket_cache.snapshot("search_buckets", shared_holders),
        ]
    }

    #[cfg(test)]
    pub(super) fn approx_memory_bytes(&self) -> usize {
        let dir_bytes = self.directory_bytes() as usize;
        let bucket_bytes = self.bucket_cache.resident_bytes();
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

    pub(super) fn load_legacy_modules(&self) -> Result<LoadedModulesHandle, String> {
        let BucketStorage::LegacyMonolithic {
            modules_section, ..
        } = &self.buckets
        else {
            return Err("load_legacy_modules called on partitioned v4 segment".into());
        };
        if let Some(hit) = self.bucket_cache.get(&SearchBucketKey::LegacyModules) {
            self.counters
                .module_block_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(LoadedModulesHandle(hit));
        }
        let est_bytes = modules_section.map_or(1024, |d| d.uncomp_len as usize);
        let reservation = self.bucket_cache.reserve_in_flight(est_bytes);
        let t0 = Instant::now();
        let (loaded, raw_len) = if let Some(desc) = *modules_section {
            let raw = self.read_verified_section(desc)?;
            let raw_len = raw.len() as u64;
            self.counters
                .module_blocks_read
                .fetch_add(1, Ordering::Relaxed);
            self.counters
                .module_disk_bytes_read
                .fetch_add(u64::from(desc.comp_len), Ordering::Relaxed);
            self.counters
                .module_decoded_bytes_read
                .fetch_add(raw_len, Ordering::Relaxed);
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
        let entry_arc = Arc::new(SearchBucketEntry::LegacyModules(loaded));
        self.bucket_cache.record_miss_and_insert(
            SearchBucketKey::LegacyModules,
            Arc::clone(&entry_arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
        Ok(LoadedModulesHandle(entry_arc))
    }

    pub(super) fn load_legacy_files(&self) -> Result<LoadedFilesHandle, String> {
        let BucketStorage::LegacyMonolithic { files_section, .. } = &self.buckets else {
            return Err("load_legacy_files called on partitioned v4 segment".into());
        };
        if let Some(hit) = self.bucket_cache.get(&SearchBucketKey::LegacyFiles) {
            self.counters
                .file_block_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(LoadedFilesHandle(hit));
        }
        let est_bytes = files_section.map_or(1024, |d| d.uncomp_len as usize);
        let reservation = self.bucket_cache.reserve_in_flight(est_bytes);
        let t0 = Instant::now();
        let (loaded, raw_len) = if let Some(desc) = *files_section {
            let raw = self.read_verified_section(desc)?;
            let raw_len = raw.len() as u64;
            self.counters
                .file_blocks_read
                .fetch_add(1, Ordering::Relaxed);
            self.counters
                .file_disk_bytes_read
                .fetch_add(u64::from(desc.comp_len), Ordering::Relaxed);
            self.counters
                .file_decoded_bytes_read
                .fetch_add(raw_len, Ordering::Relaxed);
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
        let entry_arc = Arc::new(SearchBucketEntry::LegacyFiles(loaded));
        self.bucket_cache.record_miss_and_insert(
            SearchBucketKey::LegacyFiles,
            Arc::clone(&entry_arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
        Ok(LoadedFilesHandle(entry_arc))
    }

    pub(super) fn load_file_block(&self, block_idx: usize) -> Result<FileBlockHandle, String> {
        let BucketStorage::Partitioned {
            file_dir_arena,
            file_blocks,
            file_overflow_sections,
            ..
        } = &self.buckets
        else {
            return Err("load_file_block called on non-partitioned segment".into());
        };
        let key = SearchBucketKey::FileBlock(block_idx);
        if let Some(hit) = self.bucket_cache.get(&key) {
            self.counters
                .file_block_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(FileBlockHandle(hit));
        }
        let bdesc = file_blocks
            .get(block_idx)
            .ok_or_else(|| format!("File block {block_idx} out of range"))?;
        let reservation = self
            .bucket_cache
            .reserve_in_flight(bdesc.desc.uncomp_len as usize);
        let t0 = Instant::now();
        let raw = self.read_verified_section(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        self.counters
            .file_blocks_read
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .file_disk_bytes_read
            .fetch_add(u64::from(bdesc.desc.comp_len), Ordering::Relaxed);
        self.counters
            .file_decoded_bytes_read
            .fetch_add(raw_len, Ordering::Relaxed);
        let decoded = parse_file_block(
            &raw,
            bdesc.first_file_idx,
            bdesc.file_count as usize,
            file_dir_arena.get(bdesc.first_path),
            file_dir_arena.get(bdesc.last_path),
            self.doc_count,
            file_overflow_sections.len(),
        )?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = decoded.approx_bytes();
        let entry_arc = Arc::new(SearchBucketEntry::FileBlock(decoded));
        self.bucket_cache.record_miss_and_insert(
            key,
            Arc::clone(&entry_arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
        Ok(FileBlockHandle(entry_arc))
    }

    pub(super) fn load_module_block(&self, block_idx: usize) -> Result<ModuleBlockHandle, String> {
        let BucketStorage::Partitioned {
            module_dir_arena,
            module_blocks,
            module_overflow_sections,
            ..
        } = &self.buckets
        else {
            return Err("load_module_block called on non-partitioned segment".into());
        };
        let key = SearchBucketKey::ModuleBlock(block_idx);
        if let Some(hit) = self.bucket_cache.get(&key) {
            self.counters
                .module_block_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(ModuleBlockHandle(hit));
        }
        let bdesc = module_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Module block {block_idx} out of range"))?;
        let reservation = self
            .bucket_cache
            .reserve_in_flight(bdesc.desc.uncomp_len as usize);
        let t0 = Instant::now();
        let raw = self.read_verified_section(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        self.counters
            .module_blocks_read
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .module_disk_bytes_read
            .fetch_add(u64::from(bdesc.desc.comp_len), Ordering::Relaxed);
        self.counters
            .module_decoded_bytes_read
            .fetch_add(raw_len, Ordering::Relaxed);
        let decoded = parse_module_block(
            &raw,
            bdesc.first_module_idx,
            bdesc.module_count as usize,
            module_dir_arena.get(bdesc.first_slash),
            module_dir_arena.get(bdesc.last_slash),
            self.doc_count,
            module_overflow_sections.len(),
        )?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = decoded.approx_bytes();
        let entry_arc = Arc::new(SearchBucketEntry::ModuleBlock(decoded));
        self.bucket_cache.record_miss_and_insert(
            key,
            Arc::clone(&entry_arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
        Ok(ModuleBlockHandle(entry_arc))
    }

    pub(super) fn load_file_overflow(
        &self,
        overflow_idx: u32,
    ) -> Result<OverflowPostingHandle, String> {
        let BucketStorage::Partitioned {
            file_overflow_sections,
            ..
        } = &self.buckets
        else {
            return Err("load_file_overflow called on non-partitioned segment".into());
        };
        let desc = *file_overflow_sections
            .get(overflow_idx as usize)
            .ok_or_else(|| format!("File overflow section {overflow_idx} out of range"))?;
        self.load_overflow_section(SearchBucketKey::FileOverflow(overflow_idx), desc)
    }

    pub(super) fn load_module_overflow(
        &self,
        overflow_idx: u32,
    ) -> Result<OverflowPostingHandle, String> {
        let BucketStorage::Partitioned {
            module_overflow_sections,
            ..
        } = &self.buckets
        else {
            return Err("load_module_overflow called on non-partitioned segment".into());
        };
        let desc = *module_overflow_sections
            .get(overflow_idx as usize)
            .ok_or_else(|| format!("Module overflow section {overflow_idx} out of range"))?;
        self.load_overflow_section(SearchBucketKey::ModuleOverflow(overflow_idx), desc)
    }

    fn load_overflow_section(
        &self,
        key: SearchBucketKey,
        desc: SectionDesc,
    ) -> Result<OverflowPostingHandle, String> {
        if let Some(hit) = self.bucket_cache.get(&key) {
            self.counters
                .overflow_posting_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(OverflowPostingHandle(hit));
        }
        let reservation = self.bucket_cache.reserve_in_flight(desc.uncomp_len as usize);
        let t0 = Instant::now();
        let raw = self.read_verified_section(desc)?;
        let raw_len = raw.len() as u64;
        self.counters
            .overflow_postings_read
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .overflow_disk_bytes_read
            .fetch_add(u64::from(desc.comp_len), Ordering::Relaxed);
        self.counters
            .overflow_decoded_bytes_read
            .fetch_add(raw_len, Ordering::Relaxed);
        let decoded = parse_overflow_posting_section(&raw, self.doc_count)?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = decoded.approx_bytes();
        let entry_arc = Arc::new(SearchBucketEntry::OverflowPosting(decoded));
        self.bucket_cache.record_miss_and_insert(
            key,
            Arc::clone(&entry_arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
        Ok(OverflowPostingHandle(entry_arc))
    }

    /// Plan a file filter directly against the compact v4 file directory, reading only blocks
    /// that can contain matching paths. Returns `Ok(None)` for legacy v3 segments.
    pub(super) fn plan_file_filter_partitioned(
        &self,
        pattern: Option<&str>,
    ) -> Result<Option<PartitionedFilterPlan>, String> {
        let BucketStorage::Partitioned {
            has_non_canonical_file_slash,
            file_dir_arena,
            file_blocks,
            ..
        } = &self.buckets
        else {
            return Ok(None);
        };
        let Some(pat_in) = pattern else {
            return Ok(Some(PartitionedFilterPlan::All));
        };
        let pat_raw = normalize_rel_path(pat_in);
        if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
            return Ok(Some(PartitionedFilterPlan::All));
        }

        if pat_raw.contains('*') || pat_raw.contains('?') {
            if file_blocks.is_empty() {
                return Ok(Some(PartitionedFilterPlan::Empty));
            }
            let can_narrow = pat_raw.contains('/')
                && !pat_raw.starts_with('/')
                && !pat_raw.contains("//")
                && !*has_non_canonical_file_slash;
            let stop_prefix: Option<&str> = if can_narrow {
                let first_wild = pat_raw.find(['*', '?']).unwrap_or(0);
                let lit = pat_raw[..first_wild].trim_end_matches('/');
                (!lit.is_empty()).then_some(lit)
            } else {
                None
            };
            let start_block = stop_prefix.map_or(0, |lit| {
                file_blocks.partition_point(|b| file_dir_arena.get(b.last_path) < lit)
            });

            let mut single: Option<(u32, u32, CompactPosting, FileBlockHandle)> = None;
            let mut indices: Vec<u32> = Vec::new();
            let mut doc_count = 0usize;

            for (b_idx, bdesc) in file_blocks.iter().enumerate().skip(start_block) {
                if let Some(pref) = stop_prefix {
                    let first = file_dir_arena.get(bdesc.first_path);
                    if first >= pref && !first.starts_with(pref) {
                        break;
                    }
                }
                let block = self.load_file_block(b_idx)?;
                let scan_start = stop_prefix.map_or(0, |lit| {
                    block.entries.partition_point(|e| block.path(e) < lit)
                });
                for (local_idx, entry) in block.entries.iter().enumerate().skip(scan_start) {
                    let p = block.path(entry);
                    if let Some(pref) = stop_prefix {
                        if !p.starts_with(pref) {
                            break;
                        }
                    }
                    if matches_file_filter(&pat_raw, Some(p)) {
                        let global_idx = bdesc.first_file_idx + local_idx as u32;
                        record_file_match(
                            &mut single,
                            &mut indices,
                            &mut doc_count,
                            global_idx,
                            entry,
                            &block,
                        );
                    }
                }
                if let Some(pref) = stop_prefix {
                    let last = file_dir_arena.get(bdesc.last_path);
                    if last >= pref && !last.starts_with(pref) {
                        break;
                    }
                }
            }
            return Ok(Some(finalize_file_plan(single, indices, doc_count)));
        }

        let trimmed = pat_raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(Some(PartitionedFilterPlan::AnyPresent));
        }
        if file_blocks.is_empty() {
            return Ok(Some(PartitionedFilterPlan::Empty));
        }

        let mut single: Option<(u32, u32, CompactPosting, FileBlockHandle)> = None;
        let mut indices: Vec<u32> = Vec::new();
        let mut doc_count = 0usize;
        let mut cached_block: Option<(usize, FileBlockHandle)> = None;

        if !pat_raw.ends_with('/') {
            let b_idx = file_blocks.partition_point(|b| file_dir_arena.get(b.last_path) < trimmed);
            if b_idx < file_blocks.len() && file_dir_arena.get(file_blocks[b_idx].first_path) <= trimmed
            {
                let block = self.load_file_block(b_idx)?;
                if let Ok(local_idx) = block.entries.binary_search_by(|e| block.path(e).cmp(trimmed)) {
                    let entry = &block.entries[local_idx];
                    let global_idx = file_blocks[b_idx].first_file_idx + local_idx as u32;
                    record_file_match(
                        &mut single,
                        &mut indices,
                        &mut doc_count,
                        global_idx,
                        entry,
                        &block,
                    );
                }
                cached_block = Some((b_idx, block));
            }
        }

        let prefix = format!("{trimmed}/");
        let start_block =
            file_blocks.partition_point(|b| file_dir_arena.get(b.last_path) < prefix.as_str());
        for (b_idx, bdesc) in file_blocks.iter().enumerate().skip(start_block) {
            let first = file_dir_arena.get(bdesc.first_path);
            if first >= prefix.as_str() && !first.starts_with(&prefix) {
                break;
            }
            let block = match &cached_block {
                Some((cid, handle)) if *cid == b_idx => handle.clone(),
                _ => self.load_file_block(b_idx)?,
            };
            let mut local_idx = block
                .entries
                .partition_point(|e| block.path(e) < prefix.as_str());
            while local_idx < block.entries.len()
                && block.path(&block.entries[local_idx]).starts_with(&prefix)
            {
                let entry = &block.entries[local_idx];
                let global_idx = bdesc.first_file_idx + local_idx as u32;
                record_file_match(
                    &mut single,
                    &mut indices,
                    &mut doc_count,
                    global_idx,
                    entry,
                    &block,
                );
                local_idx += 1;
            }
            let last = file_dir_arena.get(bdesc.last_path);
            if last >= prefix.as_str() && !last.starts_with(&prefix) {
                break;
            }
        }

        Ok(Some(finalize_file_plan(single, indices, doc_count)))
    }

    /// Plan a module filter directly against the compact v4 module directory, reading only blocks
    /// that can contain matching modules. Returns `Ok(None)` for legacy v3 segments.
    pub(super) fn plan_module_filter_partitioned(
        &self,
        pattern: Option<&str>,
    ) -> Result<Option<PartitionedFilterPlan>, String> {
        let BucketStorage::Partitioned {
            has_non_canonical_module_slash,
            module_dir_arena,
            module_blocks,
            ..
        } = &self.buckets
        else {
            return Ok(None);
        };
        let Some(pat_raw_in) = pattern else {
            return Ok(Some(PartitionedFilterPlan::All));
        };
        let pat_raw = pat_raw_in.trim();
        if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
            return Ok(Some(PartitionedFilterPlan::All));
        }
        let pat_slash = pat_raw.replace("::", "/").replace("__", "/");

        if pat_raw.contains('*') || pat_raw.contains('?') {
            if module_blocks.is_empty() {
                return Ok(Some(PartitionedFilterPlan::Empty));
            }
            let can_narrow = !pat_raw.contains("::")
                && !pat_slash.starts_with('/')
                && !pat_slash.contains("//")
                && !*has_non_canonical_module_slash;
            let stop_prefix: Option<String> = if can_narrow {
                let first_wild = pat_raw.find(['*', '?']).unwrap_or(0);
                let raw_prefix = &pat_raw[..first_wild];
                if raw_prefix.ends_with('_') {
                    None
                } else {
                    let slash_prefix = raw_prefix.replace("__", "/");
                    let lit = slash_prefix.trim_end_matches('/');
                    (!lit.is_empty()).then(|| lit.to_owned())
                }
            } else {
                None
            };
            let start_block = stop_prefix.as_deref().map_or(0, |lit| {
                module_blocks.partition_point(|b| module_dir_arena.get(b.last_slash) < lit)
            });

            let mut single: Option<(u32, u32, CompactPosting, ModuleBlockHandle)> = None;
            let mut indices: Vec<u32> = Vec::new();
            let mut doc_count = 0usize;

            for (b_idx, bdesc) in module_blocks.iter().enumerate().skip(start_block) {
                if let Some(pref) = stop_prefix.as_deref() {
                    let first = module_dir_arena.get(bdesc.first_slash);
                    if first >= pref && !first.starts_with(pref) {
                        break;
                    }
                }
                let block = self.load_module_block(b_idx)?;
                let scan_start = stop_prefix.as_deref().map_or(0, |lit| {
                    block.entries.partition_point(|e| block.slash(e) < lit)
                });
                for (local_idx, entry) in block.entries.iter().enumerate().skip(scan_start) {
                    if let Some(pref) = stop_prefix.as_deref() {
                        if !block.slash(entry).starts_with(pref) {
                            break;
                        }
                    }
                    if matches_module_filter(pat_raw, block.raw(entry)) {
                        let global_idx = bdesc.first_module_idx + local_idx as u32;
                        record_module_match(
                            &mut single,
                            &mut indices,
                            &mut doc_count,
                            global_idx,
                            entry,
                            &block,
                        );
                    }
                }
                if let Some(pref) = stop_prefix.as_deref() {
                    let last = module_dir_arena.get(bdesc.last_slash);
                    if last >= pref && !last.starts_with(pref) {
                        break;
                    }
                }
            }
            return Ok(Some(finalize_module_plan(single, indices, doc_count)));
        }

        let trimmed = pat_slash.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(Some(PartitionedFilterPlan::All));
        }
        if module_blocks.is_empty() {
            return Ok(Some(PartitionedFilterPlan::Empty));
        }

        let mut single: Option<(u32, u32, CompactPosting, ModuleBlockHandle)> = None;
        let mut indices: Vec<u32> = Vec::new();
        let mut doc_count = 0usize;
        let mut cached_block: Option<(usize, ModuleBlockHandle)> = None;

        let mut eq_b_idx =
            module_blocks.partition_point(|b| module_dir_arena.get(b.last_slash) < trimmed);
        while eq_b_idx < module_blocks.len()
            && module_dir_arena.get(module_blocks[eq_b_idx].first_slash) <= trimmed
        {
            let block = self.load_module_block(eq_b_idx)?;
            let mut local_idx = block.entries.partition_point(|e| block.slash(e) < trimmed);
            while local_idx < block.entries.len()
                && block.slash(&block.entries[local_idx]) == trimmed
            {
                let entry = &block.entries[local_idx];
                let global_idx = module_blocks[eq_b_idx].first_module_idx + local_idx as u32;
                record_module_match(
                    &mut single,
                    &mut indices,
                    &mut doc_count,
                    global_idx,
                    entry,
                    &block,
                );
                local_idx += 1;
            }
            cached_block = Some((eq_b_idx, block));
            eq_b_idx += 1;
        }

        let prefix = format!("{trimmed}/");
        let start_block =
            module_blocks.partition_point(|b| module_dir_arena.get(b.last_slash) < prefix.as_str());
        for (b_idx, bdesc) in module_blocks.iter().enumerate().skip(start_block) {
            let first = module_dir_arena.get(bdesc.first_slash);
            if first >= prefix.as_str() && !first.starts_with(&prefix) {
                break;
            }
            let block = match &cached_block {
                Some((cid, handle)) if *cid == b_idx => handle.clone(),
                _ => self.load_module_block(b_idx)?,
            };
            let mut local_idx = block
                .entries
                .partition_point(|e| block.slash(e) < prefix.as_str());
            while local_idx < block.entries.len()
                && block.slash(&block.entries[local_idx]).starts_with(&prefix)
            {
                let entry = &block.entries[local_idx];
                let global_idx = bdesc.first_module_idx + local_idx as u32;
                record_module_match(
                    &mut single,
                    &mut indices,
                    &mut doc_count,
                    global_idx,
                    entry,
                    &block,
                );
                local_idx += 1;
            }
            let last = module_dir_arena.get(bdesc.last_slash);
            if last >= prefix.as_str() && !last.starts_with(&prefix) {
                break;
            }
        }

        Ok(Some(finalize_module_plan(single, indices, doc_count)))
    }

    pub(super) fn materialize_file_docs_partitioned(
        &self,
        plan: &PartitionedFilterPlan,
    ) -> Result<Vec<u32>, String> {
        let BucketStorage::Partitioned { file_blocks, .. } = &self.buckets else {
            return Err("materialize_file_docs_partitioned called on non-partitioned segment".into());
        };
        match plan {
            PartitionedFilterPlan::SingleFile {
                doc_count,
                posting,
                block,
                ..
            } => {
                let mut out = Vec::with_capacity(*doc_count as usize);
                match *posting {
                    CompactPosting::InlineRange { first_doc_id } => {
                        out.extend(first_doc_id..first_doc_id + *doc_count);
                    }
                    CompactPosting::InlineVarint { byte_off, byte_len } => {
                        block.append_inline_varint(byte_off, byte_len, *doc_count, &mut out);
                    }
                    CompactPosting::ExternalOverflow { overflow_idx } => {
                        let ov = self.load_file_overflow(overflow_idx)?;
                        out.extend_from_slice(&ov.doc_ids);
                    }
                }
                Ok(out)
            }
            PartitionedFilterPlan::Many { indices, doc_count } => {
                let mut out = Vec::with_capacity(*doc_count);
                let mut cur_block: Option<(usize, FileBlockHandle)> = None;
                for &file_idx in indices {
                    let b_idx = file_blocks
                        .partition_point(|b| b.first_file_idx + b.file_count <= file_idx);
                    let block = match &cur_block {
                        Some((cid, handle)) if *cid == b_idx => handle.clone(),
                        _ => {
                            let h = self.load_file_block(b_idx)?;
                            cur_block = Some((b_idx, h.clone()));
                            h
                        }
                    };
                    let local_idx = (file_idx - block.first_file_idx) as usize;
                    let entry = &block.entries[local_idx];
                    match entry.posting {
                        CompactPosting::InlineRange { first_doc_id } => {
                            out.extend(first_doc_id..first_doc_id + entry.doc_count);
                        }
                        CompactPosting::InlineVarint { byte_off, byte_len } => {
                            block.append_inline_varint(
                                byte_off,
                                byte_len,
                                entry.doc_count,
                                &mut out,
                            );
                        }
                        CompactPosting::ExternalOverflow { overflow_idx } => {
                            let ov = self.load_file_overflow(overflow_idx)?;
                            out.extend_from_slice(&ov.doc_ids);
                        }
                    }
                }
                if indices.len() > 1 {
                    out.sort_unstable();
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }

    pub(super) fn materialize_module_docs_partitioned(
        &self,
        plan: &PartitionedFilterPlan,
    ) -> Result<Vec<u32>, String> {
        let BucketStorage::Partitioned { module_blocks, .. } = &self.buckets else {
            return Err(
                "materialize_module_docs_partitioned called on non-partitioned segment".into(),
            );
        };
        match plan {
            PartitionedFilterPlan::SingleModule {
                doc_count,
                posting,
                block,
                ..
            } => {
                let mut out = Vec::with_capacity(*doc_count as usize);
                match *posting {
                    CompactPosting::InlineRange { first_doc_id } => {
                        out.extend(first_doc_id..first_doc_id + *doc_count);
                    }
                    CompactPosting::InlineVarint { byte_off, byte_len } => {
                        block.append_inline_varint(byte_off, byte_len, *doc_count, &mut out);
                    }
                    CompactPosting::ExternalOverflow { overflow_idx } => {
                        let ov = self.load_module_overflow(overflow_idx)?;
                        out.extend_from_slice(&ov.doc_ids);
                    }
                }
                Ok(out)
            }
            PartitionedFilterPlan::Many { indices, doc_count } => {
                let mut out = Vec::with_capacity(*doc_count);
                let mut cur_block: Option<(usize, ModuleBlockHandle)> = None;
                for &mod_idx in indices {
                    let b_idx = module_blocks
                        .partition_point(|b| b.first_module_idx + b.module_count <= mod_idx);
                    let block = match &cur_block {
                        Some((cid, handle)) if *cid == b_idx => handle.clone(),
                        _ => {
                            let h = self.load_module_block(b_idx)?;
                            cur_block = Some((b_idx, h.clone()));
                            h
                        }
                    };
                    let local_idx = (mod_idx - block.first_module_idx) as usize;
                    let entry = &block.entries[local_idx];
                    match entry.posting {
                        CompactPosting::InlineRange { first_doc_id } => {
                            out.extend(first_doc_id..first_doc_id + entry.doc_count);
                        }
                        CompactPosting::InlineVarint { byte_off, byte_len } => {
                            block.append_inline_varint(
                                byte_off,
                                byte_len,
                                entry.doc_count,
                                &mut out,
                            );
                        }
                        CompactPosting::ExternalOverflow { overflow_idx } => {
                            let ov = self.load_module_overflow(overflow_idx)?;
                            out.extend_from_slice(&ov.doc_ids);
                        }
                    }
                }
                if indices.len() > 1 {
                    out.sort_unstable();
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Check whether any live base document in a module denied by `policy` exists.
    /// Returns `Ok(None)` for legacy v3 segments.
    pub(super) fn any_denied_live_module_doc_partitioned<F>(
        &self,
        has_tombstones: bool,
        policy: &CapabilityPolicy,
        mut check_live_acl_doc: F,
    ) -> Result<Option<bool>, String>
    where
        F: FnMut(u32) -> Result<bool, String>,
    {
        let BucketStorage::Partitioned { module_blocks, .. } = &self.buckets else {
            return Ok(None);
        };
        let mut scratch: Vec<u32> = Vec::new();
        for (b_idx, bdesc) in module_blocks.iter().enumerate() {
            if !bdesc.has_any_acl_nodes {
                continue;
            }
            let block = self.load_module_block(b_idx)?;
            for entry in &block.entries {
                if !entry.has_module_acl_nodes {
                    continue;
                }
                if policy.allows_read_module(block.raw(entry)) {
                    continue;
                }
                if !has_tombstones {
                    return Ok(Some(true));
                }
                match entry.posting {
                    CompactPosting::InlineRange { first_doc_id } => {
                        for did in first_doc_id..first_doc_id + entry.doc_count {
                            if check_live_acl_doc(did)? {
                                return Ok(Some(true));
                            }
                        }
                    }
                    CompactPosting::InlineVarint { byte_off, byte_len } => {
                        scratch.clear();
                        block.append_inline_varint(
                            byte_off,
                            byte_len,
                            entry.doc_count,
                            &mut scratch,
                        );
                        for &did in &scratch {
                            if check_live_acl_doc(did)? {
                                return Ok(Some(true));
                            }
                        }
                    }
                    CompactPosting::ExternalOverflow { overflow_idx } => {
                        let ov = self.load_module_overflow(overflow_idx)?;
                        for &did in &ov.doc_ids {
                            if check_live_acl_doc(did)? {
                                return Ok(Some(true));
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(false))
    }

    pub(super) fn load_doc_block(&self, block_idx: usize) -> Result<Arc<DecodedDocBlock>, String> {
        if let Some(hit) = self.doc_cache.get(&block_idx) {
            return Ok(hit);
        }
        let block_desc = self
            .doc_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Doc block {block_idx} out of range"))?;
        let reservation = self
            .doc_cache
            .reserve_in_flight(block_desc.desc.uncomp_len as usize);
        let t0 = Instant::now();
        let raw = self.read_verified_section(block_desc.desc)?;
        let raw_len = raw.len() as u64;
        self.counters.doc_blocks_read.fetch_add(1, Ordering::Relaxed);
        self.counters
            .doc_disk_bytes_read
            .fetch_add(u64::from(block_desc.desc.comp_len), Ordering::Relaxed);
        let decoded = if self.format_version >= BASE_FORMAT_VERSION_V5 {
            parse_doc_block_v5(
                &raw,
                block_desc.first_doc_id,
                block_desc.doc_count as usize,
                self.module_count,
                self.file_count,
                self.scope_count,
            )?
        } else {
            parse_doc_block(
                &raw,
                block_desc.first_doc_id,
                block_desc.doc_count as usize,
                self.module_count,
                self.file_count,
                self.scope_count,
            )?
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let approx_bytes = decoded.string_arena.capacity()
            + decoded.docs.capacity() * std::mem::size_of::<BaseDocMeta>()
            + decoded.module_spans.capacity() * 8
            + 128;
        let arc = Arc::new(decoded);
        self.doc_cache.record_miss_and_insert(
            block_idx,
            Arc::clone(&arc),
            approx_bytes,
            raw_len,
            elapsed_us,
            reservation,
        );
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
        let block = if let Some(b) = self.trigram_cache.get(&block_idx) {
            b
        } else {
            let reservation = self
                .trigram_cache
                .reserve_in_flight(bdesc.desc.uncomp_len as usize);
            let t0 = Instant::now();
            let raw = self.read_verified_section(bdesc.desc)?;
            let raw_len = raw.len() as u64;
            self.counters
                .trigram_blocks_read
                .fetch_add(1, Ordering::Relaxed);
            self.counters
                .trigram_disk_bytes_read
                .fetch_add(u64::from(bdesc.desc.comp_len), Ordering::Relaxed);
            let parsed = if self.format_version >= BASE_FORMAT_VERSION_V5 {
                parse_trigram_block_v5(&raw, self.bitset_word_len)?
            } else {
                parse_trigram_block(&raw, self.bitset_word_len)?
            };
            let elapsed_us = t0.elapsed().as_micros() as u64;
            let approx_bytes = parsed.entries.capacity() * std::mem::size_of::<TrigramEntry>()
                + parsed.posting_bytes.capacity()
                + parsed.bitset_words.capacity() * 8
                + 128;
            let arc = Arc::new(parsed);
            self.trigram_cache.record_miss_and_insert(
                block_idx,
                Arc::clone(&arc),
                approx_bytes,
                raw_len,
                elapsed_us,
                reservation,
            );
            arc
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
        let mut lo = 0usize;
        let mut hi = block.docs.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let dm = block.doc_module_raw(mid);
            let dn = block.doc_name(mid);
            let did = block.doc_node_id(mid);
            match (dm, dn, did).cmp(&(module, name, node_id)) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(Some(block.first_doc_id + mid as u32)),
            }
        }
        Ok(None)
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

fn record_file_match(
    single: &mut Option<(u32, u32, CompactPosting, FileBlockHandle)>,
    indices: &mut Vec<u32>,
    doc_count: &mut usize,
    global_idx: u32,
    entry: &FileBlockEntry,
    block: &FileBlockHandle,
) {
    *doc_count += entry.doc_count as usize;
    if indices.is_empty() {
        if let Some((prev_idx, _, _, _)) = single.take() {
            indices.push(prev_idx);
            indices.push(global_idx);
        } else {
            *single = Some((global_idx, entry.doc_count, entry.posting, block.clone()));
        }
    } else {
        indices.push(global_idx);
    }
}

fn finalize_file_plan(
    single: Option<(u32, u32, CompactPosting, FileBlockHandle)>,
    indices: Vec<u32>,
    doc_count: usize,
) -> PartitionedFilterPlan {
    if let Some((idx, cnt, posting, block)) = single {
        PartitionedFilterPlan::SingleFile {
            idx,
            doc_count: cnt,
            posting,
            block,
        }
    } else if indices.is_empty() {
        PartitionedFilterPlan::Empty
    } else {
        PartitionedFilterPlan::Many { indices, doc_count }
    }
}

fn record_module_match(
    single: &mut Option<(u32, u32, CompactPosting, ModuleBlockHandle)>,
    indices: &mut Vec<u32>,
    doc_count: &mut usize,
    global_idx: u32,
    entry: &ModuleBlockEntry,
    block: &ModuleBlockHandle,
) {
    *doc_count += entry.doc_count as usize;
    if indices.is_empty() {
        if let Some((prev_idx, _, _, _)) = single.take() {
            indices.push(prev_idx);
            indices.push(global_idx);
        } else {
            *single = Some((global_idx, entry.doc_count, entry.posting, block.clone()));
        }
    } else {
        indices.push(global_idx);
    }
}

fn finalize_module_plan(
    single: Option<(u32, u32, CompactPosting, ModuleBlockHandle)>,
    indices: Vec<u32>,
    doc_count: usize,
) -> PartitionedFilterPlan {
    if let Some((idx, cnt, posting, block)) = single {
        PartitionedFilterPlan::SingleModule {
            idx,
            doc_count: cnt,
            posting,
            block,
        }
    } else if indices.is_empty() {
        PartitionedFilterPlan::Empty
    } else {
        PartitionedFilterPlan::Many { indices, doc_count }
    }
}

/// Open and strictly verify a v3, v4, or v5 search index from its pointer manifest `index.v1.bin`.
pub(super) fn open_backed_from_manifest(manifest_path: &Path) -> Option<OpenedBackedSegment> {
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
    if version != BASE_FORMAT_VERSION_V3
        && version != BASE_FORMAT_VERSION_V4
        && version != BASE_FORMAT_VERSION_V5
    {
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
    if !is_safe_segment_filename(&seg_filename, version) {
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
    let expected_magic = match version {
        BASE_FORMAT_VERSION_V5 => SEG_MAGIC_V5,
        BASE_FORMAT_VERSION_V4 => SEG_MAGIC_V4,
        _ => SEG_MAGIC_V3,
    };
    if &preamble[..8] != expected_magic {
        return None;
    }
    let seg_ver = u32::from_le_bytes(preamble[8..12].try_into().unwrap());
    if seg_ver != version {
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

    let buckets = if version == BASE_FORMAT_VERSION_V3 {
        let modules_section = read_opt_section_desc(&mut r, data_start, file_len).ok()?;
        let files_section = read_opt_section_desc(&mut r, data_start, file_len).ok()?;
        BucketStorage::LegacyMonolithic {
            modules_section,
            files_section,
        }
    } else {
        let bucket_flags = r.read_u8().ok()?;
        if (bucket_flags
            & !(BUCKET_HEADER_FLAG_NON_CANONICAL_MOD_SLASH
                | BUCKET_HEADER_FLAG_NON_CANONICAL_FILE_SLASH))
            != 0
        {
            return None;
        }
        let has_non_canonical_module_slash =
            (bucket_flags & BUCKET_HEADER_FLAG_NON_CANONICAL_MOD_SLASH) != 0;
        let has_non_canonical_file_slash =
            (bucket_flags & BUCKET_HEADER_FLAG_NON_CANONICAL_FILE_SLASH) != 0;

        let mod_block_count = r.read_u32().ok()? as usize;
        let mut module_blocks = Vec::with_capacity(mod_block_count.min(65_536));
        let mut mod_dir_builder =
            CompactStrArenaBuilder::with_capacity(mod_block_count.min(65_536) * 96);
        let mut expected_mod_idx = 0u32;
        for _ in 0..mod_block_count {
            let first_module_idx = r.read_u32().ok()?;
            let block_mod_count = r.read_u32().ok()?;
            if first_module_idx != expected_mod_idx || block_mod_count == 0 {
                return None;
            }
            expected_mod_idx = expected_mod_idx.checked_add(block_mod_count)?;
            let first_s = r.read_string().ok()?;
            let last_s = r.read_string().ok()?;
            if first_s > last_s {
                return None;
            }
            let has_any_acl_nodes = match r.read_u8().ok()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let first_slash = mod_dir_builder.push(&first_s).ok()?;
            let last_slash = mod_dir_builder.push(&last_s).ok()?;
            let desc = read_section_desc(&mut r, data_start, file_len).ok()?;
            module_blocks.push(ModuleBlockDesc {
                first_module_idx,
                module_count: block_mod_count,
                first_slash,
                last_slash,
                has_any_acl_nodes,
                desc,
            });
        }
        let module_dir_arena = mod_dir_builder.finish();
        if expected_mod_idx as usize != module_count {
            return None;
        }
        for w in module_blocks.windows(2) {
            if module_dir_arena.get(w[0].last_slash) > module_dir_arena.get(w[1].first_slash) {
                return None;
            }
        }
        module_blocks.shrink_to_fit();

        let mod_ov_count = r.read_u32().ok()? as usize;
        let mut module_overflow_sections = Vec::with_capacity(mod_ov_count.min(65_536));
        for _ in 0..mod_ov_count {
            module_overflow_sections.push(read_section_desc(&mut r, data_start, file_len).ok()?);
        }
        module_overflow_sections.shrink_to_fit();

        let file_block_count = r.read_u32().ok()? as usize;
        let mut file_blocks = Vec::with_capacity(file_block_count.min(65_536));
        let mut file_dir_builder =
            CompactStrArenaBuilder::with_capacity(file_block_count.min(65_536) * 128);
        let mut expected_file_idx = 0u32;
        for _ in 0..file_block_count {
            let first_file_idx = r.read_u32().ok()?;
            let block_file_count = r.read_u32().ok()?;
            if first_file_idx != expected_file_idx || block_file_count == 0 {
                return None;
            }
            expected_file_idx = expected_file_idx.checked_add(block_file_count)?;
            let first_p = r.read_string().ok()?;
            let last_p = r.read_string().ok()?;
            if first_p > last_p {
                return None;
            }
            let first_path = file_dir_builder.push(&first_p).ok()?;
            let last_path = file_dir_builder.push(&last_p).ok()?;
            let desc = read_section_desc(&mut r, data_start, file_len).ok()?;
            file_blocks.push(FileBlockDesc {
                first_file_idx,
                file_count: block_file_count,
                first_path,
                last_path,
                desc,
            });
        }
        let file_dir_arena = file_dir_builder.finish();
        if expected_file_idx as usize != file_count {
            return None;
        }
        for w in file_blocks.windows(2) {
            if file_dir_arena.get(w[0].last_path) >= file_dir_arena.get(w[1].first_path) {
                return None;
            }
        }
        file_blocks.shrink_to_fit();

        let file_ov_count = r.read_u32().ok()? as usize;
        let mut file_overflow_sections = Vec::with_capacity(file_ov_count.min(65_536));
        for _ in 0..file_ov_count {
            file_overflow_sections.push(read_section_desc(&mut r, data_start, file_len).ok()?);
        }
        file_overflow_sections.shrink_to_fit();

        BucketStorage::Partitioned {
            has_non_canonical_module_slash,
            has_non_canonical_file_slash,
            module_dir_arena,
            module_blocks,
            module_overflow_sections,
            file_dir_arena,
            file_blocks,
            file_overflow_sections,
        }
    };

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
    doc_blocks.shrink_to_fit();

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
    trigram_blocks.shrink_to_fit();

    let budgets = WorkspaceCacheBudgets::from_env();
    let bitset_word_len = doc_count.div_ceil(64);
    let backed = Arc::new(BackedBaseSegment {
        file,
        format_version: version,
        flags: seg_flags,
        doc_count,
        bitset_word_len,
        scope_count,
        module_count,
        file_count,
        buckets,
        doc_dir_arena,
        doc_blocks,
        trigram_blocks,
        bucket_cache: SharedBoundedCache::new(
            CacheSlotId::SearchBuckets,
            budgets.search_bucket_bytes,
        ),
        doc_cache: SharedBoundedCache::new(
            CacheSlotId::SearchDocBlocks,
            budgets.search_doc_block_bytes,
        ),
        trigram_cache: SharedBoundedCache::new(
            CacheSlotId::SearchTrigramBlocks,
            budgets.search_trigram_block_bytes,
        ),
        counters: SearchReadCounters::default(),
    });

    Some(OpenedBackedSegment {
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

struct PendingModuleBlock {
    first_module_idx: u32,
    module_count: u32,
    first_slash: String,
    last_slash: String,
    has_any_acl_nodes: bool,
    section_idx: usize,
}

struct PendingFileBlock {
    first_file_idx: u32,
    file_count: u32,
    first_path: String,
    last_path: String,
    section_idx: usize,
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

/// Partitioning thresholds for v4 bucket encoding.
#[derive(Debug, Clone, Copy)]
pub(super) struct PartitionConfig {
    pub(super) block_target_bytes: usize,
    pub(super) block_max_entries: usize,
    pub(super) overflow_posting_threshold_bytes: usize,
}

impl Default for PartitionConfig {
    fn default() -> Self {
        Self {
            block_target_bytes: BUCKET_BLOCK_TARGET_BYTES,
            block_max_entries: BUCKET_BLOCK_MAX_ENTRIES,
            overflow_posting_threshold_bytes: OVERFLOW_POSTING_THRESHOLD_BYTES,
        }
    }
}

/// Persist an in-memory search base segment into an immutable v5 compacted partitioned generation
/// file (`seg-<hash>.v5.bin`) and atomically swap the pointer manifest (`index.v1.bin`).
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v5_segment(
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
    save_partitioned_segment_with_config(
        manifest_path,
        base_merkle_root,
        string_arena,
        docs,
        modules,
        module_doc_ids,
        files,
        file_doc_ids,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        opaque_doc_count,
        render_error_docs,
        body_only_sig_dependents,
        trigram_entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
        PartitionConfig::default(),
        BASE_FORMAT_VERSION_V5,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v4_segment_with_config(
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
    cfg: PartitionConfig,
) -> Result<PathBuf, String> {
    save_partitioned_segment_with_config(
        manifest_path,
        base_merkle_root,
        string_arena,
        docs,
        modules,
        module_doc_ids,
        files,
        file_doc_ids,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        opaque_doc_count,
        render_error_docs,
        body_only_sig_dependents,
        trigram_entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
        cfg,
        BASE_FORMAT_VERSION_V4,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v5_segment_with_config(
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
    cfg: PartitionConfig,
) -> Result<PathBuf, String> {
    save_partitioned_segment_with_config(
        manifest_path,
        base_merkle_root,
        string_arena,
        docs,
        modules,
        module_doc_ids,
        files,
        file_doc_ids,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        opaque_doc_count,
        render_error_docs,
        body_only_sig_dependents,
        trigram_entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
        cfg,
        BASE_FORMAT_VERSION_V5,
    )
}

#[allow(clippy::too_many_arguments)]
fn save_partitioned_segment_with_config(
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
    cfg: PartitionConfig,
    format_version: u32,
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

    let is_v5 = format_version >= BASE_FORMAT_VERSION_V5;
    let bucket_and_doc_level = if is_v5 {
        COMPACT_ZSTD_LEVEL_V5
    } else {
        SEARCH_ZSTD_LEVEL
    };
    let mut raw_sections: Vec<(Vec<u8>, i32)> = Vec::new();
    let mut total_uncompressed: u64 = 0;

    let mut has_non_canonical_module_slash = false;
    let mut pending_mod_blocks: Vec<PendingModuleBlock> = Vec::new();
    let mut mod_overflow_section_indices: Vec<usize> = Vec::new();
    {
        let mut cur_start = 0usize;
        let mut cur_est_bytes = 0usize;
        let mut scratch_varint = Vec::new();

        let mut flush_mod_range = |start: usize, end: usize| {
            if start >= end {
                return;
            }
            let slice = &modules[start..end];
            let mut total_str_bytes = 0usize;
            let mut has_any_acl = false;
            let mut encoded_postings: Vec<CompactPosting> = Vec::with_capacity(slice.len());
            let mut inline_postings: Vec<u8> = Vec::new();

            for m in slice {
                let slash_s = arena_str(m.slash_off, m.slash_len);
                let raw_s = arena_str(m.raw_off, m.raw_len);
                if slash_s.starts_with('/') || slash_s.contains("//") {
                    has_non_canonical_module_slash = true;
                }
                total_str_bytes += slash_s.len();
                if raw_s != slash_s {
                    total_str_bytes += raw_s.len();
                }
                has_any_acl |= m.has_module_acl_nodes;
                let dids = &module_doc_ids
                    [m.doc_ids_off as usize..m.doc_ids_off as usize + m.doc_ids_len as usize];
                let posting = encode_bucket_posting(
                    dids,
                    cfg.overflow_posting_threshold_bytes,
                    bucket_and_doc_level,
                    &mut scratch_varint,
                    &mut inline_postings,
                    &mut raw_sections,
                    &mut mod_overflow_section_indices,
                    &mut total_uncompressed,
                );
                encoded_postings.push(posting);
            }

            let mut buf = Vec::with_capacity(
                16 + slice.len() * 24 + total_str_bytes / 2 + inline_postings.len(),
            );
            write_u32_le(&mut buf, slice.len() as u32);
            write_u32_le(&mut buf, total_str_bytes as u32);
            write_u32_le(&mut buf, inline_postings.len() as u32);

            let mut prev_slash = "";
            let mut prev_raw = "";
            for (m, posting) in slice.iter().zip(&encoded_postings) {
                let slash_s = arena_str(m.slash_off, m.slash_len);
                let raw_s = arena_str(m.raw_off, m.raw_len);
                let shared_s = shared_prefix_utf8_bytes(prev_slash, slash_s);
                let suffix_s = &slash_s.as_bytes()[shared_s..];
                write_varint_u32(shared_s as u32, &mut buf);
                write_varint_u32(suffix_s.len() as u32, &mut buf);
                buf.extend_from_slice(suffix_s);

                if raw_s == slash_s {
                    buf.push(MOD_RAW_SAME_AS_SLASH);
                } else if !raw_s.contains('/') && slash_s.replace('/', "__") == raw_s {
                    buf.push(MOD_RAW_DUNDER_FROM_SLASH);
                } else {
                    buf.push(MOD_RAW_EXPLICIT);
                    let shared_r = shared_prefix_utf8_bytes(prev_raw, raw_s);
                    let suffix_r = &raw_s.as_bytes()[shared_r..];
                    write_varint_u32(shared_r as u32, &mut buf);
                    write_varint_u32(suffix_r.len() as u32, &mut buf);
                    buf.extend_from_slice(suffix_r);
                }
                prev_slash = slash_s;
                prev_raw = raw_s;

                let acl_bit = if m.has_module_acl_nodes { 0x04 } else { 0 };
                match *posting {
                    CompactPosting::InlineRange { first_doc_id } => {
                        buf.push(POSTING_INLINE_RANGE | acl_bit);
                        write_varint_u32(m.doc_ids_len, &mut buf);
                        write_varint_u32(first_doc_id, &mut buf);
                    }
                    CompactPosting::InlineVarint { byte_off, byte_len } => {
                        buf.push(POSTING_INLINE_VARINT | acl_bit);
                        write_varint_u32(m.doc_ids_len, &mut buf);
                        write_varint_u32(byte_off, &mut buf);
                        write_varint_u32(byte_len, &mut buf);
                    }
                    CompactPosting::ExternalOverflow { overflow_idx } => {
                        buf.push(POSTING_EXTERNAL_VARINT | acl_bit);
                        write_varint_u32(m.doc_ids_len, &mut buf);
                        write_varint_u32(overflow_idx, &mut buf);
                    }
                }
            }
            buf.extend_from_slice(&inline_postings);

            let first_slash = arena_str(slice[0].slash_off, slice[0].slash_len).to_owned();
            let last_slash =
                arena_str(slice[slice.len() - 1].slash_off, slice[slice.len() - 1].slash_len)
                    .to_owned();
            total_uncompressed += buf.len() as u64;
            let section_idx = raw_sections.len();
            raw_sections.push((buf, bucket_and_doc_level));
            pending_mod_blocks.push(PendingModuleBlock {
                first_module_idx: start as u32,
                module_count: slice.len() as u32,
                first_slash,
                last_slash,
                has_any_acl_nodes: has_any_acl,
                section_idx,
            });
        };

        for (idx, m) in modules.iter().enumerate() {
            let dids = &module_doc_ids
                [m.doc_ids_off as usize..m.doc_ids_off as usize + m.doc_ids_len as usize];
            let est_post = if is_contiguous_range(dids) {
                0
            } else {
                (dids.len() * 2).min(cfg.overflow_posting_threshold_bytes)
            };
            let est = 32 + m.slash_len as usize + m.raw_len as usize + est_post;
            if idx > cur_start
                && (idx - cur_start >= cfg.block_max_entries
                    || cur_est_bytes + est > cfg.block_target_bytes)
            {
                flush_mod_range(cur_start, idx);
                cur_start = idx;
                cur_est_bytes = 0;
            }
            cur_est_bytes += est;
        }
        flush_mod_range(cur_start, modules.len());
    }

    let mut has_non_canonical_file_slash = false;
    let mut pending_file_blocks: Vec<PendingFileBlock> = Vec::new();
    let mut file_overflow_section_indices: Vec<usize> = Vec::new();
    {
        let mut cur_start = 0usize;
        let mut cur_est_bytes = 0usize;
        let mut scratch_varint = Vec::new();

        let mut flush_file_range = |start: usize, end: usize| {
            if start >= end {
                return;
            }
            let slice = &files[start..end];
            let mut total_path_bytes = 0usize;
            let mut encoded_postings: Vec<CompactPosting> = Vec::with_capacity(slice.len());
            let mut inline_postings: Vec<u8> = Vec::new();

            for f in slice {
                let path_s = arena_str(f.path_off, f.path_len);
                if path_s.starts_with('/') || path_s.contains("//") {
                    has_non_canonical_file_slash = true;
                }
                total_path_bytes += path_s.len();
                let dids = &file_doc_ids
                    [f.doc_ids_off as usize..f.doc_ids_off as usize + f.doc_ids_len as usize];
                let posting = encode_bucket_posting(
                    dids,
                    cfg.overflow_posting_threshold_bytes,
                    bucket_and_doc_level,
                    &mut scratch_varint,
                    &mut inline_postings,
                    &mut raw_sections,
                    &mut file_overflow_section_indices,
                    &mut total_uncompressed,
                );
                encoded_postings.push(posting);
            }

            let mut buf = Vec::with_capacity(
                16 + slice.len() * 20 + total_path_bytes / 2 + inline_postings.len(),
            );
            write_u32_le(&mut buf, slice.len() as u32);
            write_u32_le(&mut buf, total_path_bytes as u32);
            write_u32_le(&mut buf, inline_postings.len() as u32);

            let mut prev_path = "";
            for (f, posting) in slice.iter().zip(&encoded_postings) {
                let path_s = arena_str(f.path_off, f.path_len);
                let shared = shared_prefix_utf8_bytes(prev_path, path_s);
                let suffix = &path_s.as_bytes()[shared..];
                write_varint_u32(shared as u32, &mut buf);
                write_varint_u32(suffix.len() as u32, &mut buf);
                buf.extend_from_slice(suffix);
                prev_path = path_s;

                write_varint_u32(f.doc_ids_len, &mut buf);
                match *posting {
                    CompactPosting::InlineRange { first_doc_id } => {
                        buf.push(POSTING_INLINE_RANGE);
                        write_varint_u32(first_doc_id, &mut buf);
                    }
                    CompactPosting::InlineVarint { byte_off, byte_len } => {
                        buf.push(POSTING_INLINE_VARINT);
                        write_varint_u32(byte_off, &mut buf);
                        write_varint_u32(byte_len, &mut buf);
                    }
                    CompactPosting::ExternalOverflow { overflow_idx } => {
                        buf.push(POSTING_EXTERNAL_VARINT);
                        write_varint_u32(overflow_idx, &mut buf);
                    }
                }
            }
            buf.extend_from_slice(&inline_postings);

            let first_path = arena_str(slice[0].path_off, slice[0].path_len).to_owned();
            let last_path =
                arena_str(slice[slice.len() - 1].path_off, slice[slice.len() - 1].path_len)
                    .to_owned();
            total_uncompressed += buf.len() as u64;
            let section_idx = raw_sections.len();
            raw_sections.push((buf, bucket_and_doc_level));
            pending_file_blocks.push(PendingFileBlock {
                first_file_idx: start as u32,
                file_count: slice.len() as u32,
                first_path,
                last_path,
                section_idx,
            });
        };

        for (idx, f) in files.iter().enumerate() {
            let dids = &file_doc_ids
                [f.doc_ids_off as usize..f.doc_ids_off as usize + f.doc_ids_len as usize];
            let est_post = if is_contiguous_range(dids) {
                0
            } else {
                (dids.len() * 2).min(cfg.overflow_posting_threshold_bytes)
            };
            let est = 24 + f.path_len as usize + est_post;
            if idx > cur_start
                && (idx - cur_start >= cfg.block_max_entries
                    || cur_est_bytes + est > cfg.block_target_bytes)
            {
                flush_file_range(cur_start, idx);
                cur_start = idx;
                cur_est_bytes = 0;
            }
            cur_est_bytes += est;
        }
        flush_file_range(cur_start, files.len());
    }

    let pending_doc_blocks = if is_v5 {
        build_doc_block_sections_v5(
            string_arena,
            docs,
            modules,
            &mut raw_sections,
            &mut total_uncompressed,
        )?
    } else {
        build_doc_block_sections(
            string_arena,
            docs,
            modules,
            &mut raw_sections,
            &mut total_uncompressed,
        )
    };

    let pending_tg_blocks = if is_v5 {
        build_trigram_block_sections_v5(
            trigram_entries,
            posting_bytes,
            bitset_words,
            bitset_word_len,
            &mut raw_sections,
            &mut total_uncompressed,
        )
    } else {
        build_trigram_block_sections(
            trigram_entries,
            posting_bytes,
            bitset_words,
            bitset_word_len,
            &mut raw_sections,
            &mut total_uncompressed,
        )
    };

    let comp_sections = compress_sections_parallel(&raw_sections)?;
    drop(raw_sections);

    let mut hdr_raw = Vec::with_capacity(64 * 1024);
    let mut rel_offsets = Vec::with_capacity(comp_sections.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_sections {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }

    write_common_header_prefix(
        &mut hdr_raw,
        base_merkle_root,
        opaque_doc_count,
        modules.len() as u32,
        files.len() as u32,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        render_error_docs,
        body_only_sig_dependents,
    );

    let mut bucket_flags = 0u8;
    if has_non_canonical_module_slash {
        bucket_flags |= BUCKET_HEADER_FLAG_NON_CANONICAL_MOD_SLASH;
    }
    if has_non_canonical_file_slash {
        bucket_flags |= BUCKET_HEADER_FLAG_NON_CANONICAL_FILE_SLASH;
    }
    hdr_raw.push(bucket_flags);

    write_u32_le(&mut hdr_raw, pending_mod_blocks.len() as u32);
    for pm in &pending_mod_blocks {
        write_u32_le(&mut hdr_raw, pm.first_module_idx);
        write_u32_le(&mut hdr_raw, pm.module_count);
        write_str_le(&mut hdr_raw, &pm.first_slash);
        write_str_le(&mut hdr_raw, &pm.last_slash);
        hdr_raw.push(u8::from(pm.has_any_acl_nodes));
        write_section_desc(&mut hdr_raw, pm.section_idx, &rel_offsets, &comp_sections);
    }
    write_u32_le(&mut hdr_raw, mod_overflow_section_indices.len() as u32);
    for &sec_idx in &mod_overflow_section_indices {
        write_section_desc(&mut hdr_raw, sec_idx, &rel_offsets, &comp_sections);
    }

    write_u32_le(&mut hdr_raw, pending_file_blocks.len() as u32);
    for pf in &pending_file_blocks {
        write_u32_le(&mut hdr_raw, pf.first_file_idx);
        write_u32_le(&mut hdr_raw, pf.file_count);
        write_str_le(&mut hdr_raw, &pf.first_path);
        write_str_le(&mut hdr_raw, &pf.last_path);
        write_section_desc(&mut hdr_raw, pf.section_idx, &rel_offsets, &comp_sections);
    }
    write_u32_le(&mut hdr_raw, file_overflow_section_indices.len() as u32);
    for &sec_idx in &file_overflow_section_indices {
        write_section_desc(&mut hdr_raw, sec_idx, &rel_offsets, &comp_sections);
    }

    write_doc_and_trigram_header(
        &mut hdr_raw,
        &pending_doc_blocks,
        &pending_tg_blocks,
        &rel_offsets,
        &comp_sections,
    );

    let (seg_magic, ext_tag) = if is_v5 {
        (*SEG_MAGIC_V5, "v5")
    } else {
        (*SEG_MAGIC_V4, "v4")
    };
    persist_segment_and_manifest(
        dir,
        manifest_path,
        base_merkle_root,
        docs.len() as u32,
        format_version,
        seg_magic,
        ext_tag,
        bucket_and_doc_level,
        &hdr_raw,
        &comp_sections,
        rel_cur,
        total_uncompressed,
    )
}

/// Legacy v3 segment writer retained for backward-compatibility regression tests.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v3_segment_for_test(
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

    let mut raw_sections: Vec<(Vec<u8>, i32)> = Vec::new();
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
        let mut buf = Vec::with_capacity(
            local_arena.len() + local_mods.len() * 25 + module_doc_ids.len() * 4 + 32,
        );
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
        raw_sections.push((buf, SEARCH_ZSTD_LEVEL));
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
        let mut buf = Vec::with_capacity(
            local_arena.len() + local_files.len() * 16 + file_doc_ids.len() * 4 + 32,
        );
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
        raw_sections.push((buf, SEARCH_ZSTD_LEVEL));
        Some(idx)
    };

    let pending_doc_blocks = build_doc_block_sections(
        string_arena,
        docs,
        modules,
        &mut raw_sections,
        &mut total_uncompressed,
    );
    let pending_tg_blocks = build_trigram_block_sections(
        trigram_entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
        &mut raw_sections,
        &mut total_uncompressed,
    );

    let comp_sections = compress_sections_parallel(&raw_sections)?;
    drop(raw_sections);

    let mut hdr_raw = Vec::with_capacity(64 * 1024);
    let mut rel_offsets = Vec::with_capacity(comp_sections.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_sections {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }

    write_common_header_prefix(
        &mut hdr_raw,
        base_merkle_root,
        opaque_doc_count,
        modules.len() as u32,
        files.len() as u32,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        render_error_docs,
        body_only_sig_dependents,
    );
    write_opt_section_desc(&mut hdr_raw, modules_idx, &rel_offsets, &comp_sections);
    write_opt_section_desc(&mut hdr_raw, files_idx, &rel_offsets, &comp_sections);
    write_doc_and_trigram_header(
        &mut hdr_raw,
        &pending_doc_blocks,
        &pending_tg_blocks,
        &rel_offsets,
        &comp_sections,
    );

    persist_segment_and_manifest(
        dir,
        manifest_path,
        base_merkle_root,
        docs.len() as u32,
        BASE_FORMAT_VERSION_V3,
        *SEG_MAGIC_V3,
        "v3",
        SEARCH_ZSTD_LEVEL,
        &hdr_raw,
        &comp_sections,
        rel_cur,
        total_uncompressed,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_bucket_posting(
    dids: &[u32],
    overflow_threshold: usize,
    zstd_level: i32,
    scratch_varint: &mut Vec<u8>,
    inline_postings: &mut Vec<u8>,
    raw_sections: &mut Vec<(Vec<u8>, i32)>,
    overflow_section_indices: &mut Vec<usize>,
    total_uncompressed: &mut u64,
) -> CompactPosting {
    if dids.is_empty() {
        return CompactPosting::InlineRange { first_doc_id: 0 };
    }
    if is_contiguous_range(dids) {
        return CompactPosting::InlineRange {
            first_doc_id: dids[0],
        };
    }
    scratch_varint.clear();
    encode_delta_varint(dids, scratch_varint);
    if scratch_varint.len() > overflow_threshold {
        let mut ov_buf = Vec::with_capacity(4 + scratch_varint.len());
        write_u32_le(&mut ov_buf, dids.len() as u32);
        ov_buf.extend_from_slice(scratch_varint);
        *total_uncompressed += ov_buf.len() as u64;
        let sec_idx = raw_sections.len();
        raw_sections.push((ov_buf, zstd_level));
        let overflow_idx = overflow_section_indices.len() as u32;
        overflow_section_indices.push(sec_idx);
        CompactPosting::ExternalOverflow { overflow_idx }
    } else {
        let byte_off = inline_postings.len() as u32;
        let byte_len = scratch_varint.len() as u32;
        inline_postings.extend_from_slice(scratch_varint);
        CompactPosting::InlineVarint { byte_off, byte_len }
    }
}

fn build_doc_block_sections_v5(
    string_arena: &[u8],
    docs: &[BaseDocMeta],
    modules: &[ModuleBucket],
    raw_sections: &mut Vec<(Vec<u8>, i32)>,
    total_uncompressed: &mut u64,
) -> Result<Vec<PendingDocBlock>, String> {
    let arena_str = |off: u32, len: u32| -> &str {
        let s = off as usize;
        let e = s + len as usize;
        std::str::from_utf8(&string_arena[s..e]).unwrap_or("")
    };
    let mut pending_doc_blocks = Vec::with_capacity(docs.len().div_ceil(DOC_BLOCK_SIZE));
    for (chunk_idx, chunk) in docs.chunks(DOC_BLOCK_SIZE).enumerate() {
        let first_doc_id = (chunk_idx * DOC_BLOCK_SIZE) as u32;
        let mut local_mods: Vec<(u32, &str)> = Vec::new();
        let mut mod_to_local: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for d in chunk {
            if (d.flags & !0x3f) != 0 {
                return Err(format!(
                    "Unsupported search doc flags 0x{:02x} for v5 block encoding",
                    d.flags
                ));
            }
            mod_to_local.entry(d.module_idx).or_insert_with(|| {
                let local_idx = local_mods.len() as u32;
                let m = &modules[d.module_idx as usize];
                local_mods.push((d.module_idx, arena_str(m.raw_off, m.raw_len)));
                local_idx
            });
        }
        let first_mod = &modules[chunk[0].module_idx as usize];
        let first_module_raw = arena_str(first_mod.raw_off, first_mod.raw_len).to_owned();
        let first_name = arena_str(chunk[0].name_off, chunk[0].name_len).to_owned();
        let first_node_id = arena_str(chunk[0].node_id_off, chunk[0].node_id_len).to_owned();

        let mut buf = Vec::with_capacity(chunk.len() * 32 + local_mods.len() * 24 + 16);
        write_varint_u32(local_mods.len() as u32, &mut buf);
        let mut prev_mod = "";
        for &(mod_idx, mraw) in &local_mods {
            write_varint_u32(mod_idx, &mut buf);
            let shared = shared_prefix_utf8_bytes(prev_mod, mraw);
            let suffix = &mraw.as_bytes()[shared..];
            write_varint_u32(shared as u32, &mut buf);
            write_varint_u32(suffix.len() as u32, &mut buf);
            buf.extend_from_slice(suffix);
            prev_mod = mraw;
        }

        write_varint_u32(chunk.len() as u32, &mut buf);
        let mut prev_local_mod = u32::MAX;
        let mut prev_file_idx = NONE_IDX;
        let mut prev_node_id = "";
        let mut prev_name = "";
        for d in chunk {
            let local_mod_idx = mod_to_local[&d.module_idx];
            let mod_changed = local_mod_idx != prev_local_mod;
            let file_changed = d.file_idx != prev_file_idx;
            let hdr = (d.flags & 0x3f)
                | if mod_changed { 0x40 } else { 0 }
                | if file_changed { 0x80 } else { 0 };
            buf.push(hdr);
            if mod_changed {
                write_varint_u32(local_mod_idx, &mut buf);
                prev_local_mod = local_mod_idx;
            }
            if file_changed {
                write_varint_u32(d.file_idx.wrapping_add(1), &mut buf);
                prev_file_idx = d.file_idx;
            }
            let nid = arena_str(d.node_id_off, d.node_id_len);
            let nid_shared = shared_prefix_utf8_bytes(prev_node_id, nid);
            let nid_suffix = &nid.as_bytes()[nid_shared..];
            write_varint_u32(nid_shared as u32, &mut buf);
            write_varint_u32(nid_suffix.len() as u32, &mut buf);
            buf.extend_from_slice(nid_suffix);
            prev_node_id = nid;

            let name = arena_str(d.name_off, d.name_len);
            let name_shared = shared_prefix_utf8_bytes(prev_name, name);
            let name_suffix = &name.as_bytes()[name_shared..];
            write_varint_u32(name_shared as u32, &mut buf);
            write_varint_u32(name_suffix.len() as u32, &mut buf);
            buf.extend_from_slice(name_suffix);
            prev_name = name;

            write_varint_u32(d.kind_bits, &mut buf);
            write_varint_u32(d.scope_idx.wrapping_add(1), &mut buf);
        }

        *total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push((buf, COMPACT_ZSTD_LEVEL_V5));
        pending_doc_blocks.push(PendingDocBlock {
            first_doc_id,
            doc_count: chunk.len() as u32,
            first_module_raw,
            first_name,
            first_node_id,
            section_idx,
        });
    }
    Ok(pending_doc_blocks)
}

fn build_doc_block_sections(
    string_arena: &[u8],
    docs: &[BaseDocMeta],
    modules: &[ModuleBucket],
    raw_sections: &mut Vec<(Vec<u8>, i32)>,
    total_uncompressed: &mut u64,
) -> Vec<PendingDocBlock> {
    let arena_str = |off: u32, len: u32| -> &str {
        let s = off as usize;
        let e = s + len as usize;
        std::str::from_utf8(&string_arena[s..e]).unwrap_or("")
    };
    let mut pending_doc_blocks = Vec::with_capacity(docs.len().div_ceil(DOC_BLOCK_SIZE));
    for (chunk_idx, chunk) in docs.chunks(DOC_BLOCK_SIZE).enumerate() {
        let first_doc_id = (chunk_idx * DOC_BLOCK_SIZE) as u32;
        let mut local_arena = Vec::with_capacity(chunk.len() * 64);
        let mut local_docs = Vec::with_capacity(chunk.len());
        let mut mod_spans: Vec<(u32, u32)> = Vec::with_capacity(chunk.len());
        let mut mod_intern: std::collections::HashMap<u32, (u32, u32)> =
            std::collections::HashMap::new();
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
        *total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push((buf, SEARCH_ZSTD_LEVEL));
        pending_doc_blocks.push(PendingDocBlock {
            first_doc_id,
            doc_count: chunk.len() as u32,
            first_module_raw,
            first_name,
            first_node_id,
            section_idx,
        });
    }
    pending_doc_blocks
}

fn build_trigram_block_sections_v5(
    trigram_entries: &[TrigramEntry],
    posting_bytes: &[u8],
    bitset_words: &[u64],
    bitset_word_len: usize,
    raw_sections: &mut Vec<(Vec<u8>, i32)>,
    total_uncompressed: &mut u64,
) -> Vec<PendingTrigramBlock> {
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
        let mut hdr_buf = Vec::with_capacity(slice.len() * 8 + 8);
        write_varint_u32(slice.len() as u32, &mut hdr_buf);
        let mut prev_trigram: Option<u32> = None;
        for te in slice {
            let tg_delta = match prev_trigram {
                Some(prev) => te.trigram - prev,
                None => te.trigram,
            };
            prev_trigram = Some(te.trigram);
            write_varint_u32(tg_delta, &mut hdr_buf);
            let packed_count = (u64::from(te.count) << 1) | u64::from(te.is_bitset != 0);
            write_varint_u64(packed_count, &mut hdr_buf);
            if te.is_bitset != 0 {
                let src_start = te.offset as usize;
                local_bitsets
                    .extend_from_slice(&bitset_words[src_start..src_start + bitset_word_len]);
            } else {
                write_varint_u32(te.byte_len, &mut hdr_buf);
                let src_start = te.offset as usize;
                local_postings
                    .extend_from_slice(&posting_bytes[src_start..src_start + te.byte_len as usize]);
            }
        }
        let mut buf = Vec::with_capacity(
            hdr_buf.len() + 16 + local_postings.len() + local_bitsets.len() * 8,
        );
        buf.extend_from_slice(&hdr_buf);
        write_varint_u32(local_postings.len() as u32, &mut buf);
        buf.extend_from_slice(&local_postings);
        write_varint_u32(local_bitsets.len() as u32, &mut buf);
        for &w in &local_bitsets {
            write_u64_le(&mut buf, w);
        }
        *total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push((buf, SEARCH_ZSTD_LEVEL));
        pending_tg_blocks.push(PendingTrigramBlock {
            first_trigram: slice[0].trigram,
            last_trigram: slice[slice.len() - 1].trigram,
            section_idx,
        });
    };

    for (idx, te) in trigram_entries.iter().enumerate() {
        let est = 8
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
    pending_tg_blocks
}

fn build_trigram_block_sections(
    trigram_entries: &[TrigramEntry],
    posting_bytes: &[u8],
    bitset_words: &[u64],
    bitset_word_len: usize,
    raw_sections: &mut Vec<(Vec<u8>, i32)>,
    total_uncompressed: &mut u64,
) -> Vec<PendingTrigramBlock> {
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
                local_bitsets
                    .extend_from_slice(&bitset_words[src_start..src_start + bitset_word_len]);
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
        *total_uncompressed += buf.len() as u64;
        let section_idx = raw_sections.len();
        raw_sections.push((buf, SEARCH_ZSTD_LEVEL));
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
    pending_tg_blocks
}

type CompressedSection = (Vec<u8>, u32, [u8; 32]);

fn compress_sections_parallel(
    raw_sections: &[(Vec<u8>, i32)],
) -> Result<Vec<CompressedSection>, String> {
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16)
        .min(raw_sections.len().max(1));
    let compress_one = |(raw, level): &(Vec<u8>, i32)| -> Result<CompressedSection, String> {
        let comp = ket_lang::zstd_compress_block(raw, *level)
            .map_err(|e| format!("Compress search segment block: {e}"))?;
        let sha = fast_sha256(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Search segment block exceeds u32 length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };
    if workers <= 1 {
        raw_sections.iter().map(compress_one).collect()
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
                    .map_err(|_| "Search segment compress worker panicked".to_string())??;
                all.extend(part);
            }
            Ok::<_, String>(all)
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn write_common_header_prefix(
    hdr_raw: &mut Vec<u8>,
    base_merkle_root: &str,
    opaque_doc_count: u32,
    module_count: u32,
    file_count: u32,
    scopes: &[String],
    opaque_scope_indices: &[u32],
    secret_scope_indices: &[u32],
    render_error_docs: &[u32],
    body_only_sig_dependents: &BTreeMap<NodeId, Vec<NodeId>>,
) {
    write_str_le(hdr_raw, base_merkle_root);
    write_u32_le(hdr_raw, opaque_doc_count);
    write_u32_le(hdr_raw, module_count);
    write_u32_le(hdr_raw, file_count);
    write_u32_le(hdr_raw, scopes.len() as u32);
    for s in scopes {
        write_str_le(hdr_raw, s);
    }
    write_u32_vec_le(hdr_raw, opaque_scope_indices);
    write_u32_vec_le(hdr_raw, secret_scope_indices);
    write_u32_vec_le(hdr_raw, render_error_docs);
    write_u32_le(hdr_raw, body_only_sig_dependents.len() as u32);
    for (target, deps) in body_only_sig_dependents {
        write_str_le(hdr_raw, target);
        write_u32_le(hdr_raw, deps.len() as u32);
        for dep in deps {
            write_str_le(hdr_raw, dep);
        }
    }
}

fn write_doc_and_trigram_header(
    hdr_raw: &mut Vec<u8>,
    pending_doc_blocks: &[PendingDocBlock],
    pending_tg_blocks: &[PendingTrigramBlock],
    rel_offsets: &[u64],
    comp_sections: &[CompressedSection],
) {
    write_u32_le(hdr_raw, pending_doc_blocks.len() as u32);
    for pb in pending_doc_blocks {
        write_u32_le(hdr_raw, pb.first_doc_id);
        write_u32_le(hdr_raw, pb.doc_count);
        write_str_le(hdr_raw, &pb.first_module_raw);
        write_str_le(hdr_raw, &pb.first_name);
        write_str_le(hdr_raw, &pb.first_node_id);
        write_section_desc(hdr_raw, pb.section_idx, rel_offsets, comp_sections);
    }
    write_u32_le(hdr_raw, pending_tg_blocks.len() as u32);
    for pt in pending_tg_blocks {
        write_u32_le(hdr_raw, pt.first_trigram);
        write_u32_le(hdr_raw, pt.last_trigram);
        write_section_desc(hdr_raw, pt.section_idx, rel_offsets, comp_sections);
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_segment_and_manifest(
    dir: &Path,
    manifest_path: &Path,
    base_merkle_root: &str,
    doc_count: u32,
    format_version: u32,
    seg_magic: [u8; 8],
    ext_tag: &str,
    hdr_zstd_level: i32,
    hdr_raw: &[u8],
    comp_sections: &[CompressedSection],
    rel_cur: u64,
    mut total_uncompressed: u64,
) -> Result<PathBuf, String> {
    let hdr_comp = ket_lang::zstd_compress_block(hdr_raw, hdr_zstd_level)
        .map_err(|e| format!("Compress search {ext_tag} header: {e}"))?;
    let seg_file_len = (SEG_PREAMBLE_LEN + hdr_comp.len()) as u64 + rel_cur;
    total_uncompressed += hdr_raw.len() as u64;

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(&seg_magic);
    preamble_prefix[8..12].copy_from_slice(&format_version.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&SEARCH_FLAG_ZSTD.to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&doc_count.to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(hdr_comp.len() as u32).to_le_bytes());
    preamble_prefix[24..28].copy_from_slice(&(hdr_raw.len() as u32).to_le_bytes());
    preamble_prefix[28..32].copy_from_slice(&0u32.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&seg_file_len.to_le_bytes());

    let mut h = ket_crypto::FastSha256::new();
    h.update(&preamble_prefix);
    h.update(&hdr_comp);
    let hdr_sha256 = h.finalize();

    let seg_filename = format!("seg-{}.{ext_tag}.bin", &hex::encode(hdr_sha256)[..16]);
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
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        {
            let mut w = BufWriter::with_capacity(256 * 1024, tmp.as_file());
            w.write_all(&preamble_prefix).map_err(err)?;
            w.write_all(&hdr_sha256).map_err(err)?;
            w.write_all(&hdr_comp).map_err(err)?;
            for (comp, _, _) in comp_sections {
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
    write_u32_le(&mut manifest, format_version);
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

#[derive(Debug, Clone, Copy)]
struct StreamedSectionMeta {
    rel_offset: u64,
    comp_len: u32,
    uncomp_len: u32,
    sha256: [u8; 32],
}

struct StreamingSectionFile {
    path: PathBuf,
    writer: Option<BufWriter<fs::File>>,
    metas: Vec<StreamedSectionMeta>,
    rel_cur: u64,
    total_uncompressed: u64,
}

impl Drop for StreamingSectionFile {
    fn drop(&mut self) {
        self.writer = None;
        let _ = fs::remove_file(&self.path);
    }
}

impl StreamingSectionFile {
    fn create_in(staging_dir: &Path) -> Result<Self, String> {
        let path = staging_dir.join("search-v5-sections.tmp");
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("Create search staging file {}: {e}", path.display()))?;
        Ok(Self {
            path,
            writer: Some(BufWriter::with_capacity(256 * 1024, file)),
            metas: Vec::new(),
            rel_cur: 0,
            total_uncompressed: 0,
        })
    }

    fn push_raw(&mut self, raw: &[u8], zstd_level: i32) -> Result<usize, String> {
        let comp = ket_lang::zstd_compress_block(raw, zstd_level)
            .map_err(|e| format!("Compress search segment block: {e}"))?;
        let sha256 = fast_sha256(&comp);
        let comp_len = u32::try_from(comp.len())
            .map_err(|_| "Compressed search segment block exceeds u32".to_string())?;
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Uncompressed search segment block exceeds u32".to_string())?;
        let w = self
            .writer
            .as_mut()
            .ok_or_else(|| "Search staging section file already closed".to_string())?;
        w.write_all(&comp)
            .map_err(|e| format!("Write search staging file {}: {e}", self.path.display()))?;
        let idx = self.metas.len();
        self.metas.push(StreamedSectionMeta {
            rel_offset: self.rel_cur,
            comp_len,
            uncomp_len,
            sha256,
        });
        self.rel_cur = self.rel_cur.saturating_add(u64::from(comp_len));
        self.total_uncompressed = self.total_uncompressed.saturating_add(raw.len() as u64);
        Ok(idx)
    }

    fn push_raw_batch(
        &mut self,
        batch: &[(Vec<u8>, i32)],
        max_workers: usize,
    ) -> Result<Vec<usize>, String> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(max_workers.clamp(1, 8))
            .min(batch.len());
        let compress_one = |(raw, level): &(Vec<u8>, i32)| -> Result<(Vec<u8>, u32, u32, [u8; 32]), String> {
            let comp = ket_lang::zstd_compress_block(raw, *level)
                .map_err(|e| format!("Compress search segment block: {e}"))?;
            let sha256 = fast_sha256(&comp);
            let comp_len = u32::try_from(comp.len())
                .map_err(|_| "Compressed search segment block exceeds u32".to_string())?;
            let uncomp_len = u32::try_from(raw.len())
                .map_err(|_| "Uncompressed search segment block exceeds u32".to_string())?;
            Ok((comp, comp_len, uncomp_len, sha256))
        };
        let compressed: Vec<(Vec<u8>, u32, u32, [u8; 32])> = if workers <= 1 {
            batch
                .iter()
                .map(compress_one)
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let chunk_size = batch.len().div_ceil(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for chunk in batch.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk
                            .iter()
                            .map(compress_one)
                            .collect::<Result<Vec<_>, _>>()
                    }));
                }
                let mut all = Vec::with_capacity(batch.len());
                for h in handles {
                    let part = h
                        .join()
                        .map_err(|_| "Search segment compress worker panicked".to_string())??;
                    all.extend(part);
                }
                Ok::<_, String>(all)
            })?
        };
        let w = self
            .writer
            .as_mut()
            .ok_or_else(|| "Search staging section file already closed".to_string())?;
        let mut indices = Vec::with_capacity(compressed.len());
        for (comp, comp_len, uncomp_len, sha256) in compressed {
            w.write_all(&comp)
                .map_err(|e| format!("Write search staging file {}: {e}", self.path.display()))?;
            let idx = self.metas.len();
            self.metas.push(StreamedSectionMeta {
                rel_offset: self.rel_cur,
                comp_len,
                uncomp_len,
                sha256,
            });
            self.rel_cur = self.rel_cur.saturating_add(u64::from(comp_len));
            self.total_uncompressed = self.total_uncompressed.saturating_add(u64::from(uncomp_len));
            indices.push(idx);
        }
        Ok(indices)
    }

    fn write_desc(&self, dst: &mut Vec<u8>, sec_idx: usize) {
        let m = self.metas[sec_idx];
        write_u64_le(dst, m.rel_offset);
        write_u32_le(dst, m.comp_len);
        write_u32_le(dst, m.uncomp_len);
        dst.extend_from_slice(&m.sha256);
    }

    fn flush_sections(&mut self) -> Result<(), String> {
        if let Some(ref mut w) = self.writer {
            w.flush()
                .map_err(|e| format!("Flush search staging file {}: {e}", self.path.display()))?;
        }
        self.writer = None;
        Ok(())
    }
}

/// Sink passed to partitioned trigram producers during streaming v5 search segment construction.
pub(super) struct StreamingTrigramSink<'a> {
    sections: &'a mut StreamingSectionFile,
    pending_tg_blocks: Vec<PendingTrigramBlock>,
    bitset_word_len: usize,
    max_workers: usize,
}

impl std::fmt::Debug for StreamingTrigramSink<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingTrigramSink")
            .field("blocks", &self.pending_tg_blocks.len())
            .finish_non_exhaustive()
    }
}

impl StreamingTrigramSink<'_> {
    /// Append one sorted range partition of trigram entries into compact v5 96 KiB compressed
    /// blocks, compressing bounded waves in parallel and streaming immediately to staging disk.
    pub(super) fn push_sorted_partition(
        &mut self,
        trigram_entries: &[TrigramEntry],
        posting_bytes: &[u8],
        bitset_words: &[u64],
    ) -> Result<(), String> {
        if trigram_entries.is_empty() {
            return Ok(());
        }
        let bitset_word_len = self.bitset_word_len;
        let max_workers = self.max_workers;
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut cur_start = 0usize;
        let mut cur_bytes = 0usize;
        for (idx, te) in trigram_entries.iter().enumerate() {
            let est = 8
                + if te.is_bitset != 0 {
                    bitset_word_len * 8
                } else {
                    te.byte_len as usize
                };
            if idx > cur_start && cur_bytes + est > TRIGRAM_BLOCK_TARGET_BYTES {
                ranges.push((cur_start, idx));
                cur_start = idx;
                cur_bytes = 0;
            }
            cur_bytes += est;
        }
        if cur_start < trigram_entries.len() {
            ranges.push((cur_start, trigram_entries.len()));
        }

        let wave_blocks = 16usize;
        let mut raw_wave: Vec<(Vec<u8>, i32)> = Vec::with_capacity(wave_blocks);
        let mut meta_wave: Vec<(u32, u32)> = Vec::with_capacity(wave_blocks);

        for chunk in ranges.chunks(wave_blocks) {
            raw_wave.clear();
            meta_wave.clear();
            for &(start, end) in chunk {
                let slice = &trigram_entries[start..end];
                let mut local_postings = Vec::new();
                let mut local_bitsets: Vec<u64> = Vec::new();
                let mut hdr_buf = Vec::with_capacity(slice.len() * 8 + 8);
                write_varint_u32(slice.len() as u32, &mut hdr_buf);
                let mut prev_trigram: Option<u32> = None;
                for te in slice {
                    let tg_delta = match prev_trigram {
                        Some(prev) => te.trigram - prev,
                        None => te.trigram,
                    };
                    prev_trigram = Some(te.trigram);
                    write_varint_u32(tg_delta, &mut hdr_buf);
                    let packed_count = (u64::from(te.count) << 1) | u64::from(te.is_bitset != 0);
                    write_varint_u64(packed_count, &mut hdr_buf);
                    if te.is_bitset != 0 {
                        let src_start = te.offset as usize;
                        local_bitsets.extend_from_slice(
                            &bitset_words[src_start..src_start + bitset_word_len],
                        );
                    } else {
                        write_varint_u32(te.byte_len, &mut hdr_buf);
                        let src_start = te.offset as usize;
                        local_postings.extend_from_slice(
                            &posting_bytes[src_start..src_start + te.byte_len as usize],
                        );
                    }
                }
                let mut buf = Vec::with_capacity(
                    hdr_buf.len() + 16 + local_postings.len() + local_bitsets.len() * 8,
                );
                buf.extend_from_slice(&hdr_buf);
                write_varint_u32(local_postings.len() as u32, &mut buf);
                buf.extend_from_slice(&local_postings);
                write_varint_u32(local_bitsets.len() as u32, &mut buf);
                for &w in &local_bitsets {
                    write_u64_le(&mut buf, w);
                }
                raw_wave.push((buf, SEARCH_ZSTD_LEVEL));
                meta_wave.push((slice[0].trigram, slice[slice.len() - 1].trigram));
            }
            let sec_indices = self.sections.push_raw_batch(&raw_wave, max_workers)?;
            for ((first_trigram, last_trigram), section_idx) in
                meta_wave.iter().copied().zip(sec_indices)
            {
                self.pending_tg_blocks.push(PendingTrigramBlock {
                    first_trigram,
                    last_trigram,
                    section_idx,
                });
            }
        }
        Ok(())
    }
}

/// Stream-write a compact v5 search segment (`seg-<hash>.v5.bin` + `index.v1.bin`) using a private
/// temporary section payload file inside `staging_dir` so compressed sections and trigram
/// partitions are never retained simultaneously in RAM.
#[allow(clippy::too_many_arguments)]
pub(super) fn save_v5_segment_streaming<FEmit>(
    manifest_path: &Path,
    staging_dir: &Path,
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
    bitset_word_len: usize,
    max_workers: usize,
    emit_trigrams: FEmit,
) -> Result<PathBuf, String>
where
    FEmit: FnOnce(&mut StreamingTrigramSink<'_>) -> Result<(), String>,
{
    let dir = manifest_path
        .parent()
        .ok_or_else(|| format!("Invalid search index path {}", manifest_path.display()))?;
    ensure_directory(dir)?;
    let cfg = PartitionConfig::default();
    let mut sections = StreamingSectionFile::create_in(staging_dir)?;

    let arena_str = |off: u32, len: u32| -> &str {
        let s = off as usize;
        let e = s + len as usize;
        std::str::from_utf8(&string_arena[s..e]).unwrap_or("")
    };

    let encode_streaming_posting = |dids: &[u32],
                                    overflow_threshold: usize,
                                    scratch_varint: &mut Vec<u8>,
                                    inline_postings: &mut Vec<u8>,
                                    sections: &mut StreamingSectionFile,
                                    overflow_indices: &mut Vec<usize>|
     -> Result<CompactPosting, String> {
        if dids.is_empty() {
            return Ok(CompactPosting::InlineRange { first_doc_id: 0 });
        }
        if is_contiguous_range(dids) {
            return Ok(CompactPosting::InlineRange {
                first_doc_id: dids[0],
            });
        }
        scratch_varint.clear();
        encode_delta_varint(dids, scratch_varint);
        if scratch_varint.len() > overflow_threshold {
            let mut ov_buf = Vec::with_capacity(4 + scratch_varint.len());
            write_u32_le(&mut ov_buf, dids.len() as u32);
            ov_buf.extend_from_slice(scratch_varint);
            let sec_idx = sections.push_raw(&ov_buf, COMPACT_ZSTD_LEVEL_V5)?;
            let overflow_idx = overflow_indices.len() as u32;
            overflow_indices.push(sec_idx);
            Ok(CompactPosting::ExternalOverflow { overflow_idx })
        } else {
            let byte_off = inline_postings.len() as u32;
            let byte_len = scratch_varint.len() as u32;
            inline_postings.extend_from_slice(scratch_varint);
            Ok(CompactPosting::InlineVarint { byte_off, byte_len })
        }
    };

    let mut has_non_canonical_module_slash = false;
    let mut pending_mod_blocks: Vec<PendingModuleBlock> = Vec::new();
    let mut mod_overflow_section_indices: Vec<usize> = Vec::new();
    {
        let mut cur_start = 0usize;
        let mut cur_est_bytes = 0usize;
        let mut scratch_varint = Vec::new();

        let mut flush_mod_range =
            |start: usize, end: usize, sections: &mut StreamingSectionFile| -> Result<(), String> {
                if start >= end {
                    return Ok(());
                }
                let slice = &modules[start..end];
                let mut total_str_bytes = 0usize;
                let mut has_any_acl = false;
                let mut encoded_postings: Vec<CompactPosting> = Vec::with_capacity(slice.len());
                let mut inline_postings: Vec<u8> = Vec::new();

                for m in slice {
                    let slash_s = arena_str(m.slash_off, m.slash_len);
                    let raw_s = arena_str(m.raw_off, m.raw_len);
                    if slash_s.starts_with('/') || slash_s.contains("//") {
                        has_non_canonical_module_slash = true;
                    }
                    total_str_bytes += slash_s.len();
                    if raw_s != slash_s {
                        total_str_bytes += raw_s.len();
                    }
                    has_any_acl |= m.has_module_acl_nodes;
                    let dids = &module_doc_ids
                        [m.doc_ids_off as usize..m.doc_ids_off as usize + m.doc_ids_len as usize];
                    let posting = encode_streaming_posting(
                        dids,
                        cfg.overflow_posting_threshold_bytes,
                        &mut scratch_varint,
                        &mut inline_postings,
                        sections,
                        &mut mod_overflow_section_indices,
                    )?;
                    encoded_postings.push(posting);
                }

                let mut buf = Vec::with_capacity(
                    16 + slice.len() * 24 + total_str_bytes / 2 + inline_postings.len(),
                );
                write_u32_le(&mut buf, slice.len() as u32);
                write_u32_le(&mut buf, total_str_bytes as u32);
                write_u32_le(&mut buf, inline_postings.len() as u32);

                let mut prev_slash = "";
                let mut prev_raw = "";
                for (m, posting) in slice.iter().zip(&encoded_postings) {
                    let slash_s = arena_str(m.slash_off, m.slash_len);
                    let raw_s = arena_str(m.raw_off, m.raw_len);
                    let shared_s = shared_prefix_utf8_bytes(prev_slash, slash_s);
                    let suffix_s = &slash_s.as_bytes()[shared_s..];
                    write_varint_u32(shared_s as u32, &mut buf);
                    write_varint_u32(suffix_s.len() as u32, &mut buf);
                    buf.extend_from_slice(suffix_s);

                    if raw_s == slash_s {
                        buf.push(MOD_RAW_SAME_AS_SLASH);
                    } else if !raw_s.contains('/') && slash_s.replace('/', "__") == raw_s {
                        buf.push(MOD_RAW_DUNDER_FROM_SLASH);
                    } else {
                        buf.push(MOD_RAW_EXPLICIT);
                        let shared_r = shared_prefix_utf8_bytes(prev_raw, raw_s);
                        let suffix_r = &raw_s.as_bytes()[shared_r..];
                        write_varint_u32(shared_r as u32, &mut buf);
                        write_varint_u32(suffix_r.len() as u32, &mut buf);
                        buf.extend_from_slice(suffix_r);
                    }
                    prev_slash = slash_s;
                    prev_raw = raw_s;

                    let acl_bit = if m.has_module_acl_nodes { 0x04 } else { 0 };
                    match *posting {
                        CompactPosting::InlineRange { first_doc_id } => {
                            buf.push(POSTING_INLINE_RANGE | acl_bit);
                            write_varint_u32(m.doc_ids_len, &mut buf);
                            write_varint_u32(first_doc_id, &mut buf);
                        }
                        CompactPosting::InlineVarint { byte_off, byte_len } => {
                            buf.push(POSTING_INLINE_VARINT | acl_bit);
                            write_varint_u32(m.doc_ids_len, &mut buf);
                            write_varint_u32(byte_off, &mut buf);
                            write_varint_u32(byte_len, &mut buf);
                        }
                        CompactPosting::ExternalOverflow { overflow_idx } => {
                            buf.push(POSTING_EXTERNAL_VARINT | acl_bit);
                            write_varint_u32(m.doc_ids_len, &mut buf);
                            write_varint_u32(overflow_idx, &mut buf);
                        }
                    }
                }
                buf.extend_from_slice(&inline_postings);

                let first_slash = arena_str(slice[0].slash_off, slice[0].slash_len).to_owned();
                let last_slash = arena_str(
                    slice[slice.len() - 1].slash_off,
                    slice[slice.len() - 1].slash_len,
                )
                .to_owned();
                let section_idx = sections.push_raw(&buf, COMPACT_ZSTD_LEVEL_V5)?;
                pending_mod_blocks.push(PendingModuleBlock {
                    first_module_idx: start as u32,
                    module_count: slice.len() as u32,
                    first_slash,
                    last_slash,
                    has_any_acl_nodes: has_any_acl,
                    section_idx,
                });
                Ok(())
            };

        for (idx, m) in modules.iter().enumerate() {
            let dids = &module_doc_ids
                [m.doc_ids_off as usize..m.doc_ids_off as usize + m.doc_ids_len as usize];
            let est_post = if is_contiguous_range(dids) {
                0
            } else {
                (dids.len() * 2).min(cfg.overflow_posting_threshold_bytes)
            };
            let est = 32 + m.slash_len as usize + m.raw_len as usize + est_post;
            if idx > cur_start
                && (idx - cur_start >= cfg.block_max_entries
                    || cur_est_bytes + est > cfg.block_target_bytes)
            {
                flush_mod_range(cur_start, idx, &mut sections)?;
                cur_start = idx;
                cur_est_bytes = 0;
            }
            cur_est_bytes += est;
        }
        flush_mod_range(cur_start, modules.len(), &mut sections)?;
    }

    let mut has_non_canonical_file_slash = false;
    let mut pending_file_blocks: Vec<PendingFileBlock> = Vec::new();
    let mut file_overflow_section_indices: Vec<usize> = Vec::new();
    {
        let mut cur_start = 0usize;
        let mut cur_est_bytes = 0usize;
        let mut scratch_varint = Vec::new();

        let mut flush_file_range =
            |start: usize, end: usize, sections: &mut StreamingSectionFile| -> Result<(), String> {
                if start >= end {
                    return Ok(());
                }
                let slice = &files[start..end];
                let mut total_path_bytes = 0usize;
                let mut encoded_postings: Vec<CompactPosting> = Vec::with_capacity(slice.len());
                let mut inline_postings: Vec<u8> = Vec::new();

                for f in slice {
                    let path_s = arena_str(f.path_off, f.path_len);
                    if path_s.starts_with('/') || path_s.contains("//") {
                        has_non_canonical_file_slash = true;
                    }
                    total_path_bytes += path_s.len();
                    let dids = &file_doc_ids
                        [f.doc_ids_off as usize..f.doc_ids_off as usize + f.doc_ids_len as usize];
                    let posting = encode_streaming_posting(
                        dids,
                        cfg.overflow_posting_threshold_bytes,
                        &mut scratch_varint,
                        &mut inline_postings,
                        sections,
                        &mut file_overflow_section_indices,
                    )?;
                    encoded_postings.push(posting);
                }

                let mut buf = Vec::with_capacity(
                    16 + slice.len() * 20 + total_path_bytes / 2 + inline_postings.len(),
                );
                write_u32_le(&mut buf, slice.len() as u32);
                write_u32_le(&mut buf, total_path_bytes as u32);
                write_u32_le(&mut buf, inline_postings.len() as u32);

                let mut prev_path = "";
                for (f, posting) in slice.iter().zip(&encoded_postings) {
                    let path_s = arena_str(f.path_off, f.path_len);
                    let shared = shared_prefix_utf8_bytes(prev_path, path_s);
                    let suffix = &path_s.as_bytes()[shared..];
                    write_varint_u32(shared as u32, &mut buf);
                    write_varint_u32(suffix.len() as u32, &mut buf);
                    buf.extend_from_slice(suffix);
                    prev_path = path_s;

                    write_varint_u32(f.doc_ids_len, &mut buf);
                    match *posting {
                        CompactPosting::InlineRange { first_doc_id } => {
                            buf.push(POSTING_INLINE_RANGE);
                            write_varint_u32(first_doc_id, &mut buf);
                        }
                        CompactPosting::InlineVarint { byte_off, byte_len } => {
                            buf.push(POSTING_INLINE_VARINT);
                            write_varint_u32(byte_off, &mut buf);
                            write_varint_u32(byte_len, &mut buf);
                        }
                        CompactPosting::ExternalOverflow { overflow_idx } => {
                            buf.push(POSTING_EXTERNAL_VARINT);
                            write_varint_u32(overflow_idx, &mut buf);
                        }
                    }
                }
                buf.extend_from_slice(&inline_postings);

                let first_path = arena_str(slice[0].path_off, slice[0].path_len).to_owned();
                let last_path = arena_str(
                    slice[slice.len() - 1].path_off,
                    slice[slice.len() - 1].path_len,
                )
                .to_owned();
                let section_idx = sections.push_raw(&buf, COMPACT_ZSTD_LEVEL_V5)?;
                pending_file_blocks.push(PendingFileBlock {
                    first_file_idx: start as u32,
                    file_count: slice.len() as u32,
                    first_path,
                    last_path,
                    section_idx,
                });
                Ok(())
            };

        for (idx, f) in files.iter().enumerate() {
            let dids = &file_doc_ids
                [f.doc_ids_off as usize..f.doc_ids_off as usize + f.doc_ids_len as usize];
            let est_post = if is_contiguous_range(dids) {
                0
            } else {
                (dids.len() * 2).min(cfg.overflow_posting_threshold_bytes)
            };
            let est = 24 + f.path_len as usize + est_post;
            if idx > cur_start
                && (idx - cur_start >= cfg.block_max_entries
                    || cur_est_bytes + est > cfg.block_target_bytes)
            {
                flush_file_range(cur_start, idx, &mut sections)?;
                cur_start = idx;
                cur_est_bytes = 0;
            }
            cur_est_bytes += est;
        }
        flush_file_range(cur_start, files.len(), &mut sections)?;
    }

    let mut pending_doc_blocks = Vec::with_capacity(docs.len().div_ceil(DOC_BLOCK_SIZE));
    let doc_wave_blocks = 16usize;
    let mut doc_raw_wave: Vec<(Vec<u8>, i32)> = Vec::with_capacity(doc_wave_blocks);
    let mut doc_meta_wave: Vec<(u32, u32, String, String, String)> =
        Vec::with_capacity(doc_wave_blocks);
    for (chunk_idx, chunk) in docs.chunks(DOC_BLOCK_SIZE).enumerate() {
        let first_doc_id = (chunk_idx * DOC_BLOCK_SIZE) as u32;
        let mut local_mods: Vec<(u32, &str)> = Vec::new();
        let mut mod_to_local: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for d in chunk {
            if (d.flags & !0x3f) != 0 {
                return Err(format!(
                    "Unsupported search doc flags 0x{:02x} for v5 block encoding",
                    d.flags
                ));
            }
            mod_to_local.entry(d.module_idx).or_insert_with(|| {
                let local_idx = local_mods.len() as u32;
                let m = &modules[d.module_idx as usize];
                local_mods.push((d.module_idx, arena_str(m.raw_off, m.raw_len)));
                local_idx
            });
        }
        let first_mod = &modules[chunk[0].module_idx as usize];
        let first_module_raw = arena_str(first_mod.raw_off, first_mod.raw_len).to_owned();
        let first_name = arena_str(chunk[0].name_off, chunk[0].name_len).to_owned();
        let first_node_id = arena_str(chunk[0].node_id_off, chunk[0].node_id_len).to_owned();

        let mut buf = Vec::with_capacity(chunk.len() * 32 + local_mods.len() * 24 + 16);
        write_varint_u32(local_mods.len() as u32, &mut buf);
        let mut prev_mod = "";
        for &(mod_idx, mraw) in &local_mods {
            write_varint_u32(mod_idx, &mut buf);
            let shared = shared_prefix_utf8_bytes(prev_mod, mraw);
            let suffix = &mraw.as_bytes()[shared..];
            write_varint_u32(shared as u32, &mut buf);
            write_varint_u32(suffix.len() as u32, &mut buf);
            buf.extend_from_slice(suffix);
            prev_mod = mraw;
        }

        write_varint_u32(chunk.len() as u32, &mut buf);
        let mut prev_local_mod = u32::MAX;
        let mut prev_file_idx = NONE_IDX;
        let mut prev_node_id = "";
        let mut prev_name = "";
        for d in chunk {
            let local_mod_idx = mod_to_local[&d.module_idx];
            let mod_changed = local_mod_idx != prev_local_mod;
            let file_changed = d.file_idx != prev_file_idx;
            let hdr = (d.flags & 0x3f)
                | if mod_changed { 0x40 } else { 0 }
                | if file_changed { 0x80 } else { 0 };
            buf.push(hdr);
            if mod_changed {
                write_varint_u32(local_mod_idx, &mut buf);
                prev_local_mod = local_mod_idx;
            }
            if file_changed {
                write_varint_u32(d.file_idx.wrapping_add(1), &mut buf);
                prev_file_idx = d.file_idx;
            }
            let nid = arena_str(d.node_id_off, d.node_id_len);
            let nid_shared = shared_prefix_utf8_bytes(prev_node_id, nid);
            let nid_suffix = &nid.as_bytes()[nid_shared..];
            write_varint_u32(nid_shared as u32, &mut buf);
            write_varint_u32(nid_suffix.len() as u32, &mut buf);
            buf.extend_from_slice(nid_suffix);
            prev_node_id = nid;

            let name = arena_str(d.name_off, d.name_len);
            let name_shared = shared_prefix_utf8_bytes(prev_name, name);
            let name_suffix = &name.as_bytes()[name_shared..];
            write_varint_u32(name_shared as u32, &mut buf);
            write_varint_u32(name_suffix.len() as u32, &mut buf);
            buf.extend_from_slice(name_suffix);
            prev_name = name;

            write_varint_u32(d.kind_bits, &mut buf);
            write_varint_u32(d.scope_idx.wrapping_add(1), &mut buf);
        }

        doc_raw_wave.push((buf, COMPACT_ZSTD_LEVEL_V5));
        doc_meta_wave.push((
            first_doc_id,
            chunk.len() as u32,
            first_module_raw,
            first_name,
            first_node_id,
        ));
        if doc_raw_wave.len() >= doc_wave_blocks {
            let sec_indices = sections.push_raw_batch(&doc_raw_wave, max_workers)?;
            for (
                (first_doc_id, doc_count, first_module_raw, first_name, first_node_id),
                section_idx,
            ) in std::mem::take(&mut doc_meta_wave).into_iter().zip(sec_indices)
            {
                pending_doc_blocks.push(PendingDocBlock {
                    first_doc_id,
                    doc_count,
                    first_module_raw,
                    first_name,
                    first_node_id,
                    section_idx,
                });
            }
            doc_raw_wave.clear();
        }
    }
    if !doc_raw_wave.is_empty() {
        let sec_indices = sections.push_raw_batch(&doc_raw_wave, max_workers)?;
        for (
            (first_doc_id, doc_count, first_module_raw, first_name, first_node_id),
            section_idx,
        ) in doc_meta_wave.into_iter().zip(sec_indices)
        {
            pending_doc_blocks.push(PendingDocBlock {
                first_doc_id,
                doc_count,
                first_module_raw,
                first_name,
                first_node_id,
                section_idx,
            });
        }
        doc_raw_wave.clear();
    }

    let pending_tg_blocks = {
        let mut sink = StreamingTrigramSink {
            sections: &mut sections,
            pending_tg_blocks: Vec::new(),
            bitset_word_len,
            max_workers,
        };
        emit_trigrams(&mut sink)?;
        sink.pending_tg_blocks
    };
    sections.flush_sections()?;

    let mut hdr_raw = Vec::with_capacity(64 * 1024);
    write_common_header_prefix(
        &mut hdr_raw,
        base_merkle_root,
        opaque_doc_count,
        modules.len() as u32,
        files.len() as u32,
        scopes,
        opaque_scope_indices,
        secret_scope_indices,
        render_error_docs,
        body_only_sig_dependents,
    );

    let mut bucket_flags = 0u8;
    if has_non_canonical_module_slash {
        bucket_flags |= BUCKET_HEADER_FLAG_NON_CANONICAL_MOD_SLASH;
    }
    if has_non_canonical_file_slash {
        bucket_flags |= BUCKET_HEADER_FLAG_NON_CANONICAL_FILE_SLASH;
    }
    hdr_raw.push(bucket_flags);

    write_u32_le(&mut hdr_raw, pending_mod_blocks.len() as u32);
    for pm in &pending_mod_blocks {
        write_u32_le(&mut hdr_raw, pm.first_module_idx);
        write_u32_le(&mut hdr_raw, pm.module_count);
        write_str_le(&mut hdr_raw, &pm.first_slash);
        write_str_le(&mut hdr_raw, &pm.last_slash);
        hdr_raw.push(u8::from(pm.has_any_acl_nodes));
        sections.write_desc(&mut hdr_raw, pm.section_idx);
    }
    write_u32_le(&mut hdr_raw, mod_overflow_section_indices.len() as u32);
    for &sec_idx in &mod_overflow_section_indices {
        sections.write_desc(&mut hdr_raw, sec_idx);
    }

    write_u32_le(&mut hdr_raw, pending_file_blocks.len() as u32);
    for pf in &pending_file_blocks {
        write_u32_le(&mut hdr_raw, pf.first_file_idx);
        write_u32_le(&mut hdr_raw, pf.file_count);
        write_str_le(&mut hdr_raw, &pf.first_path);
        write_str_le(&mut hdr_raw, &pf.last_path);
        sections.write_desc(&mut hdr_raw, pf.section_idx);
    }
    write_u32_le(&mut hdr_raw, file_overflow_section_indices.len() as u32);
    for &sec_idx in &file_overflow_section_indices {
        sections.write_desc(&mut hdr_raw, sec_idx);
    }

    write_u32_le(&mut hdr_raw, pending_doc_blocks.len() as u32);
    for pb in &pending_doc_blocks {
        write_u32_le(&mut hdr_raw, pb.first_doc_id);
        write_u32_le(&mut hdr_raw, pb.doc_count);
        write_str_le(&mut hdr_raw, &pb.first_module_raw);
        write_str_le(&mut hdr_raw, &pb.first_name);
        write_str_le(&mut hdr_raw, &pb.first_node_id);
        sections.write_desc(&mut hdr_raw, pb.section_idx);
    }
    write_u32_le(&mut hdr_raw, pending_tg_blocks.len() as u32);
    for pt in &pending_tg_blocks {
        write_u32_le(&mut hdr_raw, pt.first_trigram);
        write_u32_le(&mut hdr_raw, pt.last_trigram);
        sections.write_desc(&mut hdr_raw, pt.section_idx);
    }

    let hdr_comp = ket_lang::zstd_compress_block(&hdr_raw, COMPACT_ZSTD_LEVEL_V5)
        .map_err(|e| format!("Compress search v5 header: {e}"))?;
    let seg_file_len = (SEG_PREAMBLE_LEN + hdr_comp.len()) as u64 + sections.rel_cur;
    let total_uncompressed = sections.total_uncompressed + hdr_raw.len() as u64;

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(SEG_MAGIC_V5);
    preamble_prefix[8..12].copy_from_slice(&BASE_FORMAT_VERSION_V5.to_le_bytes());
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

    let seg_filename = format!("seg-{}.v5.bin", &hex::encode(hdr_sha256)[..16]);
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
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        {
            let mut w = BufWriter::with_capacity(256 * 1024, tmp.as_file());
            w.write_all(&preamble_prefix).map_err(err)?;
            w.write_all(&hdr_sha256).map_err(err)?;
            w.write_all(&hdr_comp).map_err(err)?;
            let mut src = fs::File::open(&sections.path).map_err(err)?;
            io::copy(&mut src, &mut w).map_err(err)?;
            w.flush().map_err(err)?;
        }
        drop(sections);
        tmp.as_file().sync_all().map_err(err)?;
        tmp.persist(&seg_path)
            .map_err(|e| format!("Persist search segment {}: {}", seg_path.display(), e.error))?;
    }

    let mut manifest = Vec::with_capacity(256);
    manifest.extend_from_slice(INDEX_MAGIC);
    write_u32_le(&mut manifest, BASE_FORMAT_VERSION_V5);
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

pub(super) fn is_search_segment_filename(name: &str) -> bool {
    name.starts_with("seg-")
        && (name.ends_with(".v3.bin") || name.ends_with(".v4.bin") || name.ends_with(".v5.bin"))
}

fn prune_stale_search_segments(dir: &Path, active_name: &str) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_search_segment_filename(&name_str) && name_str != active_name {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn is_safe_segment_filename(name: &str, version: u32) -> bool {
    let expected_suffix = match version {
        BASE_FORMAT_VERSION_V5 => ".v5.bin",
        BASE_FORMAT_VERSION_V4 => ".v4.bin",
        _ => ".v3.bin",
    };
    name.starts_with("seg-")
        && name.ends_with(expected_suffix)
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

fn is_contiguous_range(dids: &[u32]) -> bool {
    if dids.len() <= 1 {
        return true;
    }
    let first = dids[0];
    let Some(expected_last) = first.checked_add((dids.len() - 1) as u32) else {
        return false;
    };
    if *dids.last().unwrap() != expected_last {
        return false;
    }
    dids.windows(2).all(|w| w[1] == w[0] + 1)
}

fn shared_prefix_utf8_bytes(a: &str, b: &str) -> usize {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().min(bb.len());
    let mut n = 0usize;
    while n < max_len && ab[n] == bb[n] {
        n += 1;
    }
    while n > 0 && !a.is_char_boundary(n) {
        n -= 1;
    }
    n
}

fn write_varint_u32(mut v: u32, dst: &mut Vec<u8>) {
    while v >= 0x80 {
        dst.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

fn write_varint_u64(mut v: u64, dst: &mut Vec<u8>) {
    while v >= 0x80 {
        dst.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

fn encode_delta_varint(dids: &[u32], dst: &mut Vec<u8>) {
    if dids.is_empty() {
        return;
    }
    write_varint_u32(dids[0], dst);
    let mut prev = dids[0];
    for &d in &dids[1..] {
        write_varint_u32(d - prev, dst);
        prev = d;
    }
}

fn decode_delta_varint_into(bytes: &[u8], count: u32, out: &mut Vec<u32>) {
    if count == 0 {
        return;
    }
    let mut r = ByteReader::new(bytes);
    let Ok(mut doc) = r.read_varint_u32() else {
        return;
    };
    out.push(doc);
    for _ in 1..count {
        let Ok(delta) = r.read_varint_u32() else {
            break;
        };
        doc = doc.saturating_add(delta);
        out.push(doc);
    }
}

fn validate_delta_varint_postings(
    bytes: &[u8],
    count: u32,
    doc_count: usize,
) -> Result<(), String> {
    if count == 0 {
        return if bytes.is_empty() {
            Ok(())
        } else {
            Err("Non-empty inline varint posting for zero count".into())
        };
    }
    let mut r = ByteReader::new(bytes);
    let mut doc = r.read_varint_u32()?;
    if (doc as usize) >= doc_count {
        return Err("Inline varint doc_id out of bounds".into());
    }
    for _ in 1..count {
        let delta = r.read_varint_u32()?;
        if delta == 0 {
            return Err("Non-ascending inline varint doc_id".into());
        }
        doc = doc
            .checked_add(delta)
            .ok_or_else(|| "Inline varint doc_id overflow".to_string())?;
        if (doc as usize) >= doc_count {
            return Err("Inline varint doc_id out of bounds".into());
        }
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in inline varint posting".into());
    }
    Ok(())
}

fn parse_file_block(
    raw: &[u8],
    first_file_idx: u32,
    expected_count: usize,
    expected_first_path: &str,
    expected_last_path: &str,
    doc_count: usize,
    file_overflow_count: usize,
) -> Result<DecodedFileBlock, String> {
    let mut r = ByteReader::new(raw);
    let entry_count = r.read_u32()? as usize;
    if entry_count != expected_count || entry_count == 0 {
        return Err("Search file block entry count mismatch".into());
    }
    let total_path_bytes = r.read_u32()? as usize;
    let inline_posting_len = r.read_u32()? as usize;
    if total_path_bytes > MAX_SEG_BLOCK_UNCOMP_BYTES || inline_posting_len > raw.len() {
        return Err("Search file block arena size out of bounds".into());
    }

    let mut string_arena: Vec<u8> = Vec::with_capacity(total_path_bytes);
    let mut entries: Vec<FileBlockEntry> = Vec::with_capacity(entry_count);
    let mut prev_span: Option<(usize, usize)> = None;

    for _ in 0..entry_count {
        let shared_len = r.read_varint_u32()? as usize;
        let suffix_len = r.read_varint_u32()? as usize;
        let suffix = r.read_slice(suffix_len)?;
        let path_start = string_arena.len();
        if let Some((ps, pe)) = prev_span {
            let prev_len = pe - ps;
            if shared_len > prev_len {
                return Err("File block front-coding shared prefix out of bounds".into());
            }
            string_arena.reserve(shared_len + suffix_len);
            let prefix_end = ps + shared_len;
            string_arena.extend_from_within(ps..prefix_end);
        } else if shared_len != 0 {
            return Err("File block first entry has non-zero shared prefix".into());
        }
        string_arena.extend_from_slice(suffix);
        let path_end = string_arena.len();
        let cur_str = std::str::from_utf8(&string_arena[path_start..path_end])
            .map_err(|_| "Invalid UTF-8 in search file block".to_string())?;
        if let Some((ps, pe)) = prev_span {
            let prev_str = std::str::from_utf8(&string_arena[ps..pe])
                .map_err(|_| "Invalid UTF-8 in search file block".to_string())?;
            if prev_str >= cur_str {
                return Err("File block paths not strictly sorted".into());
            }
        }
        prev_span = Some((path_start, path_end));

        let entry_doc_count = r.read_varint_u32()?;
        let kind = r.read_u8()?;
        let posting = match kind {
            POSTING_INLINE_RANGE => {
                let first_doc_id = r.read_varint_u32()?;
                let end_doc = (first_doc_id as usize)
                    .checked_add(entry_doc_count as usize)
                    .ok_or_else(|| "File range posting overflow".to_string())?;
                if end_doc > doc_count {
                    return Err("File range posting out of bounds".into());
                }
                CompactPosting::InlineRange { first_doc_id }
            }
            POSTING_INLINE_VARINT => {
                let byte_off = r.read_varint_u32()?;
                let byte_len = r.read_varint_u32()?;
                let end = (byte_off as usize)
                    .checked_add(byte_len as usize)
                    .ok_or_else(|| "File inline posting offset overflow".to_string())?;
                if end > inline_posting_len {
                    return Err("File inline posting out of bounds".into());
                }
                CompactPosting::InlineVarint { byte_off, byte_len }
            }
            POSTING_EXTERNAL_VARINT => {
                let overflow_idx = r.read_varint_u32()?;
                if entry_doc_count == 0 || (overflow_idx as usize) >= file_overflow_count {
                    return Err("File overflow posting index out of bounds".into());
                }
                CompactPosting::ExternalOverflow { overflow_idx }
            }
            other => return Err(format!("Unknown file posting kind {other}")),
        };

        entries.push(FileBlockEntry {
            path_off: path_start as u32,
            path_len: (path_end - path_start) as u32,
            doc_count: entry_doc_count,
            posting,
        });
    }

    let inline_posting_bytes = r.read_slice(inline_posting_len)?.to_vec();
    if r.remaining() != 0 {
        return Err("Trailing bytes in search file block".into());
    }

    for entry in &entries {
        if let CompactPosting::InlineVarint { byte_off, byte_len } = entry.posting {
            let start = byte_off as usize;
            validate_delta_varint_postings(
                &inline_posting_bytes[start..start + byte_len as usize],
                entry.doc_count,
                doc_count,
            )?;
        }
    }

    let block = DecodedFileBlock {
        first_file_idx,
        string_arena,
        entries,
        inline_posting_bytes,
    };
    if block.path(&block.entries[0]) != expected_first_path
        || block.path(&block.entries[block.entries.len() - 1]) != expected_last_path
    {
        return Err("Search file block boundary mismatch with directory".into());
    }
    Ok(block)
}

fn parse_module_block(
    raw: &[u8],
    first_module_idx: u32,
    expected_count: usize,
    expected_first_slash: &str,
    expected_last_slash: &str,
    doc_count: usize,
    module_overflow_count: usize,
) -> Result<DecodedModuleBlock, String> {
    let mut r = ByteReader::new(raw);
    let entry_count = r.read_u32()? as usize;
    if entry_count != expected_count || entry_count == 0 {
        return Err("Search module block entry count mismatch".into());
    }
    let total_str_bytes = r.read_u32()? as usize;
    let inline_posting_len = r.read_u32()? as usize;
    if total_str_bytes > MAX_SEG_BLOCK_UNCOMP_BYTES || inline_posting_len > raw.len() {
        return Err("Search module block arena size out of bounds".into());
    }

    let mut string_arena: Vec<u8> = Vec::with_capacity(total_str_bytes);
    let mut entries: Vec<ModuleBlockEntry> = Vec::with_capacity(entry_count);
    let mut prev_slash_span: Option<(usize, usize)> = None;
    let mut prev_raw_span: Option<(usize, usize)> = None;

    for _ in 0..entry_count {
        let shared_s = r.read_varint_u32()? as usize;
        let suffix_s_len = r.read_varint_u32()? as usize;
        let suffix_s = r.read_slice(suffix_s_len)?;
        let slash_start = string_arena.len();
        if let Some((ps, pe)) = prev_slash_span {
            if shared_s > pe - ps {
                return Err("Module block slash prefix out of bounds".into());
            }
            string_arena.reserve(shared_s + suffix_s_len);
            string_arena.extend_from_within(ps..ps + shared_s);
        } else if shared_s != 0 {
            return Err("Module block first entry has non-zero slash prefix".into());
        }
        string_arena.extend_from_slice(suffix_s);
        let slash_end = string_arena.len();
        let _ = std::str::from_utf8(&string_arena[slash_start..slash_end])
            .map_err(|_| "Invalid UTF-8 in search module slash".to_string())?;

        let raw_tag = r.read_u8()?;
        let (raw_start, raw_end) = match raw_tag {
            MOD_RAW_SAME_AS_SLASH => (slash_start, slash_end),
            MOD_RAW_DUNDER_FROM_SLASH => {
                let raw_start = string_arena.len();
                let slash_copy = std::str::from_utf8(&string_arena[slash_start..slash_end])
                    .map_err(|_| "Invalid UTF-8 in module slash".to_string())?
                    .replace('/', "__");
                string_arena.extend_from_slice(slash_copy.as_bytes());
                (raw_start, string_arena.len())
            }
            MOD_RAW_EXPLICIT => {
                let raw_shared = r.read_varint_u32()? as usize;
                let raw_suffix_len = r.read_varint_u32()? as usize;
                let raw_suffix = r.read_slice(raw_suffix_len)?;
                let raw_start = string_arena.len();
                if let Some((ps, pe)) = prev_raw_span {
                    if raw_shared > pe - ps {
                        return Err("Module block raw prefix out of bounds".into());
                    }
                    string_arena.reserve(raw_shared + raw_suffix_len);
                    string_arena.extend_from_within(ps..ps + raw_shared);
                } else if raw_shared != 0 {
                    return Err("Module block first entry has non-zero raw prefix".into());
                }
                string_arena.extend_from_slice(raw_suffix);
                let raw_end = string_arena.len();
                let _ = std::str::from_utf8(&string_arena[raw_start..raw_end])
                    .map_err(|_| "Invalid UTF-8 in search module raw".to_string())?;
                (raw_start, raw_end)
            }
            other => return Err(format!("Unknown module raw encoding tag {other}")),
        };

        if let (Some((ps, pe)), Some((prs, pre))) = (prev_slash_span, prev_raw_span) {
            let prev_s = std::str::from_utf8(&string_arena[ps..pe]).unwrap();
            let prev_r = std::str::from_utf8(&string_arena[prs..pre]).unwrap();
            let cur_s = std::str::from_utf8(&string_arena[slash_start..slash_end]).unwrap();
            let cur_r = std::str::from_utf8(&string_arena[raw_start..raw_end]).unwrap();
            if (prev_s, prev_r) >= (cur_s, cur_r) {
                return Err("Module block entries not strictly sorted".into());
            }
        }
        prev_slash_span = Some((slash_start, slash_end));
        prev_raw_span = Some((raw_start, raw_end));

        let flags_and_kind = r.read_u8()?;
        if (flags_and_kind & !0x07) != 0 {
            return Err("Invalid module block flags".into());
        }
        let kind = flags_and_kind & 0x03;
        let has_module_acl_nodes = (flags_and_kind & 0x04) != 0;
        let entry_doc_count = r.read_varint_u32()?;
        let posting = match kind {
            POSTING_INLINE_RANGE => {
                let first_doc_id = r.read_varint_u32()?;
                let end_doc = (first_doc_id as usize)
                    .checked_add(entry_doc_count as usize)
                    .ok_or_else(|| "Module range posting overflow".to_string())?;
                if end_doc > doc_count {
                    return Err("Module range posting out of bounds".into());
                }
                CompactPosting::InlineRange { first_doc_id }
            }
            POSTING_INLINE_VARINT => {
                let byte_off = r.read_varint_u32()?;
                let byte_len = r.read_varint_u32()?;
                let end = (byte_off as usize)
                    .checked_add(byte_len as usize)
                    .ok_or_else(|| "Module inline posting offset overflow".to_string())?;
                if end > inline_posting_len {
                    return Err("Module inline posting out of bounds".into());
                }
                CompactPosting::InlineVarint { byte_off, byte_len }
            }
            POSTING_EXTERNAL_VARINT => {
                let overflow_idx = r.read_varint_u32()?;
                if entry_doc_count == 0 || (overflow_idx as usize) >= module_overflow_count {
                    return Err("Module overflow posting index out of bounds".into());
                }
                CompactPosting::ExternalOverflow { overflow_idx }
            }
            other => return Err(format!("Unknown module posting kind {other}")),
        };

        entries.push(ModuleBlockEntry {
            slash_off: slash_start as u32,
            slash_len: (slash_end - slash_start) as u32,
            raw_off: raw_start as u32,
            raw_len: (raw_end - raw_start) as u32,
            doc_count: entry_doc_count,
            has_module_acl_nodes,
            posting,
        });
    }

    let inline_posting_bytes = r.read_slice(inline_posting_len)?.to_vec();
    if r.remaining() != 0 {
        return Err("Trailing bytes in search module block".into());
    }

    for entry in &entries {
        if let CompactPosting::InlineVarint { byte_off, byte_len } = entry.posting {
            let start = byte_off as usize;
            validate_delta_varint_postings(
                &inline_posting_bytes[start..start + byte_len as usize],
                entry.doc_count,
                doc_count,
            )?;
        }
    }

    let block = DecodedModuleBlock {
        first_module_idx,
        string_arena,
        entries,
        inline_posting_bytes,
    };
    if block.slash(&block.entries[0]) != expected_first_slash
        || block.slash(&block.entries[block.entries.len() - 1]) != expected_last_slash
    {
        return Err("Search module block boundary mismatch with directory".into());
    }
    Ok(block)
}

fn parse_overflow_posting_section(
    raw: &[u8],
    doc_count: usize,
) -> Result<DecodedOverflowPosting, String> {
    let mut r = ByteReader::new(raw);
    let count = r.read_u32()? as usize;
    if count == 0 || count > doc_count {
        return Err("Overflow posting count out of bounds".into());
    }
    let mut doc_ids = Vec::with_capacity(count.min(r.remaining()));
    let mut doc = r.read_varint_u32()?;
    if (doc as usize) >= doc_count {
        return Err("Overflow posting doc_id out of bounds".into());
    }
    doc_ids.push(doc);
    for _ in 1..count {
        let delta = r.read_varint_u32()?;
        if delta == 0 {
            return Err("Overflow posting doc_ids not strictly ascending".into());
        }
        doc = doc
            .checked_add(delta)
            .ok_or_else(|| "Overflow posting doc_id overflow".to_string())?;
        if (doc as usize) >= doc_count {
            return Err("Overflow posting doc_id out of bounds".into());
        }
        doc_ids.push(doc);
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in overflow posting section".into());
    }
    Ok(DecodedOverflowPosting { doc_ids })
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

fn parse_doc_block_v5(
    raw: &[u8],
    first_doc_id: u32,
    expected_count: usize,
    module_count: usize,
    file_count: usize,
    scope_count: usize,
) -> Result<DecodedDocBlock, String> {
    let mut r = ByteReader::new(raw);
    let local_mod_count = r.read_varint_u32()? as usize;
    if expected_count > 0 && local_mod_count == 0 {
        return Err("Search v5 doc block has zero local modules".into());
    }
    if local_mod_count > expected_count.max(1) {
        return Err("Search v5 doc block local module count exceeds doc count".into());
    }
    let mut string_arena: Vec<u8> = Vec::with_capacity(raw.len().min(MAX_SEG_BLOCK_UNCOMP_BYTES));
    let mut local_mods: Vec<(u32, u32, u32)> = Vec::with_capacity(local_mod_count);
    let mut prev_mod_span: Option<(usize, usize)> = None;
    for _ in 0..local_mod_count {
        let mod_idx = r.read_varint_u32()?;
        if (mod_idx as usize) >= module_count {
            return Err("Search v5 doc block module_idx out of bounds".into());
        }
        let shared = r.read_varint_u32()? as usize;
        let suffix_len = r.read_varint_u32()? as usize;
        let suffix = r.read_slice(suffix_len)?;
        let start = string_arena.len();
        if let Some((ps, pe)) = prev_mod_span {
            if shared > pe - ps {
                return Err("Search v5 doc block module prefix out of bounds".into());
            }
            string_arena.reserve(shared + suffix_len);
            string_arena.extend_from_within(ps..ps + shared);
        } else if shared != 0 {
            return Err("Search v5 doc block first module has non-zero prefix".into());
        }
        string_arena.extend_from_slice(suffix);
        let end = string_arena.len();
        let _ = std::str::from_utf8(&string_arena[start..end])
            .map_err(|_| "Invalid UTF-8 in search v5 doc module".to_string())?;
        prev_mod_span = Some((start, end));
        local_mods.push((mod_idx, start as u32, (end - start) as u32));
    }

    let count = r.read_varint_u32()? as usize;
    if count != expected_count {
        return Err("Search v5 doc block count mismatch".into());
    }
    let mut docs = Vec::with_capacity(count);
    let mut module_spans = Vec::with_capacity(count);
    let mut cur_local_mod: Option<usize> = None;
    let mut cur_file_idx = NONE_IDX;
    let mut prev_nid_span: Option<(usize, usize)> = None;
    let mut prev_name_span: Option<(usize, usize)> = None;

    for _ in 0..count {
        let hdr = r.read_u8()?;
        let flags = hdr & 0x3f;
        if (hdr & 0x40) != 0 {
            let lm = r.read_varint_u32()? as usize;
            if lm >= local_mods.len() {
                return Err("Search v5 doc local module index out of bounds".into());
            }
            cur_local_mod = Some(lm);
        }
        let lm = cur_local_mod.ok_or_else(|| "Search v5 doc missing initial module".to_string())?;
        let (module_idx, moff, mlen) = local_mods[lm];

        if (hdr & 0x80) != 0 {
            let f_enc = r.read_varint_u32()?;
            cur_file_idx = f_enc.wrapping_sub(1);
            if cur_file_idx != NONE_IDX && (cur_file_idx as usize) >= file_count {
                return Err("Search v5 doc file_idx out of bounds".into());
            }
        }

        let nid_shared = r.read_varint_u32()? as usize;
        let nid_suffix_len = r.read_varint_u32()? as usize;
        let nid_suffix = r.read_slice(nid_suffix_len)?;
        let nid_start = string_arena.len();
        if let Some((ps, pe)) = prev_nid_span {
            if nid_shared > pe - ps {
                return Err("Search v5 doc node_id prefix out of bounds".into());
            }
            string_arena.reserve(nid_shared + nid_suffix_len);
            string_arena.extend_from_within(ps..ps + nid_shared);
        } else if nid_shared != 0 {
            return Err("Search v5 doc first node_id has non-zero prefix".into());
        }
        string_arena.extend_from_slice(nid_suffix);
        let nid_end = string_arena.len();
        let _ = std::str::from_utf8(&string_arena[nid_start..nid_end])
            .map_err(|_| "Invalid UTF-8 in search v5 doc node_id".to_string())?;
        prev_nid_span = Some((nid_start, nid_end));

        let name_shared = r.read_varint_u32()? as usize;
        let name_suffix_len = r.read_varint_u32()? as usize;
        let name_suffix = r.read_slice(name_suffix_len)?;
        let name_start = string_arena.len();
        if let Some((ps, pe)) = prev_name_span {
            if name_shared > pe - ps {
                return Err("Search v5 doc name prefix out of bounds".into());
            }
            string_arena.reserve(name_shared + name_suffix_len);
            string_arena.extend_from_within(ps..ps + name_shared);
        } else if name_shared != 0 {
            return Err("Search v5 doc first name has non-zero prefix".into());
        }
        string_arena.extend_from_slice(name_suffix);
        let name_end = string_arena.len();
        let _ = std::str::from_utf8(&string_arena[name_start..name_end])
            .map_err(|_| "Invalid UTF-8 in search v5 doc name".to_string())?;
        prev_name_span = Some((name_start, name_end));

        let kind_bits = r.read_varint_u32()?;
        let scope_enc = r.read_varint_u32()?;
        let scope_idx = scope_enc.wrapping_sub(1);
        if scope_idx != NONE_IDX && (scope_idx as usize) >= scope_count {
            return Err("Search v5 doc scope_idx out of bounds".into());
        }

        docs.push(BaseDocMeta {
            node_id_off: nid_start as u32,
            node_id_len: (nid_end - nid_start) as u32,
            name_off: name_start as u32,
            name_len: (name_end - name_start) as u32,
            module_idx,
            file_idx: cur_file_idx,
            kind_bits,
            scope_idx,
            flags,
        });
        module_spans.push((moff, mlen));
    }

    if r.remaining() != 0 {
        return Err("Trailing bytes in search v5 doc block".into());
    }
    Ok(DecodedDocBlock {
        first_doc_id,
        string_arena,
        docs,
        module_spans,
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

fn parse_trigram_block_v5(
    raw: &[u8],
    bitset_word_len: usize,
) -> Result<DecodedTrigramBlock, String> {
    let mut r = ByteReader::new(raw);
    let count = r.read_varint_u32()? as usize;
    let mut entries = Vec::with_capacity(count.min(r.remaining() / 2));
    let mut prev_trigram: Option<u32> = None;
    let mut posting_cursor = 0u64;
    let mut bitset_cursor = 0u64;
    for _ in 0..count {
        let delta = r.read_varint_u32()?;
        let trigram = match prev_trigram {
            Some(prev) => {
                if delta == 0 {
                    return Err("Search v5 trigram block not strictly ascending".into());
                }
                prev.checked_add(delta)
                    .ok_or_else(|| "Search v5 trigram overflow".to_string())?
            }
            None => delta,
        };
        prev_trigram = Some(trigram);
        let packed = r.read_varint_u64()?;
        let is_bitset = (packed & 1) as u8;
        let doc_count = u32::try_from(packed >> 1)
            .map_err(|_| "Search v5 trigram doc count overflow".to_string())?;
        if is_bitset != 0 {
            let offset = bitset_cursor;
            bitset_cursor = bitset_cursor
                .checked_add(bitset_word_len as u64)
                .ok_or_else(|| "Search v5 trigram bitset cursor overflow".to_string())?;
            entries.push(TrigramEntry {
                trigram,
                count: doc_count,
                is_bitset: 1,
                offset,
                byte_len: 0,
            });
        } else {
            let byte_len = r.read_varint_u32()?;
            let offset = posting_cursor;
            posting_cursor = posting_cursor
                .checked_add(u64::from(byte_len))
                .ok_or_else(|| "Search v5 trigram posting cursor overflow".to_string())?;
            entries.push(TrigramEntry {
                trigram,
                count: doc_count,
                is_bitset: 0,
                offset,
                byte_len,
            });
        }
    }
    let posting_len = r.read_varint_u32()? as usize;
    if posting_cursor != posting_len as u64 {
        return Err("Search v5 trigram posting length mismatch".into());
    }
    let posting_bytes = r.read_slice(posting_len)?.to_vec();
    let bitset_len = r.read_varint_u32()? as usize;
    if bitset_cursor != bitset_len as u64 {
        return Err("Search v5 trigram bitset length mismatch".into());
    }
    let bitset_bytes = r.read_slice(bitset_len.checked_mul(8).ok_or("bitset overflow")?)?;
    let mut bitset_words = Vec::with_capacity(bitset_len);
    for chunk in bitset_bytes.as_chunks::<8>().0 {
        bitset_words.push(u64::from_le_bytes(*chunk));
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in search v5 trigram block".into());
    }
    Ok(DecodedTrigramBlock {
        entries,
        posting_bytes,
        bitset_words,
        bitset_word_len,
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
    comp_sections: &[CompressedSection],
) {
    let (comp, uncomp_len, sha) = &comp_sections[idx];
    write_u64_le(dst, offsets[idx]);
    write_u32_le(dst, comp.len() as u32);
    write_u32_le(dst, *uncomp_len);
    dst.extend_from_slice(sha);
}

#[cfg(test)]
fn write_opt_section_desc(
    dst: &mut Vec<u8>,
    idx_opt: Option<usize>,
    offsets: &[u64],
    comp_sections: &[CompressedSection],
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
            .ok_or_else(|| "Search segment integer overflow".to_string())?;
        if end > self.buf.len() {
            return Err("Unexpected EOF in search segment".into());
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

    fn read_varint_u32(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        let mut shift = 0u32;
        for step in 0..5 {
            let b = self.read_u8()?;
            if step == 4 && b > 0x0f {
                return Err("Search segment varint u32 overflow".into());
            }
            value |= u32::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err("Unterminated varint u32 in search segment".into())
    }

    fn read_varint_u64(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for step in 0..10 {
            let b = self.read_u8()?;
            if step == 9 && b > 0x01 {
                return Err("Search segment varint u64 overflow".into());
            }
            value |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err("Unterminated varint u64 in search segment".into())
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Invalid UTF-8 string in search segment".to_string())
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
