//! Safe, cross-platform, file-backed graph storage and bounded block-read access for
//! `.ket/graph/<pack_id>.kgraph` paired with immutable `.ket/objects/packs/<pack_id>.kpack`.
//!
//! Uses `std::os::unix::fs::FileExt::read_at` on Unix and `Mutex<File>` +
//! `std::os::windows::fs::FileExt::seek_read` (opened with `FILE_SHARE_READ | FILE_SHARE_WRITE |
//! FILE_SHARE_DELETE`) on Windows, avoiding `unsafe` memory mappings and `SIGBUS` hazards on
//! truncated or concurrently replaced files while keeping reopened workspace memory bounded by
//! explicit byte-budget LRU caches.

use crate::object_pack::{
    decode_sha384_hex, is_valid_sha384_hex, read_kpack_layout_for_graph, KpackDirectLayout,
};
use ket_core::{
    compute_root_from_shard_summaries, compute_shard_summary_from_leaves,
    effective_file_path_for_node, effective_file_path_for_node_cow,
    prehash_semantic_node_with_digest, visit_node_refs, ArenaSpan, BlobRef, CompactStrArena,
    CompactStrArenaBuilder, ConfidentialityMode, Contract, Edge, EdgeKind, ExternalImport,
    GraphAuxMeta, GraphIndexBacking, GraphReadTelemetry, MerkleBacking, MerkleShardLeaf,
    MerkleShardSummary, ModuleName, NodeId, NodeKind, PrehashedMerkleEntry, ScopedNodeInterner,
    SecretMetaSummary, SecretValueKind, SemanticGraph, SemanticNode, SemanticNodeMeta,
    SharedExternalImports, SharedStr, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
    BoundedArcLru, CacheMetricsSnapshot, WorkspaceCacheBudgets,
};
use ket_crypto::persistence::{ensure_directory, sync_directory};
use ket_crypto::{fast_sha384, fast_sha512, FastSha384};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const KGRAPH_MAGIC: &[u8; 8] = b"KETGRPH1";
const KGRAPH_SCHEMA_VERSION: u32 = 3;
const KGRAPH_FLAG_ZSTD: u32 = 1;
const KGRAPH_PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 4 + 4 + 4 + 8 + 64;
const MAX_KGRAPH_HEADER_COMP_BYTES: usize = 32 * 1024 * 1024;
const MAX_KGRAPH_HEADER_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_KGRAPH_BLOCK_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const KGRAPH_ZSTD_LEVEL: i32 = 1;
const NODE_META_TARGET_BLOCK_BYTES: usize = 64 * 1024;
const INDEX_TARGET_BLOCK_BYTES: usize = 64 * 1024;
const STREAM_HASH_BUF_BYTES: usize = 256 * 1024;
const STREAM_BUILD_BATCH_BLOCKS: usize = 8;

/// Cross-platform, `unsafe`-free positional read-only file handle that rejects symlinks and
/// validates bounds before reading.
#[derive(Debug)]
pub(crate) struct PositionalFile {
    path: PathBuf,
    file_len: u64,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
}

impl PositionalFile {
    /// Open `path` read-only with symlink rejection and cross-platform sharing semantics.
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink file {}", path.display()));
        }
        if !meta.is_file() {
            return Err(format!("Not a regular file {}", path.display()));
        }
        let file = open_shared_readonly(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let actual_len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        Ok(Self {
            path: path.to_path_buf(),
            file_len: actual_len,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
        })
    }

    pub(crate) const fn len(&self) -> u64 {
        self.file_len
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Read exactly `buf.len()` bytes starting at `offset`, returning an error on out-of-bounds
    /// requests or external file truncation instead of faulting.
    pub(crate) fn read_exact_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<(), String> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| format!("Read offset overflow in {}", self.path.display()))?;
        if end > self.file_len {
            return Err(format!(
                "Truncated or out-of-bounds read in {} ({offset}..{end} > {})",
                self.path.display(),
                self.file_len
            ));
        }
        let mut cur_off = offset;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            while !buf.is_empty() {
                match self.file.read_at(buf, cur_off) {
                    Ok(0) => {
                        return Err(format!(
                            "Unexpected EOF (file truncated) reading {} at {cur_off}",
                            self.path.display()
                        ));
                    }
                    Ok(n) => {
                        cur_off = cur_off.saturating_add(n as u64);
                        buf = &mut buf[n..];
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(format!(
                            "Read error in {} at {cur_off}: {e}",
                            self.path.display()
                        ));
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let guard = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !buf.is_empty() {
                match guard.seek_read(buf, cur_off) {
                    Ok(0) => {
                        return Err(format!(
                            "Unexpected EOF (file truncated) reading {} at {cur_off}",
                            self.path.display()
                        ));
                    }
                    Ok(n) => {
                        cur_off = cur_off.saturating_add(n as u64);
                        buf = &mut buf[n..];
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(format!(
                            "Read error in {} at {cur_off}: {e}",
                            self.path.display()
                        ));
                    }
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::{Seek, SeekFrom};
            let mut guard = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .seek(SeekFrom::Start(cur_off))
                .map_err(|e| format!("Seek error in {}: {e}", self.path.display()))?;
            guard
                .read_exact(buf)
                .map_err(|e| format!("Read error in {}: {e}", self.path.display()))?;
        }
        Ok(())
    }

    pub(crate) fn read_vec_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; len];
        self.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }
}

fn open_shared_readonly(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum GraphIndexCacheKey {
    ModuleBlock(usize),
    FileBlock(usize),
    NameBlock(usize),
    RevEdgeBlock(usize),
    AllModules,
    AllFiles,
}

#[derive(Debug)]
enum GraphIndexCacheEntry {
    KeyList(KeyListBlock),
    NameLang(NameLangBlock),
    StringList(Vec<String>),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct KpackBlockInfo {
    pub(crate) file_offset: u64,
    pub(crate) compressed_len: u32,
    pub(crate) uncompressed_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct KeyedBlockEntry {
    first_key: ArenaSpan,
    file_offset: u64,
    comp_len: u32,
    uncomp_len: u32,
    sha512: [u8; 64],
}

#[derive(Debug)]
struct KeyedBlockDir {
    arena: CompactStrArena,
    entries: Box<[KeyedBlockEntry]>,
}

impl KeyedBlockDir {
    #[inline]
    const fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn find_block(&self, key: &str) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        let pos = self
            .entries
            .partition_point(|b| self.arena.get(b.first_key) <= key);
        pos.checked_sub(1)
    }

    #[inline]
    fn get(&self, idx: usize) -> &KeyedBlockEntry {
        &self.entries[idx]
    }
}

#[derive(Debug, Clone, Copy)]
struct FixedBlockDesc {
    file_offset: u64,
    comp_len: u32,
    uncomp_len: u32,
    sha512: [u8; 64],
}

#[derive(Debug, Clone)]
pub(crate) struct NodeLocEntry {
    pub(crate) node_id: String,
    pub(crate) block_idx: u32,
    pub(crate) offset_in_block: u32,
    pub(crate) raw_len: u32,
    pub(crate) sha384: [u8; 48],
}

#[derive(Debug, Clone, Copy)]
struct NodeLocInfo {
    block_idx: u32,
    offset_in_block: u32,
    raw_len: u32,
    sha384: [u8; 48],
}

#[derive(Debug, Clone)]
struct NodeMetaRecord {
    loc: NodeLocInfo,
    meta: Arc<SemanticNodeMeta>,
}

#[derive(Debug, Default)]
struct GraphStoreTelemetry {
    meta_lookups: AtomicU64,
    meta_cache_hits: AtomicU64,
    meta_disk_loads: AtomicU64,
    meta_decoded_bytes: AtomicU64,
    body_lookups: AtomicU64,
    body_cache_hits: AtomicU64,
    body_disk_loads: AtomicU64,
    body_decoded_bytes: AtomicU64,
    body_payload_bytes: AtomicU64,
    kpack_block_reads: AtomicU64,
    kpack_block_decompressed_bytes: AtomicU64,
    full_materializations: AtomicU64,
}

impl GraphStoreTelemetry {
    fn snapshot(&self) -> GraphReadTelemetry {
        GraphReadTelemetry {
            meta_lookups: self.meta_lookups.load(Ordering::Relaxed),
            meta_cache_hits: self.meta_cache_hits.load(Ordering::Relaxed),
            meta_disk_loads: self.meta_disk_loads.load(Ordering::Relaxed),
            meta_decoded_bytes: self.meta_decoded_bytes.load(Ordering::Relaxed),
            body_lookups: self.body_lookups.load(Ordering::Relaxed),
            body_cache_hits: self.body_cache_hits.load(Ordering::Relaxed),
            body_disk_loads: self.body_disk_loads.load(Ordering::Relaxed),
            body_decoded_bytes: self.body_decoded_bytes.load(Ordering::Relaxed),
            body_payload_bytes: self.body_payload_bytes.load(Ordering::Relaxed),
            kpack_block_reads: self.kpack_block_reads.load(Ordering::Relaxed),
            kpack_block_decompressed_bytes: self
                .kpack_block_decompressed_bytes
                .load(Ordering::Relaxed),
            full_materializations: self.full_materializations.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct KeyListBlock {
    arena: CompactStrArena,
    entries: Box<[(ArenaSpan, u32, u32)]>,
    values: Box<[ArenaSpan]>,
}

impl KeyListBlock {
    fn lookup(&self, key: &str) -> Vec<String> {
        let Ok(idx) = self
            .entries
            .binary_search_by(|(k_span, _, _)| self.arena.get(*k_span).cmp(key))
        else {
            return Vec::new();
        };
        let (_, start, len) = self.entries[idx];
        let s = start as usize;
        let e = s + len as usize;
        self.values[s..e]
            .iter()
            .map(|&span| self.arena.get(span).to_owned())
            .collect()
    }
}

#[derive(Debug)]
struct NameLangBlock {
    arena: CompactStrArena,
    langs: Box<[ArenaSpan]>,
    entries: Box<[(ArenaSpan, u32, u32)]>,
    values: Box<[(ArenaSpan, u8)]>,
}

impl NameLangBlock {
    fn lookup(&self, name: &str, lang_filter: Option<&str>) -> Vec<String> {
        let Ok(idx) = self
            .entries
            .binary_search_by(|(k_span, _, _)| self.arena.get(*k_span).cmp(name))
        else {
            return Vec::new();
        };
        let (_, start, len) = self.entries[idx];
        let list = &self.values[start as usize..(start as usize + len as usize)];
        if let Some(target_lang) = lang_filter {
            let Some(lang_idx) = self
                .langs
                .iter()
                .position(|&s| self.arena.get(s) == target_lang)
            else {
                return Vec::new();
            };
            let target_u8 = lang_idx as u8;
            list.iter()
                .filter(|(_, li)| *li == target_u8)
                .map(|(span, _)| self.arena.get(*span).to_owned())
                .collect()
        } else {
            list.iter()
                .map(|(span, _)| self.arena.get(*span).to_owned())
                .collect()
        }
    }
}

/// Directory storing derived, content-addressed `.kgraph` companion indexes under `.ket/graph/`.
pub(crate) fn graph_index_dir(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join("graph")
}

/// Path to the derived `.kgraph` companion index for `pack_id`.
pub(crate) fn graph_index_path(store_root: &Path, pack_id: &str) -> PathBuf {
    graph_index_dir(store_root).join(format!("{pack_id}.kgraph"))
}

/// Validate the preamble, header SHA-512, and paired `.kpack` presence of a derived `.kgraph` file.
pub(crate) fn verify_kgraph_file(path: &Path, packs_dir: &Path) -> Result<(), String> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("Invalid graph index filename {}", path.display()))?;
    if !is_valid_sha384_hex(stem) {
        return Err(format!("Invalid graph index pack id {}", path.display()));
    }
    if !packs_dir.join(format!("{stem}.kpack")).is_file() {
        return Err(format!("Orphan graph index {}", path.display()));
    }
    let file = PositionalFile::open(path)?;
    if file.len() < KGRAPH_PREAMBLE_LEN as u64 {
        return Err(format!("Truncated graph index {}", path.display()));
    }
    let mut preamble = [0u8; KGRAPH_PREAMBLE_LEN];
    file.read_exact_at(0, &mut preamble)?;
    if &preamble[0..8] != KGRAPH_MAGIC {
        return Err(format!("Invalid graph index magic {}", path.display()));
    }
    let version = u32::from_le_bytes(preamble[8..12].try_into().unwrap());
    if version != KGRAPH_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported graph index version {version} in {}",
            path.display()
        ));
    }
    let flags = u32::from_le_bytes(preamble[12..16].try_into().unwrap());
    if (flags & !KGRAPH_FLAG_ZSTD) != 0 {
        return Err(format!("Unsupported graph index flags in {}", path.display()));
    }
    let header_comp_len = u32::from_le_bytes(preamble[20..24].try_into().unwrap()) as usize;
    let header_uncomp_len = u32::from_le_bytes(preamble[24..28].try_into().unwrap()) as usize;
    let reserved = u32::from_le_bytes(preamble[28..32].try_into().unwrap());
    let declared_len = u64::from_le_bytes(preamble[32..40].try_into().unwrap());
    if reserved != 0
        || declared_len != file.len()
        || header_comp_len > MAX_KGRAPH_HEADER_COMP_BYTES
        || header_uncomp_len > MAX_KGRAPH_HEADER_UNCOMP_BYTES
    {
        return Err(format!("Corrupt graph index preamble {}", path.display()));
    }
    let expected_hdr_sha: [u8; 64] = preamble[40..104].try_into().unwrap();
    let header_comp = file.read_vec_at(KGRAPH_PREAMBLE_LEN as u64, header_comp_len)?;
    let mut hasher = Sha512::new();
    hasher.update(&preamble[0..40]);
    hasher.update(&header_comp);
    let actual_hdr_sha: [u8; 64] = hasher.finalize().into();
    if actual_hdr_sha != expected_hdr_sha {
        return Err(format!("Corrupt graph index header SHA-512 {}", path.display()));
    }
    Ok(())
}

/// Verify the full streaming SHA-384 digest of an open `.kpack` file against `expected_pack_id`
/// using a fixed 256 KiB buffer (zero retained heap).
fn verify_kpack_streaming_sha384(
    kpack: &PositionalFile,
    expected_pack_id: &[u8; 48],
) -> Result<(), String> {
    const FOOTER_LEN: u64 = 56;
    if kpack.len() < 32 + FOOTER_LEN {
        return Err(format!("Truncated object pack {}", kpack.path().display()));
    }
    let hashed_len = kpack.len() - FOOTER_LEN;
    let mut hasher = FastSha384::new();
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let mut offset = 0u64;
    while offset < hashed_len {
        let take = ((hashed_len - offset) as usize).min(buf.len());
        kpack.read_exact_at(offset, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        offset += take as u64;
    }
    let mut footer = [0u8; 56];
    kpack.read_exact_at(hashed_len, &mut footer)?;
    if &footer[48..56] != b"KPK1END\0" {
        return Err(format!(
            "Corrupt object pack {}: invalid footer magic",
            kpack.path().display()
        ));
    }
    let computed: [u8; 48] = hasher.finalize();
    if &computed != expected_pack_id || &footer[0..48] != expected_pack_id {
        return Err(format!(
            "SHA-384 mismatch for object pack {}",
            kpack.path().display()
        ));
    }
    Ok(())
}

/// Shared, read-only, file-backed graph store serving bounded block reads from `.kgraph` + `.kpack`.
#[derive(Debug)]
pub(crate) struct FileBackedGraphStore {
    pack_id: [u8; 48],
    store_root: PathBuf,
    kgraph_file: PositionalFile,
    kpack_file: PositionalFile,
    kpack_flags: u32,
    kpack_blocks: Vec<KpackBlockInfo>,
    flags: u32,
    node_count: usize,
    merkle_root: [u8; 64],
    shard_summaries: Box<[MerkleShardSummary; 256]>,
    node_meta_blocks: KeyedBlockDir,
    module_blocks: KeyedBlockDir,
    all_modules_block: Option<FixedBlockDesc>,
    file_blocks: KeyedBlockDir,
    all_files_block: Option<FixedBlockDesc>,
    name_blocks: KeyedBlockDir,
    rev_edge_blocks: KeyedBlockDir,
    merkle_shard_blocks: Box<[Option<FixedBlockDesc>; 256]>,
    node_cache: Mutex<BoundedArcLru<String, SemanticNode>>,
    kpack_block_cache: Mutex<BoundedArcLru<u32, Vec<u8>>>,
    meta_block_cache: Mutex<BoundedArcLru<usize, Vec<NodeMetaRecord>>>,
    index_cache: Mutex<BoundedArcLru<GraphIndexCacheKey, GraphIndexCacheEntry>>,
    telemetry: GraphStoreTelemetry,
}

impl FileBackedGraphStore {
    /// Open and strictly verify a `.kgraph` companion index paired with its authoritative `.kpack`.
    pub(crate) fn open(
        store_root: &Path,
        pack_path: &Path,
        expected_pack_id: &str,
        expected_merkle_root_hex: &str,
    ) -> Result<(Arc<Self>, GraphAuxMeta), String> {
        Self::open_inner(
            store_root,
            pack_path,
            expected_pack_id,
            expected_merkle_root_hex,
            true,
        )
    }

    fn open_after_fresh_build(
        store_root: &Path,
        pack_path: &Path,
        expected_pack_id: &str,
        expected_merkle_root_hex: &str,
    ) -> Result<(Arc<Self>, GraphAuxMeta), String> {
        Self::open_inner(
            store_root,
            pack_path,
            expected_pack_id,
            expected_merkle_root_hex,
            false,
        )
    }

    fn open_inner(
        store_root: &Path,
        pack_path: &Path,
        expected_pack_id: &str,
        expected_merkle_root_hex: &str,
        verify_kpack: bool,
    ) -> Result<(Arc<Self>, GraphAuxMeta), String> {
        if !is_valid_sha384_hex(expected_pack_id) {
            return Err(format!("Invalid pack id {expected_pack_id}"));
        }
        let expected_pack_bytes = decode_sha384_hex(expected_pack_id)?;
        let expected_root_bytes = decode_sha512_hex(expected_merkle_root_hex)?;
        let kgraph_path = graph_index_path(store_root, expected_pack_id);
        let kgraph_file = PositionalFile::open(&kgraph_path)?;
        let kpack_file = PositionalFile::open(pack_path)?;

        if verify_kpack {
            verify_kpack_streaming_sha384(&kpack_file, &expected_pack_bytes)?;
        }

        if kgraph_file.len() < KGRAPH_PREAMBLE_LEN as u64 {
            return Err(format!("Truncated graph index {}", kgraph_path.display()));
        }
        let mut preamble = [0u8; KGRAPH_PREAMBLE_LEN];
        kgraph_file.read_exact_at(0, &mut preamble)?;
        if &preamble[0..8] != KGRAPH_MAGIC {
            return Err(format!("Invalid graph index magic {}", kgraph_path.display()));
        }
        let version = u32::from_le_bytes(preamble[8..12].try_into().unwrap());
        if version != KGRAPH_SCHEMA_VERSION {
            return Err(format!(
                "{}: Unsupported graph index schemaVersion {version} (expected {KGRAPH_SCHEMA_VERSION}).",
                kgraph_path.display()
            ));
        }
        let flags = u32::from_le_bytes(preamble[12..16].try_into().unwrap());
        if (flags & !KGRAPH_FLAG_ZSTD) != 0 {
            return Err(format!(
                "{}: Unsupported graph index flags {flags}. Upgrade ket.",
                kgraph_path.display()
            ));
        }
        let node_count = u32::from_le_bytes(preamble[16..20].try_into().unwrap()) as usize;
        let header_comp_len = u32::from_le_bytes(preamble[20..24].try_into().unwrap()) as usize;
        let header_uncomp_len = u32::from_le_bytes(preamble[24..28].try_into().unwrap()) as usize;
        let reserved = u32::from_le_bytes(preamble[28..32].try_into().unwrap());
        if reserved != 0 {
            return Err(format!(
                "{}: Unsupported graph index reserved field {reserved}",
                kgraph_path.display()
            ));
        }
        let declared_len = u64::from_le_bytes(preamble[32..40].try_into().unwrap());
        if declared_len != kgraph_file.len() {
            return Err(format!(
                "Graph index {} length mismatch ({declared_len} != {})",
                kgraph_path.display(),
                kgraph_file.len()
            ));
        }
        if header_comp_len > MAX_KGRAPH_HEADER_COMP_BYTES
            || header_uncomp_len > MAX_KGRAPH_HEADER_UNCOMP_BYTES
        {
            return Err(format!(
                "Graph index {} header exceeds size bounds",
                kgraph_path.display()
            ));
        }
        let expected_hdr_sha: [u8; 64] = preamble[40..104].try_into().unwrap();
        let header_comp =
            kgraph_file.read_vec_at(KGRAPH_PREAMBLE_LEN as u64, header_comp_len)?;
        let mut h = Sha512::new();
        h.update(&preamble[0..40]);
        h.update(&header_comp);
        let actual_hdr_sha: [u8; 64] = h.finalize().into();
        if actual_hdr_sha != expected_hdr_sha {
            return Err(format!(
                "Graph index {} header SHA-512 mismatch",
                kgraph_path.display()
            ));
        }

        let header_raw = decompress_section(flags, &header_comp, header_uncomp_len)?;
        let mut r = ByteReader::new(&header_raw);

        let pack_id: [u8; 48] = r.read_fixed::<48>()?;
        if pack_id != expected_pack_bytes {
            return Err(format!(
                "Graph index {} pack_id mismatch",
                kgraph_path.display()
            ));
        }
        let merkle_root: [u8; 64] = r.read_fixed::<64>()?;
        if merkle_root != expected_root_bytes {
            return Err(format!(
                "Graph index {} Merkle root mismatch",
                kgraph_path.display()
            ));
        }
        let kpack_flags = r.read_u32()?;
        let kpack_declared_len = r.read_u64()?;
        if kpack_declared_len != kpack_file.len() {
            return Err(format!(
                "Graph index {} kpack length mismatch",
                kgraph_path.display()
            ));
        }
        let kpack_block_count = r.read_u32()? as usize;
        let mut kpack_blocks = Vec::with_capacity(kpack_block_count.min(131_072));
        for _ in 0..kpack_block_count {
            let file_offset = r.read_u64()?;
            let compressed_len = r.read_u32()?;
            let uncompressed_len = r.read_u32()?;
            let end = file_offset
                .checked_add(u64::from(compressed_len))
                .ok_or_else(|| "kpack block offset overflow".to_string())?;
            if end > kpack_file.len() || uncompressed_len as usize > MAX_KGRAPH_BLOCK_UNCOMP_BYTES {
                return Err("kpack block descriptor out of bounds".into());
            }
            kpack_blocks.push(KpackBlockInfo {
                file_offset,
                compressed_len,
                uncompressed_len,
            });
        }

        let aux_meta = read_aux_meta(&mut r)?;

        let mut shard_summaries: Box<[MerkleShardSummary; 256]> =
            vec![MerkleShardSummary::default(); 256]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut summary_total = 0usize;
        for slot in &mut *shard_summaries {
            let count = r.read_u32()?;
            let is_single_leaf = r.read_u8()? != 0;
            let content_hash = r.read_fixed::<64>()?;
            summary_total = summary_total.saturating_add(count as usize);
            *slot = MerkleShardSummary {
                count,
                is_single_leaf,
                content_hash,
            };
        }
        if summary_total != node_count {
            return Err("Graph index shard summary count mismatch".into());
        }
        if compute_root_from_shard_summaries(&shard_summaries, fast_sha512) != merkle_root {
            return Err("Graph index shard summaries do not roll up to Merkle root".into());
        }

        let data_start = (KGRAPH_PREAMBLE_LEN + header_comp_len) as u64;
        let file_len = kgraph_file.len();
        let node_meta_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let module_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let all_modules_block = read_opt_fixed_desc(&mut r, data_start, file_len)?;
        let file_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let all_files_block = read_opt_fixed_desc(&mut r, data_start, file_len)?;
        let name_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let rev_edge_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let mut merkle_shard_blocks: Box<[Option<FixedBlockDesc>; 256]> = vec![None; 256]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        for (idx, slot) in merkle_shard_blocks.iter_mut().enumerate() {
            let desc = read_opt_fixed_desc(&mut r, data_start, file_len)?;
            if shard_summaries[idx].count > 0 && desc.is_none() {
                return Err(format!("Missing merkle shard block for byte {idx}"));
            }
            *slot = desc;
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in graph index header".into());
        }

        let budgets = WorkspaceCacheBudgets::from_env();
        let store = Arc::new(Self {
            pack_id,
            store_root: store_root.to_path_buf(),
            kgraph_file,
            kpack_file,
            kpack_flags,
            kpack_blocks,
            flags,
            node_count,
            merkle_root,
            shard_summaries,
            node_meta_blocks,
            module_blocks,
            all_modules_block,
            file_blocks,
            all_files_block,
            name_blocks,
            rev_edge_blocks,
            merkle_shard_blocks,
            node_cache: Mutex::new(BoundedArcLru::new(budgets.graph_node_bytes)),
            kpack_block_cache: Mutex::new(BoundedArcLru::new(budgets.graph_kpack_block_bytes)),
            meta_block_cache: Mutex::new(BoundedArcLru::new(budgets.graph_meta_block_bytes)),
            index_cache: Mutex::new(BoundedArcLru::new(budgets.graph_index_bytes)),
            telemetry: GraphStoreTelemetry::default(),
        });
        Ok((store, aux_meta))
    }

    fn read_verified_block(
        &self,
        offset: u64,
        comp_len: u32,
        uncomp_len: u32,
        expected_sha512: &[u8; 64],
    ) -> Result<Vec<u8>, String> {
        let comp = self.kgraph_file.read_vec_at(offset, comp_len as usize)?;
        if &fast_sha512(&comp) != expected_sha512 {
            return Err(format!(
                "Corrupt graph index block in {} at offset {offset}",
                self.kgraph_file.path().display()
            ));
        }
        decompress_section(self.flags, &comp, uncomp_len as usize)
    }

    fn read_kpack_block(&self, block_idx: u32) -> Result<Arc<Vec<u8>>, String> {
        {
            let mut cache = self
                .kpack_block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&block_idx) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let info = *self
            .kpack_blocks
            .get(block_idx as usize)
            .ok_or_else(|| format!("kpack block index {block_idx} out of range"))?;
        let comp = self
            .kpack_file
            .read_vec_at(info.file_offset, info.compressed_len as usize)?;
        let raw = decompress_section(self.kpack_flags, &comp, info.uncompressed_len as usize)?;
        let byte_len = raw.len();
        let elapsed_us = t0.elapsed().as_micros() as u64;
        self.telemetry
            .kpack_block_reads
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .kpack_block_decompressed_bytes
            .fetch_add(byte_len as u64, Ordering::Relaxed);
        let approx_cost = raw.capacity().max(byte_len).saturating_add(64);
        let arc = Arc::new(raw);
        let mut cache = self
            .kpack_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&block_idx, byte_len as u64, elapsed_us);
        cache.insert(block_idx, Arc::clone(&arc), approx_cost);
        Ok(arc)
    }

    fn find_node_record(&self, node_id: &str) -> Result<Option<NodeMetaRecord>, String> {
        let Some(block_idx) = self.node_meta_blocks.find_block(node_id) else {
            return Ok(None);
        };
        let (block, cache_hit) = self.load_meta_block(block_idx)?;
        if cache_hit {
            self.telemetry
                .meta_cache_hits
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(block
            .binary_search_by(|e| e.meta.id.as_str().cmp(node_id))
            .ok()
            .map(|i| block[i].clone()))
    }

    fn load_meta_block(
        &self,
        block_idx: usize,
    ) -> Result<(Arc<Vec<NodeMetaRecord>>, bool), String> {
        {
            let mut cache = self
                .meta_block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&block_idx) {
                return Ok((hit, true));
            }
        }
        let t0 = Instant::now();
        let desc = self.node_meta_blocks.get(block_idx);
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let raw_len = raw.len() as u64;
        self.telemetry
            .meta_disk_loads
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .meta_decoded_bytes
            .fetch_add(raw_len, Ordering::Relaxed);
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut locs = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let kpack_block_idx = r.read_u32()?;
            let offset_in_block = r.read_u32()?;
            let raw_len = r.read_u32()?;
            let sha384 = r.read_fixed::<48>()?;
            locs.push(NodeLocInfo {
                block_idx: kpack_block_idx,
                offset_in_block,
                raw_len,
                sha384,
            });
        }
        let mut interner = ScopedNodeInterner::for_block();
        let mut entries = Vec::with_capacity(count.min(4096));
        let mut approx_bytes = 64usize;
        for loc in locs {
            let meta = read_node_meta_interned(&mut r, &mut interner)?;
            approx_bytes += meta.approx_heap_bytes() + 72;
            entries.push(NodeMetaRecord {
                loc,
                meta: Arc::new(meta),
            });
        }
        drop(interner);
        if r.remaining() != 0 {
            return Err("Trailing bytes in node_meta block".into());
        }
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(entries);
        let mut cache = self
            .meta_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&block_idx, raw_len, elapsed_us);
        cache.insert(block_idx, Arc::clone(&arc), approx_bytes);
        Ok((arc, false))
    }

    fn read_meta_block_locs_only(&self, block_idx: usize) -> Result<Vec<NodeLocInfo>, String> {
        let desc = self.node_meta_blocks.get(block_idx);
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut locs = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let kpack_block_idx = r.read_u32()?;
            let offset_in_block = r.read_u32()?;
            let raw_len = r.read_u32()?;
            let sha384 = r.read_fixed::<48>()?;
            locs.push(NodeLocInfo {
                block_idx: kpack_block_idx,
                offset_in_block,
                raw_len,
                sha384,
            });
        }
        Ok(locs)
    }

    fn lookup_key_list(
        &self,
        dir: &KeyedBlockDir,
        make_key: impl FnOnce(usize) -> GraphIndexCacheKey,
        key: &str,
    ) -> Result<Vec<String>, String> {
        let Some(block_idx) = dir.find_block(key) else {
            return Ok(Vec::new());
        };
        let cache_key = make_key(block_idx);
        let entry = {
            let hit = {
                let mut cache = self
                    .index_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.get(&cache_key)
            };
            if let Some(b) = hit {
                b
            } else {
                let t0 = Instant::now();
                let desc = dir.get(block_idx);
                let raw = self.read_verified_block(
                    desc.file_offset,
                    desc.comp_len,
                    desc.uncomp_len,
                    &desc.sha512,
                )?;
                let raw_len = raw.len() as u64;
                let mut r = ByteReader::new(&raw);
                let count = r.read_u32()? as usize;
                let mut arena_builder = CompactStrArenaBuilder::with_capacity(raw.len());
                let mut entries = Vec::with_capacity(count.min(4096));
                let mut values = Vec::new();
                for _ in 0..count {
                    let k_span = arena_builder.push(r.read_str()?)?;
                    let vcount = r.read_u32()? as usize;
                    let vstart = u32::try_from(values.len())
                        .map_err(|_| "Key-list value table overflow".to_string())?;
                    values.reserve(vcount.min(r.remaining() / 4));
                    for _ in 0..vcount {
                        values.push(arena_builder.push(r.read_str()?)?);
                    }
                    entries.push((k_span, vstart, vcount as u32));
                }
                if r.remaining() != 0 {
                    return Err("Trailing bytes in graph key-list block".into());
                }
                let elapsed_us = t0.elapsed().as_micros() as u64;
                let arena = arena_builder.finish();
                let approx_bytes = 64
                    + arena.byte_len()
                    + entries.len() * std::mem::size_of::<(ArenaSpan, u32, u32)>()
                    + values.len() * std::mem::size_of::<ArenaSpan>();
                let arc = Arc::new(GraphIndexCacheEntry::KeyList(KeyListBlock {
                    arena,
                    entries: entries.into_boxed_slice(),
                    values: values.into_boxed_slice(),
                }));
                let mut cache = self
                    .index_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.record_miss(&cache_key, raw_len, elapsed_us);
                cache.insert(cache_key, Arc::clone(&arc), approx_bytes);
                arc
            }
        };
        let GraphIndexCacheEntry::KeyList(ref block) = *entry else {
            return Err("Mismatched graph index key-list cache entry".into());
        };
        Ok(block.lookup(key))
    }

    fn load_name_lang_block(&self, block_idx: usize) -> Result<Arc<GraphIndexCacheEntry>, String> {
        let cache_key = GraphIndexCacheKey::NameBlock(block_idx);
        {
            let mut cache = self
                .index_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&cache_key) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let desc = self.name_blocks.get(block_idx);
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let raw_len = raw.len() as u64;
        let mut r = ByteReader::new(&raw);
        let lang_count = r.read_u32()? as usize;
        if lang_count > 256 {
            return Err("Too many languages in graph name block".into());
        }
        let mut arena_builder = CompactStrArenaBuilder::with_capacity(raw.len());
        let mut langs = Vec::with_capacity(lang_count);
        for _ in 0..lang_count {
            langs.push(arena_builder.push(r.read_str()?)?);
        }
        let count = r.read_u32()? as usize;
        let mut entries = Vec::with_capacity(count.min(4096));
        let mut values = Vec::new();
        for _ in 0..count {
            let k_span = arena_builder.push(r.read_str()?)?;
            let vcount = r.read_u32()? as usize;
            let vstart = u32::try_from(values.len())
                .map_err(|_| "Name-lang value table overflow".to_string())?;
            values.reserve(vcount.min(r.remaining() / 5));
            for _ in 0..vcount {
                let v_span = arena_builder.push(r.read_str()?)?;
                let li = r.read_u8()?;
                if usize::from(li) >= langs.len() {
                    return Err("Language index out of bounds in graph name block".into());
                }
                values.push((v_span, li));
            }
            entries.push((k_span, vstart, vcount as u32));
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in graph name-lang block".into());
        }
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arena = arena_builder.finish();
        let approx_bytes = 64
            + arena.byte_len()
            + langs.len() * std::mem::size_of::<ArenaSpan>()
            + entries.len() * std::mem::size_of::<(ArenaSpan, u32, u32)>()
            + values.len() * std::mem::size_of::<(ArenaSpan, u8)>();
        let arc = Arc::new(GraphIndexCacheEntry::NameLang(NameLangBlock {
            arena,
            langs: langs.into_boxed_slice(),
            entries: entries.into_boxed_slice(),
            values: values.into_boxed_slice(),
        }));
        let mut cache = self
            .index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&cache_key, raw_len, elapsed_us);
        cache.insert(cache_key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn lookup_name_ids(&self, name: &str, lang_filter: Option<&str>) -> Result<Vec<String>, String> {
        let Some(block_idx) = self.name_blocks.find_block(name) else {
            return Ok(Vec::new());
        };
        let entry = self.load_name_lang_block(block_idx)?;
        let GraphIndexCacheEntry::NameLang(ref block) = *entry else {
            return Err("Mismatched graph index name-lang cache entry".into());
        };
        Ok(block.lookup(name, lang_filter))
    }

    fn hydrate_node_from_loc(
        &self,
        node_id: &str,
        loc: NodeLocInfo,
    ) -> Result<Arc<SemanticNode>, String> {
        let t0 = Instant::now();
        let raw_block = self.read_kpack_block(loc.block_idx)?;
        let start = loc.offset_in_block as usize;
        let end = start
            .checked_add(loc.raw_len as usize)
            .ok_or_else(|| "Node blob slice overflow".to_string())?;
        let slice = raw_block
            .get(start..end)
            .ok_or_else(|| "Node blob slice out of bounds in kpack block".to_string())?;
        if fast_sha384(slice) != loc.sha384 {
            return Err(format!(
                "SHA-384 mismatch reading packed node {node_id} from {}",
                self.kpack_file.path().display()
            ));
        }
        let mut node: SemanticNode = serde_json::from_slice(slice)
            .map_err(|e| format!("Corrupt packed node {node_id}: {e}"))?;
        node.compact();
        let node = hydrate_legacy_binary_asset(&self.store_root, node)?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        self.telemetry
            .body_disk_loads
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .body_decoded_bytes
            .fetch_add(u64::from(loc.raw_len), Ordering::Relaxed);
        self.telemetry
            .body_payload_bytes
            .fetch_add(node.body.len() as u64, Ordering::Relaxed);
        let approx_cost = node.approx_heap_bytes();
        let key = node_id.to_owned();
        let arc = Arc::new(node);
        let mut cache = self
            .node_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, u64::from(loc.raw_len), elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_cost);
        Ok(arc)
    }
}

fn hydrate_legacy_binary_asset(
    store_root: &Path,
    mut node: SemanticNode,
) -> Result<SemanticNode, String> {
    let Some(digest) = ket_lang::legacy_binary_asset_digest(&node) else {
        return Ok(node);
    };
    let shard = &digest[..2];
    let path = store_root
        .join(".ket")
        .join("objects")
        .join(shard)
        .join(format!("{digest}.bin"));
    let bytes = fs::read(&path).map_err(|e| format!("Read binary asset {}: {e}", path.display()))?;
    if hex::encode(fast_sha384(&bytes)) != digest {
        return Err(format!("Binary asset SHA-384 mismatch for {digest}"));
    }
    node.body = ket_lang::encode_legacy_binary_asset_body(&bytes);
    Ok(node)
}

impl MerkleBacking<SemanticNode> for FileBackedGraphStore {
    fn backing_id(&self) -> [u8; 48] {
        self.pack_id
    }

    fn len(&self) -> usize {
        self.node_count
    }

    fn merkle_root_bytes(&self) -> [u8; 64] {
        self.merkle_root
    }

    fn shard_summaries(&self) -> &[MerkleShardSummary; 256] {
        &self.shard_summaries
    }

    fn get_arc(&self, key: &str) -> Result<Option<Arc<SemanticNode>>, String> {
        self.telemetry.body_lookups.fetch_add(1, Ordering::Relaxed);
        {
            let mut cache = self
                .node_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key.to_owned()) {
                self.telemetry
                    .body_cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(Some(hit));
            }
        }
        let Some(rec) = self.find_node_record(key)? else {
            return Ok(None);
        };
        self.hydrate_node_from_loc(key, rec.loc).map(Some)
    }

    fn contains_key(&self, key: &str) -> Result<bool, String> {
        {
            let mut cache = self
                .node_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.get(&key.to_owned()).is_some() {
                return Ok(true);
            }
        }
        Ok(self.find_node_record(key)?.is_some())
    }

    fn load_merkle_shard(&self, byte_idx: u8) -> Result<Vec<MerkleShardLeaf>, String> {
        let Some(desc) = self.merkle_shard_blocks[byte_idx as usize] else {
            return Ok(Vec::new());
        };
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut leaves = Vec::with_capacity(count.min(65_536));
        for _ in 0..count {
            let key_hash = r.read_fixed::<64>()?;
            let value_digest = r.read_fixed::<64>()?;
            let leaf_hash = r.read_fixed::<64>()?;
            let key = Arc::from(r.read_string()?.as_str());
            leaves.push(MerkleShardLeaf {
                key_hash,
                key,
                value_digest,
                leaf_hash,
            });
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in merkle shard block".into());
        }
        Ok(leaves)
    }

    fn load_all_prehashed(&self) -> Result<Vec<PrehashedMerkleEntry<SemanticNode>>, String> {
        self.telemetry
            .full_materializations
            .fetch_add(1, Ordering::Relaxed);
        let mut per_block: Vec<Vec<(u32, u32, [u8; 48])>> = vec![Vec::new(); self.kpack_blocks.len()];
        for idx in 0..self.node_meta_blocks.len() {
            let locs = self.read_meta_block_locs_only(idx)?;
            for loc in locs {
                if let Some(slot) = per_block.get_mut(loc.block_idx as usize) {
                    slot.push((loc.offset_in_block, loc.raw_len, loc.sha384));
                }
            }
        }
        let mut all = Vec::with_capacity(self.node_count);
        let mut scratch = Vec::with_capacity(8192);
        let mut decompressor = ket_lang::ZstdBlockDecompressor::new()?;
        let mut raw_block = Vec::with_capacity(600 * 1024);
        for (block_idx, items) in per_block.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let info = self.kpack_blocks[block_idx];
            let comp = self
                .kpack_file
                .read_vec_at(info.file_offset, info.compressed_len as usize)?;
            if (self.kpack_flags & KGRAPH_FLAG_ZSTD) != 0 {
                decompressor
                    .decompress_into(&comp, &mut raw_block, info.uncompressed_len as usize)
                    .map_err(|e| format!("Decompress kpack block {block_idx}: {e}"))?;
            } else {
                raw_block.clear();
                raw_block.extend_from_slice(&comp);
            }
            self.telemetry
                .kpack_block_reads
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .kpack_block_decompressed_bytes
                .fetch_add(raw_block.len() as u64, Ordering::Relaxed);
            for (off, len, expected_sha) in items {
                let s = off as usize;
                let e = s + len as usize;
                let slice = raw_block
                    .get(s..e)
                    .ok_or_else(|| "Corrupt kpack node slice".to_string())?;
                if fast_sha384(slice) != expected_sha {
                    return Err("SHA-384 mismatch during full materialization".into());
                }
                let mut node: SemanticNode = serde_json::from_slice(slice)
                    .map_err(|err| format!("Corrupt packed node JSON: {err}"))?;
                node.compact();
                let node = hydrate_legacy_binary_asset(&self.store_root, node)?;
                self.telemetry
                    .body_disk_loads
                    .fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .body_decoded_bytes
                    .fetch_add(u64::from(len), Ordering::Relaxed);
                self.telemetry
                    .body_payload_bytes
                    .fetch_add(node.body.len() as u64, Ordering::Relaxed);
                let (_, _, entry) =
                    prehash_semantic_node_with_digest(Arc::new(node), &mut scratch, fast_sha512);
                all.push(entry);
            }
        }
        Ok(all)
    }

    fn telemetry_snapshot(&self) -> GraphReadTelemetry {
        self.telemetry.snapshot()
    }

    fn cache_metrics(&self, shared_holders: usize) -> Vec<CacheMetricsSnapshot> {
        vec![
            self.node_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("graph_nodes", shared_holders),
            self.kpack_block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("graph_kpack_blocks", shared_holders),
            self.meta_block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("graph_meta_blocks", shared_holders),
            self.index_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot("graph_index_blocks", shared_holders),
        ]
    }

    fn baseline_directory_bytes(&self) -> u64 {
        let keyed_dir_bytes = |dir: &KeyedBlockDir| -> u64 {
            (dir.arena.byte_len() + dir.len() * std::mem::size_of::<KeyedBlockEntry>()) as u64
        };
        (std::mem::size_of::<Self>()
            + std::mem::size_of::<[MerkleShardSummary; 256]>()
            + std::mem::size_of::<[Option<FixedBlockDesc>; 256]>()
            + self.kpack_blocks.capacity() * std::mem::size_of::<KpackBlockInfo>()) as u64
            + keyed_dir_bytes(&self.node_meta_blocks)
            + keyed_dir_bytes(&self.module_blocks)
            + keyed_dir_bytes(&self.file_blocks)
            + keyed_dir_bytes(&self.name_blocks)
            + keyed_dir_bytes(&self.rev_edge_blocks)
    }

    fn apply_cache_budgets(&self, budgets: &WorkspaceCacheBudgets) {
        self.node_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.graph_node_bytes);
        self.kpack_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.graph_kpack_block_bytes);
        self.meta_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.graph_meta_block_bytes);
        self.index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.graph_index_bytes);
    }

    fn invalidate_caches(&self) {
        self.node_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.kpack_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.meta_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
    }
}

impl GraphIndexBacking for FileBackedGraphStore {
    fn module_node_ids(&self, module: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.module_blocks, GraphIndexCacheKey::ModuleBlock, module)
    }

    fn name_node_ids(&self, name: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_name_ids(name, None)
    }

    fn name_node_ids_for_lang(&self, name: &str, lang: &str) -> Result<Option<Vec<NodeId>>, String> {
        self.lookup_name_ids(name, Some(lang)).map(Some)
    }

    fn reverse_edge_referrers(&self, target_id: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.rev_edge_blocks, GraphIndexCacheKey::RevEdgeBlock, target_id)
    }

    fn all_modules(&self) -> Result<Vec<ModuleName>, String> {
        let cache_key = GraphIndexCacheKey::AllModules;
        {
            let mut cache = self
                .index_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&cache_key) {
                if let GraphIndexCacheEntry::StringList(ref mods) = *hit {
                    return Ok(mods.clone());
                }
            }
        }
        let Some(desc) = self.all_modules_block else {
            return Ok(Vec::new());
        };
        let t0 = Instant::now();
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let raw_len = raw.len() as u64;
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut mods = Vec::with_capacity(count.min(131_072));
        let mut approx_bytes = 64usize;
        for _ in 0..count {
            let m = r.read_string()?;
            approx_bytes += m.capacity() + std::mem::size_of::<String>();
            mods.push(m);
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in all_modules block".into());
        }
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(GraphIndexCacheEntry::StringList(mods));
        let mut cache = self
            .index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&cache_key, raw_len, elapsed_us);
        cache.insert(cache_key, Arc::clone(&arc), approx_bytes);
        let GraphIndexCacheEntry::StringList(ref list) = *arc else {
            return Err("Mismatched all_modules cache entry".into());
        };
        Ok(list.clone())
    }

    fn get_node_meta(&self, node_id: &str) -> Result<Option<Arc<SemanticNodeMeta>>, String> {
        self.telemetry.meta_lookups.fetch_add(1, Ordering::Relaxed);
        Ok(self.find_node_record(node_id)?.map(|rec| rec.meta))
    }

    fn meta_block_id(&self, node_id: &str) -> Option<usize> {
        self.node_meta_blocks.find_block(node_id)
    }

    fn file_node_ids(&self, file_path: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.file_blocks, GraphIndexCacheKey::FileBlock, file_path)
    }

    fn all_files(&self) -> Result<Vec<String>, String> {
        let cache_key = GraphIndexCacheKey::AllFiles;
        {
            let mut cache = self
                .index_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&cache_key) {
                if let GraphIndexCacheEntry::StringList(ref files) = *hit {
                    return Ok(files.clone());
                }
            }
        }
        let Some(desc) = self.all_files_block else {
            return Ok(Vec::new());
        };
        let t0 = Instant::now();
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let raw_len = raw.len() as u64;
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut files = Vec::with_capacity(count.min(131_072));
        let mut approx_bytes = 64usize;
        for _ in 0..count {
            let f = r.read_string()?;
            approx_bytes += f.capacity() + std::mem::size_of::<String>();
            files.push(f);
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in all_files block".into());
        }
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(GraphIndexCacheEntry::StringList(files));
        let mut cache = self
            .index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&cache_key, raw_len, elapsed_us);
        cache.insert(cache_key, Arc::clone(&arc), approx_bytes);
        let GraphIndexCacheEntry::StringList(ref list) = *arc else {
            return Err("Mismatched all_files cache entry".into());
        };
        Ok(list.clone())
    }

    fn telemetry_snapshot(&self) -> GraphReadTelemetry {
        self.telemetry.snapshot()
    }

    fn visit_all_node_metas(
        &self,
        visitor: &mut dyn FnMut(&SemanticNodeMeta),
    ) -> Result<bool, String> {
        for block_idx in 0..self.node_meta_blocks.len() {
            let (block, _) = self.load_meta_block(block_idx)?;
            for rec in block.iter() {
                visitor(&rec.meta);
            }
        }
        Ok(true)
    }
}

/// Precomputed in-memory graph index tables and verified Merkle shard summaries that can be
/// built concurrently with `.kpack` writing and then written to `.kgraph` as soon as the
/// `.kpack` layout is available.
///
/// Stores dense `u32` node indices sorted by `node_ids[idx]` instead of cloning `NodeId`
/// `String`s across module, file, name, and reverse-edge posting lists.
pub(crate) struct PreparedDirectGraphIndex {
    node_count: usize,
    computed_root: [u8; 64],
    aux_meta: GraphAuxMeta,
    shard_summaries: Box<[MerkleShardSummary; 256]>,
    node_ids: Vec<Arc<str>>,
    langs: Vec<SharedStr>,
    by_module: BTreeMap<SharedStr, Vec<u32>>,
    by_file: BTreeMap<SharedStr, Vec<u32>>,
    by_name: BTreeMap<String, Vec<(u32, u8)>>,
    rev_edges: BTreeMap<SharedStr, Vec<u32>>,
    shard_leaves: Vec<Vec<MerkleShardLeaf>>,
}

struct DirectNodeRecord {
    node_idx: u32,
    module: SharedStr,
    name: String,
    language: SharedStr,
    effective_file: Option<SharedStr>,
    refs: Vec<SharedStr>,
    leaf: MerkleShardLeaf,
}

impl PreparedDirectGraphIndex {
    /// Build secondary indexes and Merkle shard summaries directly from an in-memory
    /// [`SemanticGraph`] in parallel without cloning node metadata or duplicating `NodeId`
    /// strings across posting lists, verifying the exact Merkle root against
    /// `expected_merkle_root_hex`.
    pub(crate) fn build_from_graph(
        graph: &SemanticGraph,
        expected_merkle_root_hex: &str,
    ) -> Result<Self, String> {
        let expected_root_bytes = decode_sha512_hex(expected_merkle_root_hex)?;
        let t_index = std::time::Instant::now();
        let mut nodes: Vec<Arc<SemanticNode>> = graph.nodes.values_arc();
        nodes.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let node_count = nodes.len();

        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(node_count.max(1));

        let process_slice =
            |base_idx: usize, slice: &[Arc<SemanticNode>]| -> (Vec<DirectNodeRecord>, GraphAuxMeta) {
                let mut recs = Vec::with_capacity(slice.len());
                let mut local_aux = GraphAuxMeta::default();
                let mut scratch = Vec::with_capacity(8192);
                let mut ref_scratch: Vec<SharedStr> = Vec::with_capacity(16);
                let mut file_intern = ket_core::ScopedStringInterner::with_max_entries(64, 65_536);
                for (local_i, node_arc) in slice.iter().enumerate() {
                    let node_idx = (base_idx + local_i) as u32;
                    let effective_file = effective_file_path_for_node_cow(node_arc).map(|cow| {
                        match (&node_arc.file_path, cow) {
                            (Some(fp), std::borrow::Cow::Borrowed(s)) if fp.as_str() == s => {
                                fp.clone()
                            }
                            (_, c) => file_intern.intern(c.as_ref()),
                        }
                    });
                    ref_scratch.clear();
                    for edge in &node_arc.edges {
                        ref_scratch.push(edge.to.clone());
                    }
                    if node_arc.is_span_indexed() {
                        for span in &node_arc.symbol_spans {
                            if let SymbolRefTarget::Node { ref node_id } = span.target {
                                ref_scratch.push(node_id.clone());
                            }
                        }
                    } else {
                        visit_node_refs(node_arc, |r_id| {
                            ref_scratch.push(SharedStr::new(r_id));
                        });
                    }
                    if ref_scratch.len() > 1 {
                        ref_scratch.sort_unstable();
                        ref_scratch.dedup();
                    }
                    let outgoing_refs = if ref_scratch.is_empty() {
                        Vec::new()
                    } else {
                        ref_scratch.clone()
                    };
                    let (_, value_digest, entry) = prehash_semantic_node_with_digest(
                        Arc::clone(node_arc),
                        &mut scratch,
                        fast_sha512,
                    );
                    local_aux.record_node(&entry.key, &entry.value);
                    recs.push(DirectNodeRecord {
                        node_idx,
                        module: node_arc.module.clone(),
                        name: node_arc.name.clone(),
                        language: node_arc.language.clone(),
                        effective_file,
                        refs: outgoing_refs,
                        leaf: MerkleShardLeaf {
                            key_hash: entry.key_hash,
                            key: entry.key,
                            value_digest,
                            leaf_hash: entry.leaf_hash,
                        },
                    });
                }
                (recs, local_aux)
            };

        let partials: Vec<(Vec<DirectNodeRecord>, GraphAuxMeta)> = if workers <= 1 {
            vec![process_slice(0, &nodes)]
        } else {
            let chunk_size = node_count.div_ceil(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for (chunk_i, chunk) in nodes.chunks(chunk_size).enumerate() {
                    let base_idx = chunk_i * chunk_size;
                    handles.push(scope.spawn(move || process_slice(base_idx, chunk)));
                }
                let mut out = Vec::with_capacity(handles.len());
                for h in handles {
                    out.push(
                        h.join()
                            .map_err(|_| "Direct graph index build worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?
        };
        drop(nodes);

        let mut node_ids: Vec<Arc<str>> = Vec::with_capacity(node_count);
        let mut langs: Vec<SharedStr> = Vec::new();
        let mut lang_map: HashMap<SharedStr, u8> = HashMap::new();
        let mut by_module: BTreeMap<SharedStr, Vec<u32>> = BTreeMap::new();
        let mut by_file: BTreeMap<SharedStr, Vec<u32>> = BTreeMap::new();
        let mut by_name: BTreeMap<String, Vec<(u32, u8)>> = BTreeMap::new();
        let mut rev_edges: BTreeMap<SharedStr, Vec<u32>> = BTreeMap::new();
        let mut shard_leaves: Vec<Vec<MerkleShardLeaf>> = (0..256).map(|_| Vec::new()).collect();
        let mut aux_meta = GraphAuxMeta::default();

        for (recs, local_aux) in partials {
            aux_meta.merge(local_aux);
            for rec in recs {
                let idx = rec.node_idx;
                node_ids.push(Arc::clone(&rec.leaf.key));
                let lang_idx = if let Some(&li) = lang_map.get(rec.language.as_str()) {
                    li
                } else {
                    let li = u8::try_from(langs.len()).unwrap_or(u8::MAX);
                    langs.push(rec.language.clone());
                    lang_map.insert(rec.language, li);
                    li
                };
                by_module.entry(rec.module).or_default().push(idx);
                if let Some(fp) = rec.effective_file {
                    by_file.entry(fp).or_default().push(idx);
                }
                by_name.entry(rec.name).or_default().push((idx, lang_idx));
                for target in rec.refs {
                    rev_edges.entry(target).or_default().push(idx);
                }
                let byte_idx = rec.leaf.key_hash[0] as usize;
                shard_leaves[byte_idx].push(rec.leaf);
            }
        }
        ket_core::startup_profile_span(
            "kgraph.direct_index_and_prehash",
            t_index,
            &format!("workers={workers} nodes={node_count}"),
        );

        let t_merkle = std::time::Instant::now();
        let shard_summaries_vec = {
            let chunk_size = 256usize.div_ceil(workers.max(1));
            std::thread::scope(|s2| {
                let mut handles = Vec::new();
                for chunk in shard_leaves.chunks(chunk_size) {
                    handles.push(s2.spawn(move || {
                        chunk
                            .iter()
                            .map(|leaves| {
                                if leaves.is_empty() {
                                    MerkleShardSummary::default()
                                } else {
                                    compute_shard_summary_from_leaves(leaves, fast_sha512)
                                }
                            })
                            .collect::<Vec<_>>()
                    }));
                }
                let mut out = Vec::with_capacity(256);
                for h in handles {
                    out.extend(
                        h.join()
                            .map_err(|_| "Direct graph shard worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?
        };
        let shard_summaries: Box<[MerkleShardSummary; 256]> = shard_summaries_vec
            .into_boxed_slice()
            .try_into()
            .unwrap();
        let computed_root = compute_root_from_shard_summaries(&shard_summaries, fast_sha512);
        if computed_root != expected_root_bytes {
            return Err(format!(
                "Direct graph index Merkle root mismatch: expected {expected_merkle_root_hex}, got {}",
                hex::encode(computed_root)
            ));
        }
        ket_core::startup_profile_span("kgraph.merkle_and_sort", t_merkle, "");

        Ok(Self {
            node_count,
            computed_root,
            aux_meta,
            shard_summaries,
            node_ids,
            langs,
            by_module,
            by_file,
            by_name,
            rev_edges,
            shard_leaves,
        })
    }
}

/// Write a precomputed [`PreparedDirectGraphIndex`] paired with a freshly written
/// [`KpackDirectLayout`] and in-memory [`SemanticGraph`] to `.ket/graph/<pack_id>.kgraph`
/// (encoding and compressing v2 metadata blocks in parallel directly from `&SemanticNode` without
/// cloning `SemanticNodeMeta`), then open the verified file-backed [`SemanticGraph`].
pub(crate) fn finish_and_open_file_backed_graph(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
    prepared: PreparedDirectGraphIndex,
    mut layout: KpackDirectLayout,
    graph: &SemanticGraph,
) -> Result<SemanticGraph, String> {
    let expected_pack_bytes = decode_sha384_hex(pack_id)?;
    if prepared.node_count != layout.node_locs.len() || graph.is_file_backed() {
        return open_or_build_file_backed_graph(
            store_root,
            pack_path,
            pack_id,
            expected_merkle_root_hex,
        );
    }

    let t_write = std::time::Instant::now();
    layout
        .node_locs
        .sort_unstable_by(|a, b| a.node_id.cmp(&b.node_id));
    let mut node_pairs: Vec<(NodeLocInfo, &SemanticNode)> =
        Vec::with_capacity(layout.node_locs.len());
    for loc in &layout.node_locs {
        let Some(node) = graph.get_node(&loc.node_id) else {
            return open_or_build_file_backed_graph(
                store_root,
                pack_path,
                pack_id,
                expected_merkle_root_hex,
            );
        };
        node_pairs.push((
            NodeLocInfo {
                block_idx: loc.block_idx,
                offset_in_block: loc.offset_in_block,
                raw_len: loc.raw_len,
                sha384: loc.sha384,
            },
            node,
        ));
    }
    write_kgraph_file_from_nodes(
        store_root,
        pack_id,
        expected_pack_bytes,
        prepared.computed_root,
        layout.flags,
        layout.file_len,
        &layout.blocks,
        &prepared.aux_meta,
        &prepared.shard_summaries,
        &node_pairs,
        &prepared.node_ids,
        &prepared.langs,
        &prepared.by_module,
        &prepared.by_file,
        &prepared.by_name,
        &prepared.rev_edges,
        &prepared.shard_leaves,
    )?;
    drop(node_pairs);
    drop(prepared);
    drop(layout);
    ket_core::startup_profile_span("kgraph.write_compress_sync", t_write, "");

    let t_open = std::time::Instant::now();
    let (backing, opened_aux) = FileBackedGraphStore::open_after_fresh_build(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
    )?;
    ket_core::startup_profile_span("kgraph.open_verified", t_open, "");
    let merkle_backing: Arc<dyn MerkleBacking<SemanticNode>> = Arc::clone(&backing) as _;
    let index_backing: Arc<dyn GraphIndexBacking> = backing as _;
    Ok(
        SemanticGraph::from_file_backed(merkle_backing, index_backing, opened_aux, fast_sha512)
            .with_store_root(store_root),
    )
}

/// Build and atomically persist `.ket/graph/<pack_id>.kgraph` directly from an in-memory
/// [`SemanticGraph`] and the exact [`KpackDirectLayout`] just written to `.kpack`, avoiding
/// redundant `.kpack` decompression, JSON parsing, and per-node SHA-384 re-hashing, then open
/// and return the verified file-backed [`SemanticGraph`].
pub(crate) fn build_and_open_file_backed_graph_from_memory(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
    layout: KpackDirectLayout,
    graph: &SemanticGraph,
) -> Result<SemanticGraph, String> {
    let prepared = PreparedDirectGraphIndex::build_from_graph(graph, expected_merkle_root_hex)?;
    finish_and_open_file_backed_graph(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
        prepared,
        layout,
        graph,
    )
}

/// Open an existing `.kgraph` or build it in a bounded streaming pass from `.kpack`, returning a
/// verified file-backed [`SemanticGraph`].
pub(crate) fn open_or_build_file_backed_graph(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
) -> Result<SemanticGraph, String> {
    if let Ok((backing, aux_meta)) =
        FileBackedGraphStore::open(store_root, pack_path, pack_id, expected_merkle_root_hex)
    {
        let merkle_backing: Arc<dyn MerkleBacking<SemanticNode>> = Arc::clone(&backing) as _;
        let index_backing: Arc<dyn GraphIndexBacking> = backing as _;
        return Ok(
            SemanticGraph::from_file_backed(merkle_backing, index_backing, aux_meta, fast_sha512)
                .with_store_root(store_root),
        );
    }

    build_graph_index_streaming_from_kpack(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
    )?;

    let (backing, aux_meta) =
        FileBackedGraphStore::open(store_root, pack_path, pack_id, expected_merkle_root_hex)?;
    let merkle_backing: Arc<dyn MerkleBacking<SemanticNode>> = Arc::clone(&backing) as _;
    let index_backing: Arc<dyn GraphIndexBacking> = backing as _;
    Ok(
        SemanticGraph::from_file_backed(merkle_backing, index_backing, aux_meta, fast_sha512)
            .with_store_root(store_root),
    )
}

struct BatchNodeRecord {
    loc: NodeLocInfo,
    meta: SemanticNodeMeta,
    effective_file: Option<String>,
    refs: Vec<String>,
    leaf: MerkleShardLeaf,
}

/// Build and atomically persist `.ket/graph/<pack_id>.kgraph` from an authoritative `.kpack`
/// using bounded parallel block batches so peak RAM stays small even on Kibana-scale workspaces.
pub(crate) fn build_graph_index_streaming_from_kpack(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
) -> Result<(), String> {
    build_graph_index_streaming_from_kpack_with_options(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
        8,
        None,
    )
}

/// Build `.kgraph` from `.kpack` with explicit worker cap and cancellation support, returning
/// the opened verified file-backed [`SemanticGraph`].
pub(crate) fn build_and_open_streaming_file_backed_graph(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
    max_workers: usize,
    cancel: Option<&AtomicBool>,
) -> Result<SemanticGraph, String> {
    build_graph_index_streaming_from_kpack_with_options(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
        max_workers,
        cancel,
    )?;
    let (backing, aux_meta) = FileBackedGraphStore::open_after_fresh_build(
        store_root,
        pack_path,
        pack_id,
        expected_merkle_root_hex,
    )?;
    let merkle_backing: Arc<dyn MerkleBacking<SemanticNode>> = Arc::clone(&backing) as _;
    let index_backing: Arc<dyn GraphIndexBacking> = backing as _;
    Ok(
        SemanticGraph::from_file_backed(merkle_backing, index_backing, aux_meta, fast_sha512)
            .with_store_root(store_root),
    )
}

/// Budget- and cancellation-aware streaming `.kgraph` builder from an authoritative `.kpack`.
pub(crate) fn build_graph_index_streaming_from_kpack_with_options(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
    max_workers: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(), String> {
    let layout = read_kpack_layout_for_graph(pack_path, pack_id)?;
    let expected_pack_bytes = decode_sha384_hex(pack_id)?;
    let expected_root_bytes = decode_sha512_hex(expected_merkle_root_hex)?;
    let kpack_file = PositionalFile::open(pack_path)?;

    let t_verify = std::time::Instant::now();
    verify_kpack_streaming_sha384(&kpack_file, &expected_pack_bytes)?;
    ket_core::startup_profile_span("kgraph.verify_kpack_sha384", t_verify, "");
    let t_decode = std::time::Instant::now();

    let mut per_block: Vec<Vec<(u32, u32, [u8; 48])>> = vec![Vec::new(); layout.blocks.len()];
    for entry in &layout.entries {
        per_block[entry.block_idx as usize].push((
            entry.offset_in_block,
            entry.raw_len,
            entry.sha384,
        ));
    }

    let mut node_metas: Vec<(NodeLocInfo, SemanticNodeMeta)> =
        Vec::with_capacity(layout.entries.len());
    let mut by_module: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut rev_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut shard_leaves: Vec<Vec<MerkleShardLeaf>> = (0..256).map(|_| Vec::new()).collect();
    let mut aux_meta = GraphAuxMeta::default();

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(max_workers.clamp(1, 8));

    let block_count = layout.blocks.len();
    let batch_blocks = STREAM_BUILD_BATCH_BLOCKS.min(workers.saturating_mul(2).max(2));
    let mut batch_start = 0usize;
    while batch_start < block_count {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Ingestion cancelled while building graph index".into());
        }
        let batch_end = (batch_start + batch_blocks).min(block_count);
        let mut compressed_batch: Vec<(usize, Vec<u8>, u32)> =
            Vec::with_capacity(batch_end - batch_start);
        for (b_idx, meta) in layout
            .blocks
            .iter()
            .enumerate()
            .take(batch_end)
            .skip(batch_start)
        {
            let comp = kpack_file.read_vec_at(meta.file_offset, meta.compressed_len as usize)?;
            compressed_batch.push((b_idx, comp, meta.uncompressed_len));
        }

        let per_block_ref = &per_block;
        let kpack_flags = layout.flags;
        let decode_one = |(b_idx, comp, uncomp_len): &(usize, Vec<u8>, u32)| -> Result<(Vec<BatchNodeRecord>, GraphAuxMeta), String> {
            let raw_block = decompress_section(kpack_flags, comp, *uncomp_len as usize)?;
            let items = &per_block_ref[*b_idx];
            let mut recs = Vec::with_capacity(items.len());
            let mut local_aux = GraphAuxMeta::default();
            let mut scratch = Vec::with_capacity(8192);
            for &(off, len, expected_sha) in items {
                let s = off as usize;
                let e = s + len as usize;
                let slice = raw_block
                    .get(s..e)
                    .ok_or_else(|| "Corrupt kpack node range".to_string())?;
                if fast_sha384(slice) != expected_sha {
                    return Err("SHA-384 mismatch building graph index".into());
                }
                let mut node: SemanticNode = serde_json::from_slice(slice)
                    .map_err(|err| format!("Corrupt packed node JSON: {err}"))?;
                node.compact();
                let node = hydrate_legacy_binary_asset(store_root, node)?;
                let meta = SemanticNodeMeta::from_node(&node);
                let effective_file = effective_file_path_for_node(&node);
                let mut refs_set = BTreeSet::new();
                for edge in &meta.edges {
                    refs_set.insert(edge.to.as_str().to_owned());
                }
                for r_id in &meta.body_refs {
                    refs_set.insert(r_id.as_str().to_owned());
                }
                let (_, value_digest, entry) =
                    prehash_semantic_node_with_digest(Arc::new(node), &mut scratch, fast_sha512);
                local_aux.record_node(&entry.key, &entry.value);
                recs.push(BatchNodeRecord {
                    loc: NodeLocInfo {
                        block_idx: *b_idx as u32,
                        offset_in_block: off,
                        raw_len: len,
                        sha384: expected_sha,
                    },
                    meta,
                    effective_file,
                    refs: refs_set.into_iter().collect(),
                    leaf: MerkleShardLeaf {
                        key_hash: entry.key_hash,
                        key: entry.key,
                        value_digest,
                        leaf_hash: entry.leaf_hash,
                    },
                });
            }
            Ok((recs, local_aux))
        };

        let batch_outputs = if workers <= 1 || compressed_batch.len() <= 1 {
            compressed_batch
                .iter()
                .map(decode_one)
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let chunk_size = compressed_batch.len().div_ceil(workers);
            std::thread::scope(|scope| {
                let handles: Vec<_> = compressed_batch
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || {
                            chunk
                                .iter()
                                .map(decode_one)
                                .collect::<Result<Vec<_>, _>>()
                        })
                    })
                    .collect();
                let mut all = Vec::with_capacity(compressed_batch.len());
                for h in handles {
                    let part = h
                        .join()
                        .map_err(|_| "Graph index build worker panicked".to_string())??;
                    all.extend(part);
                }
                Ok::<_, String>(all)
            })?
        };

        for (recs, local_aux) in batch_outputs {
            aux_meta.merge(local_aux);
            for rec in recs {
                let id = rec.meta.id.clone();
                by_module
                    .entry(rec.meta.module.as_str().to_owned())
                    .or_default()
                    .push(id.clone());
                if let Some(fp) = rec.effective_file {
                    by_file.entry(fp).or_default().push(id.clone());
                }
                by_name
                    .entry(rec.meta.name.clone())
                    .or_default()
                    .push((id.clone(), rec.meta.language.as_str().to_owned()));
                for target in rec.refs {
                    rev_edges.entry(target).or_default().push(id.clone());
                }
                let byte_idx = rec.leaf.key_hash[0] as usize;
                shard_leaves[byte_idx].push(rec.leaf);
                node_metas.push((rec.loc, rec.meta));
            }
        }
        batch_start = batch_end;
    }

    ket_core::startup_profile_span(
        "kgraph.decode_and_index",
        t_decode,
        &format!("blocks={block_count} nodes={}", node_metas.len()),
    );
    let t_merkle = std::time::Instant::now();
    let mut shard_summaries: Box<[MerkleShardSummary; 256]> =
        vec![MerkleShardSummary::default(); 256]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for (idx, leaves) in shard_leaves.iter().enumerate() {
        if !leaves.is_empty() {
            shard_summaries[idx] = compute_shard_summary_from_leaves(leaves, fast_sha512);
        }
    }
    let computed_root = compute_root_from_shard_summaries(&shard_summaries, fast_sha512);
    if computed_root != expected_root_bytes {
        return Err(format!(
            "Streaming graph index Merkle root mismatch: expected {expected_merkle_root_hex}, got {}",
            hex::encode(computed_root)
        ));
    }

    node_metas.sort_unstable_by(|a, b| a.1.id.cmp(&b.1.id));
    for v in by_module.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for v in by_file.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for v in by_name.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for v in rev_edges.values_mut() {
        v.sort_unstable();
        v.dedup();
    }

    ket_core::startup_profile_span("kgraph.merkle_and_sort", t_merkle, "");
    let t_write = std::time::Instant::now();
    let res = write_kgraph_file(
        store_root,
        pack_id,
        expected_pack_bytes,
        computed_root,
        layout.flags,
        kpack_file.len(),
        &layout.blocks,
        &aux_meta,
        &shard_summaries,
        &node_metas,
        &by_module,
        &by_file,
        &by_name,
        &rev_edges,
        &shard_leaves,
        max_workers,
    );
    ket_core::startup_profile_span("kgraph.write_compress_sync", t_write, "");
    res
}

#[allow(clippy::too_many_arguments)]
fn write_kgraph_file_from_nodes(
    store_root: &Path,
    pack_id: &str,
    pack_id_bytes: [u8; 48],
    merkle_root: [u8; 64],
    kpack_flags: u32,
    kpack_file_len: u64,
    kpack_blocks: &[KpackBlockInfo],
    aux_meta: &GraphAuxMeta,
    shard_summaries: &[MerkleShardSummary; 256],
    node_pairs: &[(NodeLocInfo, &SemanticNode)],
    node_ids: &[Arc<str>],
    langs: &[SharedStr],
    by_module: &BTreeMap<SharedStr, Vec<u32>>,
    by_file: &BTreeMap<SharedStr, Vec<u32>>,
    by_name: &BTreeMap<String, Vec<(u32, u8)>>,
    rev_edges: &BTreeMap<SharedStr, Vec<u32>>,
    shard_leaves: &[Vec<MerkleShardLeaf>],
) -> Result<(), String> {
    let mut meta_ranges: Vec<(String, usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut est_bytes = 4usize;
    for (idx, (_, node)) in node_pairs.iter().enumerate() {
        let item_est = 60 + approx_node_meta_bytes(node);
        if idx > start && est_bytes + item_est > NODE_META_TARGET_BLOCK_BYTES {
            meta_ranges.push((node_pairs[start].1.id.clone(), start, idx));
            start = idx;
            est_bytes = 4;
        }
        est_bytes += item_est;
    }
    if start < node_pairs.len() {
        meta_ranges.push((node_pairs[start].1.id.clone(), start, node_pairs.len()));
    }

    let meta_block_count = meta_ranges.len();
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16);

    let (
        meta_comp_blocks,
        (other_raw_blocks, module_meta, all_modules_idx, file_meta, all_files_idx, name_meta, rev_meta, shard_block_indices),
    ) = std::thread::scope(|scope| {
        let ranges_ref = meta_ranges.as_slice();
        let meta_workers = workers.min(ranges_ref.len().max(1));
        let meta_handle = scope.spawn(move || {
            let encode_range = |(_, s, e): &(String, usize, usize),
                                scratch: &mut Vec<u8>|
             -> Result<(Vec<u8>, u32, [u8; 64]), String> {
                let slice = &node_pairs[*s..*e];
                scratch.clear();
                write_u32_le(scratch, slice.len() as u32);
                for (loc, _) in slice {
                    write_u32_le(scratch, loc.block_idx);
                    write_u32_le(scratch, loc.offset_in_block);
                    write_u32_le(scratch, loc.raw_len);
                    scratch.extend_from_slice(&loc.sha384);
                }
                for (_, node) in slice {
                    write_node_meta_from_node(scratch, node);
                }
                let comp = ket_lang::zstd_compress_block(scratch, KGRAPH_ZSTD_LEVEL)
                    .map_err(|err| format!("Compress graph index block: {err}"))?;
                let sha = fast_sha512(&comp);
                let uncomp_len = u32::try_from(scratch.len())
                    .map_err(|_| "Graph index block exceeds u32 length".to_string())?;
                Ok((comp, uncomp_len, sha))
            };
            if meta_workers <= 1 {
                let mut scratch = Vec::with_capacity(NODE_META_TARGET_BLOCK_BYTES);
                ranges_ref
                    .iter()
                    .map(|r| encode_range(r, &mut scratch))
                    .collect::<Result<Vec<_>, _>>()
            } else {
                let chunk_size = ranges_ref.len().div_ceil(meta_workers);
                std::thread::scope(|s2| {
                    let mut handles = Vec::new();
                    for chunk in ranges_ref.chunks(chunk_size) {
                        handles.push(s2.spawn(move || {
                            let mut scratch = Vec::with_capacity(NODE_META_TARGET_BLOCK_BYTES);
                            chunk
                                .iter()
                                .map(|r| encode_range(r, &mut scratch))
                                .collect::<Result<Vec<_>, _>>()
                        }));
                    }
                    let mut all = Vec::with_capacity(ranges_ref.len());
                    for h in handles {
                        all.extend(
                            h.join()
                                .map_err(|_| "Graph meta encode worker panicked".to_string())??,
                        );
                    }
                    Ok::<_, String>(all)
                })
            }
        });

        let mut other_raw: Vec<Vec<u8>> = Vec::new();
        let module_meta = pack_indexed_key_list_blocks(by_module, node_ids, &mut other_raw);
        let all_modules_idx = if by_module.is_empty() {
            None
        } else {
            let mut buf = Vec::with_capacity(by_module.len() * 32);
            write_u32_le(&mut buf, by_module.len() as u32);
            for m in by_module.keys() {
                write_str_le(&mut buf, m);
            }
            let idx = other_raw.len();
            other_raw.push(buf);
            Some(idx)
        };
        let file_meta = pack_indexed_key_list_blocks(by_file, node_ids, &mut other_raw);
        let all_files_idx = if by_file.is_empty() {
            None
        } else {
            let mut buf = Vec::with_capacity(by_file.len() * 48);
            write_u32_le(&mut buf, by_file.len() as u32);
            for f in by_file.keys() {
                write_str_le(&mut buf, f);
            }
            let idx = other_raw.len();
            other_raw.push(buf);
            Some(idx)
        };
        let name_meta = pack_indexed_name_lang_blocks(by_name, node_ids, langs, &mut other_raw);
        let rev_meta = pack_indexed_key_list_blocks(rev_edges, node_ids, &mut other_raw);
        let mut shard_block_indices: [Option<usize>; 256] = [None; 256];
        for (byte_idx, leaves) in shard_leaves.iter().enumerate() {
            if leaves.is_empty() {
                continue;
            }
            let mut buf = Vec::with_capacity(leaves.len() * 224);
            write_u32_le(&mut buf, leaves.len() as u32);
            for leaf in leaves {
                buf.extend_from_slice(&leaf.key_hash);
                buf.extend_from_slice(&leaf.value_digest);
                buf.extend_from_slice(&leaf.leaf_hash);
                write_str_le(&mut buf, &leaf.key);
            }
            shard_block_indices[byte_idx] = Some(other_raw.len());
            other_raw.push(buf);
        }

        let meta_res = meta_handle
            .join()
            .map_err(|_| "Graph meta coordinator panicked".to_string())??;
        Ok::<_, String>((
            meta_res,
            (
                other_raw,
                module_meta,
                all_modules_idx,
                file_meta,
                all_files_idx,
                name_meta,
                rev_meta,
                shard_block_indices,
            ),
        ))
    })?;

    let compress_one = |raw: &Vec<u8>| -> Result<(Vec<u8>, u32, [u8; 64]), String> {
        let comp = ket_lang::zstd_compress_block(raw, KGRAPH_ZSTD_LEVEL)
            .map_err(|e| format!("Compress graph index block: {e}"))?;
        let sha = fast_sha512(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Graph index block exceeds u32 length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };

    let other_workers = workers.min(other_raw_blocks.len().max(1));
    let other_comp_blocks: Vec<(Vec<u8>, u32, [u8; 64])> = if other_workers <= 1 {
        other_raw_blocks
            .iter()
            .map(compress_one)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let chunk_size = other_raw_blocks.len().div_ceil(other_workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in other_raw_blocks.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    chunk
                        .iter()
                        .map(compress_one)
                        .collect::<Result<Vec<_>, _>>()
                }));
            }
            let mut out = Vec::with_capacity(other_raw_blocks.len());
            for h in handles {
                out.extend(
                    h.join()
                        .map_err(|_| "Graph index compress worker panicked".to_string())??,
                );
            }
            Ok::<_, String>(out)
        })?
    };
    drop(other_raw_blocks);

    let meta_dir_entries: Vec<(String, usize)> = meta_ranges
        .into_iter()
        .enumerate()
        .map(|(i, (first_key, _, _))| (first_key, i))
        .collect();
    let shift_dir = |entries: Vec<(String, usize)>| -> Vec<(String, usize)> {
        entries
            .into_iter()
            .map(|(k, i)| (k, i + meta_block_count))
            .collect()
    };
    let module_meta = shift_dir(module_meta);
    let all_modules_idx = all_modules_idx.map(|i| i + meta_block_count);
    let file_meta = shift_dir(file_meta);
    let all_files_idx = all_files_idx.map(|i| i + meta_block_count);
    let name_meta = shift_dir(name_meta);
    let rev_meta = shift_dir(rev_meta);
    let mut shifted_shards: [Option<usize>; 256] = [None; 256];
    for (slot, idx_opt) in shifted_shards.iter_mut().zip(shard_block_indices) {
        *slot = idx_opt.map(|i| i + meta_block_count);
    }

    let mut comp_blocks = Vec::with_capacity(meta_comp_blocks.len() + other_comp_blocks.len());
    comp_blocks.extend(meta_comp_blocks);
    comp_blocks.extend(other_comp_blocks);

    persist_compressed_kgraph_file(
        store_root,
        pack_id,
        pack_id_bytes,
        merkle_root,
        kpack_flags,
        kpack_file_len,
        kpack_blocks,
        aux_meta,
        shard_summaries,
        node_pairs.len(),
        &meta_dir_entries,
        &module_meta,
        all_modules_idx,
        &file_meta,
        all_files_idx,
        &name_meta,
        &rev_meta,
        &shifted_shards,
        &comp_blocks,
    )
}

#[allow(clippy::too_many_arguments)]
fn persist_compressed_kgraph_file(
    store_root: &Path,
    pack_id: &str,
    pack_id_bytes: [u8; 48],
    merkle_root: [u8; 64],
    kpack_flags: u32,
    kpack_file_len: u64,
    kpack_blocks: &[KpackBlockInfo],
    aux_meta: &GraphAuxMeta,
    shard_summaries: &[MerkleShardSummary; 256],
    node_count: usize,
    meta_dir_entries: &[(String, usize)],
    module_meta: &[(String, usize)],
    all_modules_idx: Option<usize>,
    file_meta: &[(String, usize)],
    all_files_idx: Option<usize>,
    name_meta: &[(String, usize)],
    rev_meta: &[(String, usize)],
    shard_block_indices: &[Option<usize>; 256],
    comp_blocks: &[(Vec<u8>, u32, [u8; 64])],
) -> Result<(), String> {
    let mut header_raw = Vec::with_capacity(64 * 1024);
    let mut rel_offsets = Vec::with_capacity(comp_blocks.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in comp_blocks {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }
    header_raw.extend_from_slice(&pack_id_bytes);
    header_raw.extend_from_slice(&merkle_root);
    write_u32_le(&mut header_raw, kpack_flags);
    write_u64_le(&mut header_raw, kpack_file_len);
    write_u32_le(&mut header_raw, kpack_blocks.len() as u32);
    for kb in kpack_blocks {
        write_u64_le(&mut header_raw, kb.file_offset);
        write_u32_le(&mut header_raw, kb.compressed_len);
        write_u32_le(&mut header_raw, kb.uncompressed_len);
    }
    write_aux_meta(&mut header_raw, aux_meta);
    for s in shard_summaries {
        write_u32_le(&mut header_raw, s.count);
        header_raw.push(u8::from(s.is_single_leaf));
        header_raw.extend_from_slice(&s.content_hash);
    }
    write_keyed_dir(&mut header_raw, meta_dir_entries, &rel_offsets, comp_blocks);
    write_keyed_dir(&mut header_raw, module_meta, &rel_offsets, comp_blocks);
    write_opt_fixed_desc(&mut header_raw, all_modules_idx, &rel_offsets, comp_blocks);
    write_keyed_dir(&mut header_raw, file_meta, &rel_offsets, comp_blocks);
    write_opt_fixed_desc(&mut header_raw, all_files_idx, &rel_offsets, comp_blocks);
    write_keyed_dir(&mut header_raw, name_meta, &rel_offsets, comp_blocks);
    write_keyed_dir(&mut header_raw, rev_meta, &rel_offsets, comp_blocks);
    for &idx_opt in shard_block_indices {
        write_opt_fixed_desc(&mut header_raw, idx_opt, &rel_offsets, comp_blocks);
    }

    let header_comp = ket_lang::zstd_compress_block(&header_raw, KGRAPH_ZSTD_LEVEL)
        .map_err(|e| format!("Compress graph index header: {e}"))?;
    let total_file_len = (KGRAPH_PREAMBLE_LEN + header_comp.len()) as u64 + rel_cur;

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(KGRAPH_MAGIC);
    preamble_prefix[8..12].copy_from_slice(&KGRAPH_SCHEMA_VERSION.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&KGRAPH_FLAG_ZSTD.to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&(node_count as u32).to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(header_comp.len() as u32).to_le_bytes());
    preamble_prefix[24..28].copy_from_slice(&(header_raw.len() as u32).to_le_bytes());
    preamble_prefix[28..32].copy_from_slice(&0u32.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&total_file_len.to_le_bytes());

    let mut h = Sha512::new();
    h.update(preamble_prefix);
    h.update(&header_comp);
    let hdr_sha512: [u8; 64] = h.finalize().into();

    let dir = graph_index_dir(store_root);
    ensure_directory(&dir)?;
    let target_path = graph_index_path(store_root, pack_id);
    if fs::symlink_metadata(&target_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "Refusing to overwrite symlink graph index {}",
            target_path.display()
        ));
    }
    let err = |e: io::Error| format!("Write graph index {}: {e}", target_path.display());
    let tmp = tempfile::Builder::new()
        .prefix(".ket-kgraph-tmp-")
        .tempfile_in(&dir)
        .map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    {
        let mut w = BufWriter::with_capacity(256 * 1024, tmp.as_file());
        w.write_all(&preamble_prefix).map_err(err)?;
        w.write_all(&hdr_sha512).map_err(err)?;
        w.write_all(&header_comp).map_err(err)?;
        for (comp, _, _) in comp_blocks {
            w.write_all(comp).map_err(err)?;
        }
        w.flush().map_err(err)?;
    }
    tmp.as_file().sync_all().map_err(err)?;
    if let Err(e) = tmp.persist(&target_path) {
        if !target_path.is_file() {
            return Err(format!(
                "Persist graph index {}: {}",
                target_path.display(),
                e.error
            ));
        }
    }
    let _ = sync_directory(&dir);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_kgraph_file(
    store_root: &Path,
    pack_id: &str,
    pack_id_bytes: [u8; 48],
    merkle_root: [u8; 64],
    kpack_flags: u32,
    kpack_file_len: u64,
    kpack_blocks: &[KpackBlockInfo],
    aux_meta: &GraphAuxMeta,
    shard_summaries: &[MerkleShardSummary; 256],
    node_metas: &[(NodeLocInfo, SemanticNodeMeta)],
    by_module: &BTreeMap<String, Vec<String>>,
    by_file: &BTreeMap<String, Vec<String>>,
    by_name: &BTreeMap<String, Vec<(String, String)>>,
    rev_edges: &BTreeMap<String, Vec<String>>,
    shard_leaves: &[Vec<MerkleShardLeaf>],
    max_workers: usize,
) -> Result<(), String> {
    let mut raw_blocks: Vec<Vec<u8>> = Vec::new();
    let mut comp_blocks: Vec<(Vec<u8>, u32, [u8; 64])> = Vec::new();

    let compress_one = |raw: &Vec<u8>| -> Result<(Vec<u8>, u32, [u8; 64]), String> {
        let comp = ket_lang::zstd_compress_block(raw, KGRAPH_ZSTD_LEVEL)
            .map_err(|e| format!("Compress graph index block: {e}"))?;
        let sha = fast_sha512(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Graph index block exceeds u32 length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };
    let flush_raw_group = |raw_blocks: &mut Vec<Vec<u8>>,
                           comp_blocks: &mut Vec<(Vec<u8>, u32, [u8; 64])>|
     -> Result<(), String> {
        if raw_blocks.is_empty() {
            return Ok(());
        }
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(max_workers.clamp(1, 16))
            .min(raw_blocks.len());
        if workers <= 1 {
            for raw in raw_blocks.drain(..) {
                comp_blocks.push(compress_one(&raw)?);
            }
        } else {
            let chunk_size = raw_blocks.len().div_ceil(workers);
            let parts = std::thread::scope(|scope| {
                let handles: Vec<_> = raw_blocks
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
                let mut out = Vec::with_capacity(raw_blocks.len());
                for h in handles {
                    let part = h
                        .join()
                        .map_err(|_| "Graph index compress worker panicked".to_string())??;
                    out.extend(part);
                }
                Ok::<_, String>(out)
            })?;
            comp_blocks.extend(parts);
            raw_blocks.clear();
        }
        Ok(())
    };

    let meta_dir_entries = pack_node_meta_blocks(node_metas, &mut raw_blocks);
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;

    let module_base = comp_blocks.len();
    let module_meta: Vec<(String, usize)> = pack_key_list_blocks(by_module, &mut raw_blocks)
        .into_iter()
        .map(|(k, i)| (k, i + module_base))
        .collect();
    let all_modules_idx = if by_module.is_empty() {
        None
    } else {
        let mut buf = Vec::with_capacity(by_module.len() * 32);
        write_u32_le(&mut buf, by_module.len() as u32);
        for m in by_module.keys() {
            write_str_le(&mut buf, m);
        }
        let idx = module_base + raw_blocks.len();
        raw_blocks.push(buf);
        Some(idx)
    };
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;

    let file_base = comp_blocks.len();
    let file_meta: Vec<(String, usize)> = pack_key_list_blocks(by_file, &mut raw_blocks)
        .into_iter()
        .map(|(k, i)| (k, i + file_base))
        .collect();
    let all_files_idx = if by_file.is_empty() {
        None
    } else {
        let mut buf = Vec::with_capacity(by_file.len() * 48);
        write_u32_le(&mut buf, by_file.len() as u32);
        for f in by_file.keys() {
            write_str_le(&mut buf, f);
        }
        let idx = file_base + raw_blocks.len();
        raw_blocks.push(buf);
        Some(idx)
    };
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;

    let name_base = comp_blocks.len();
    let name_meta: Vec<(String, usize)> = pack_name_lang_blocks(by_name, &mut raw_blocks)
        .into_iter()
        .map(|(k, i)| (k, i + name_base))
        .collect();
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;

    let rev_base = comp_blocks.len();
    let rev_meta: Vec<(String, usize)> = pack_key_list_blocks(rev_edges, &mut raw_blocks)
        .into_iter()
        .map(|(k, i)| (k, i + rev_base))
        .collect();
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;

    let shard_base = comp_blocks.len();
    let mut shard_block_indices: [Option<usize>; 256] = [None; 256];
    for (byte_idx, leaves) in shard_leaves.iter().enumerate() {
        if leaves.is_empty() {
            continue;
        }
        let mut buf = Vec::with_capacity(leaves.len() * 224);
        write_u32_le(&mut buf, leaves.len() as u32);
        for leaf in leaves {
            buf.extend_from_slice(&leaf.key_hash);
            buf.extend_from_slice(&leaf.value_digest);
            buf.extend_from_slice(&leaf.leaf_hash);
            write_str_le(&mut buf, &leaf.key);
        }
        shard_block_indices[byte_idx] = Some(shard_base + raw_blocks.len());
        raw_blocks.push(buf);
    }
    flush_raw_group(&mut raw_blocks, &mut comp_blocks)?;
    drop(raw_blocks);

    let mut header_raw = Vec::with_capacity(64 * 1024);
    let mut rel_offsets = Vec::with_capacity(comp_blocks.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_blocks {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }
    header_raw.extend_from_slice(&pack_id_bytes);
    header_raw.extend_from_slice(&merkle_root);
    write_u32_le(&mut header_raw, kpack_flags);
    write_u64_le(&mut header_raw, kpack_file_len);
    write_u32_le(&mut header_raw, kpack_blocks.len() as u32);
    for kb in kpack_blocks {
        write_u64_le(&mut header_raw, kb.file_offset);
        write_u32_le(&mut header_raw, kb.compressed_len);
        write_u32_le(&mut header_raw, kb.uncompressed_len);
    }
    write_aux_meta(&mut header_raw, aux_meta);
    for s in shard_summaries {
        write_u32_le(&mut header_raw, s.count);
        header_raw.push(u8::from(s.is_single_leaf));
        header_raw.extend_from_slice(&s.content_hash);
    }
    write_keyed_dir(&mut header_raw, &meta_dir_entries, &rel_offsets, &comp_blocks);
    write_keyed_dir(&mut header_raw, &module_meta, &rel_offsets, &comp_blocks);
    write_opt_fixed_desc(&mut header_raw, all_modules_idx, &rel_offsets, &comp_blocks);
    write_keyed_dir(&mut header_raw, &file_meta, &rel_offsets, &comp_blocks);
    write_opt_fixed_desc(&mut header_raw, all_files_idx, &rel_offsets, &comp_blocks);
    write_keyed_dir(&mut header_raw, &name_meta, &rel_offsets, &comp_blocks);
    write_keyed_dir(&mut header_raw, &rev_meta, &rel_offsets, &comp_blocks);
    for idx_opt in shard_block_indices {
        write_opt_fixed_desc(&mut header_raw, idx_opt, &rel_offsets, &comp_blocks);
    }

    let header_comp = ket_lang::zstd_compress_block(&header_raw, KGRAPH_ZSTD_LEVEL)
        .map_err(|e| format!("Compress graph index header: {e}"))?;
    let total_file_len = (KGRAPH_PREAMBLE_LEN + header_comp.len()) as u64 + rel_cur;

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(KGRAPH_MAGIC);
    preamble_prefix[8..12].copy_from_slice(&KGRAPH_SCHEMA_VERSION.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&KGRAPH_FLAG_ZSTD.to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&(node_metas.len() as u32).to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(header_comp.len() as u32).to_le_bytes());
    preamble_prefix[24..28].copy_from_slice(&(header_raw.len() as u32).to_le_bytes());
    preamble_prefix[28..32].copy_from_slice(&0u32.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&total_file_len.to_le_bytes());

    let mut h = Sha512::new();
    h.update(preamble_prefix);
    h.update(&header_comp);
    let hdr_sha512: [u8; 64] = h.finalize().into();

    let dir = graph_index_dir(store_root);
    ensure_directory(&dir)?;
    let target_path = graph_index_path(store_root, pack_id);
    if fs::symlink_metadata(&target_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "Refusing to overwrite symlink graph index {}",
            target_path.display()
        ));
    }
    let err = |e: io::Error| format!("Write graph index {}: {e}", target_path.display());
    let tmp = tempfile::Builder::new()
        .prefix(".ket-kgraph-tmp-")
        .tempfile_in(&dir)
        .map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    {
        let mut w = BufWriter::with_capacity(256 * 1024, tmp.as_file());
        w.write_all(&preamble_prefix).map_err(err)?;
        w.write_all(&hdr_sha512).map_err(err)?;
        w.write_all(&header_comp).map_err(err)?;
        for (comp, _, _) in &comp_blocks {
            w.write_all(comp).map_err(err)?;
        }
        w.flush().map_err(err)?;
    }
    tmp.as_file().sync_all().map_err(err)?;
    if let Err(e) = tmp.persist(&target_path) {
        if !target_path.is_file() {
            return Err(format!(
                "Persist graph index {}: {}",
                target_path.display(),
                e.error
            ));
        }
    }
    let _ = sync_directory(&dir);
    Ok(())
}

/// Remove orphaned `.ket/graph/<pack_id>.kgraph` files whose corresponding `.kpack` is absent.
/// Ignores in-use removal errors on Windows so concurrent readers holding old generations remain safe.
pub(crate) fn prune_orphan_graph_indexes(store_root: &Path, live_pack_ids: &BTreeSet<String>) {
    let dir = graph_index_dir(store_root);
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("kgraph") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !live_pack_ids.contains(stem) {
            let _ = fs::remove_file(&path);
        }
    }
}

fn pack_node_meta_blocks(
    items: &[(NodeLocInfo, SemanticNodeMeta)],
    raw_blocks: &mut Vec<Vec<u8>>,
) -> Vec<(String, usize)> {
    let mut dir = Vec::new();
    let mut batch: Vec<&(NodeLocInfo, SemanticNodeMeta)> = Vec::new();
    let mut est_bytes = 4usize;

    let flush = |batch: &mut Vec<&(NodeLocInfo, SemanticNodeMeta)>,
                 raw_blocks: &mut Vec<Vec<u8>>,
                 dir: &mut Vec<(String, usize)>| {
        if batch.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(NODE_META_TARGET_BLOCK_BYTES);
        write_u32_le(&mut buf, batch.len() as u32);
        for (loc, _) in batch.iter() {
            write_u32_le(&mut buf, loc.block_idx);
            write_u32_le(&mut buf, loc.offset_in_block);
            write_u32_le(&mut buf, loc.raw_len);
            buf.extend_from_slice(&loc.sha384);
        }
        for (_, meta) in batch.iter() {
            write_node_meta(&mut buf, meta);
        }
        dir.push((batch[0].1.id.clone(), raw_blocks.len()));
        raw_blocks.push(buf);
        batch.clear();
    };

    for item in items {
        let item_est = 60 + item.1.approx_heap_bytes();
        if !batch.is_empty() && est_bytes + item_est > NODE_META_TARGET_BLOCK_BYTES {
            flush(&mut batch, raw_blocks, &mut dir);
            est_bytes = 4;
        }
        batch.push(item);
        est_bytes += item_est;
    }
    flush(&mut batch, raw_blocks, &mut dir);
    dir
}

const META_FLAG_EXPORTED: u16 = 1 << 0;
const META_FLAG_DEFAULT_EXPORT: u16 = 1 << 1;
const META_FLAG_SPAN_INDEXED: u16 = 1 << 2;
const META_FLAG_BODY_HAS_TEST_ATTR: u16 = 1 << 3;
const META_FLAG_HAS_FILE_PATH: u16 = 1 << 4;
const META_FLAG_HAS_DIRECTIVE: u16 = 1 << 5;
const META_FLAG_HAS_ORDER_RANK: u16 = 1 << 6;
const META_FLAG_HAS_PREVIOUS_NAMES: u16 = 1 << 7;
const META_FLAG_HAS_BEHAVIOR_TAGS: u16 = 1 << 8;
const META_FLAG_HAS_SIG_SPANS: u16 = 1 << 9;
const META_FLAG_HAS_EDGES: u16 = 1 << 10;
const META_FLAG_HAS_EXT_IMPORTS: u16 = 1 << 11;
const META_FLAG_HAS_BODY_REFS: u16 = 1 << 12;
const META_FLAG_HAS_CONFIDENTIALITY: u16 = 1 << 13;
const META_FLAG_HAS_SECRET_META: u16 = 1 << 14;
const META_FLAG_HAS_BLOB_REF: u16 = 1 << 15;

const fn node_kind_to_u8(kind: &NodeKind) -> u8 {
    match kind {
        NodeKind::Function => 0,
        NodeKind::Type => 1,
        NodeKind::Const => 2,
        NodeKind::Class => 3,
        NodeKind::Statement => 4,
        NodeKind::Asset => 5,
        NodeKind::DbTable => 6,
        NodeKind::DbColumn => 7,
        NodeKind::DbMigration => 8,
        NodeKind::HttpRoute => 9,
        NodeKind::TauriCommand => 10,
        NodeKind::GraphQlType => 11,
        NodeKind::GraphQlOperation => 12,
        NodeKind::EnvVar => 13,
        NodeKind::PackageDep => 14,
        NodeKind::Secret => 15,
        NodeKind::ResourceDocument => 16,
        NodeKind::ResourceEntry => 17,
        NodeKind::ResourceSchema => 18,
        NodeKind::Heading => 19,
        NodeKind::Section => 20,
        NodeKind::CodeBlock => 21,
    }
}

fn node_kind_from_u8(v: u8) -> Result<NodeKind, String> {
    match v {
        0 => Ok(NodeKind::Function),
        1 => Ok(NodeKind::Type),
        2 => Ok(NodeKind::Const),
        3 => Ok(NodeKind::Class),
        4 => Ok(NodeKind::Statement),
        5 => Ok(NodeKind::Asset),
        6 => Ok(NodeKind::DbTable),
        7 => Ok(NodeKind::DbColumn),
        8 => Ok(NodeKind::DbMigration),
        9 => Ok(NodeKind::HttpRoute),
        10 => Ok(NodeKind::TauriCommand),
        11 => Ok(NodeKind::GraphQlType),
        12 => Ok(NodeKind::GraphQlOperation),
        13 => Ok(NodeKind::EnvVar),
        14 => Ok(NodeKind::PackageDep),
        15 => Ok(NodeKind::Secret),
        16 => Ok(NodeKind::ResourceDocument),
        17 => Ok(NodeKind::ResourceEntry),
        18 => Ok(NodeKind::ResourceSchema),
        19 => Ok(NodeKind::Heading),
        20 => Ok(NodeKind::Section),
        21 => Ok(NodeKind::CodeBlock),
        _ => Err(format!("Invalid NodeKind tag {v} in graph metadata")),
    }
}

const fn edge_kind_to_u8(kind: &EdgeKind) -> u8 {
    match kind {
        EdgeKind::Calls => 0,
        EdgeKind::UsesType => 1,
        EdgeKind::Reads => 2,
        EdgeKind::Implements => 3,
        EdgeKind::UsesResource => 4,
        EdgeKind::OrderedAfter => 5,
        EdgeKind::EffectNet => 6,
        EdgeKind::EffectDb => 7,
        EdgeKind::EffectFs => 8,
        EdgeKind::EffectEnv => 9,
        EdgeKind::References => 10,
        EdgeKind::DerivedFrom => 11,
    }
}

fn edge_kind_from_u8(v: u8) -> Result<EdgeKind, String> {
    match v {
        0 => Ok(EdgeKind::Calls),
        1 => Ok(EdgeKind::UsesType),
        2 => Ok(EdgeKind::Reads),
        3 => Ok(EdgeKind::Implements),
        4 => Ok(EdgeKind::UsesResource),
        5 => Ok(EdgeKind::OrderedAfter),
        6 => Ok(EdgeKind::EffectNet),
        7 => Ok(EdgeKind::EffectDb),
        8 => Ok(EdgeKind::EffectFs),
        9 => Ok(EdgeKind::EffectEnv),
        10 => Ok(EdgeKind::References),
        11 => Ok(EdgeKind::DerivedFrom),
        _ => Err(format!("Invalid EdgeKind tag {v} in graph metadata")),
    }
}

const fn span_kind_to_u8(kind: SymbolSpanKind) -> u8 {
    match kind {
        SymbolSpanKind::Declaration => 0,
        SymbolSpanKind::Reference => 1,
        SymbolSpanKind::TypeReference => 2,
        SymbolSpanKind::ShorthandProperty => 3,
        SymbolSpanKind::MarkupExpression => 4,
    }
}

fn span_kind_from_u8(v: u8) -> Result<SymbolSpanKind, String> {
    match v {
        0 => Ok(SymbolSpanKind::Declaration),
        1 => Ok(SymbolSpanKind::Reference),
        2 => Ok(SymbolSpanKind::TypeReference),
        3 => Ok(SymbolSpanKind::ShorthandProperty),
        4 => Ok(SymbolSpanKind::MarkupExpression),
        _ => Err(format!("Invalid SymbolSpanKind tag {v} in graph metadata")),
    }
}

const fn span_binding_mode_to_u8(mode: SpanBindingMode) -> u8 {
    match mode {
        SpanBindingMode::Direct => 0,
        SpanBindingMode::ShorthandExpand => 1,
        SpanBindingMode::QualifiedSegment => 2,
    }
}

fn span_binding_mode_from_u8(v: u8) -> Result<SpanBindingMode, String> {
    match v {
        0 => Ok(SpanBindingMode::Direct),
        1 => Ok(SpanBindingMode::ShorthandExpand),
        2 => Ok(SpanBindingMode::QualifiedSegment),
        _ => Err(format!("Invalid SpanBindingMode tag {v} in graph metadata")),
    }
}

const fn conf_mode_to_u8(mode: ConfidentialityMode) -> u8 {
    match mode {
        ConfidentialityMode::Public => 0,
        ConfidentialityMode::BodyOnly => 1,
        ConfidentialityMode::OpaqueScope => 2,
    }
}

fn conf_mode_from_u8(v: u8) -> Result<ConfidentialityMode, String> {
    match v {
        0 => Ok(ConfidentialityMode::Public),
        1 => Ok(ConfidentialityMode::BodyOnly),
        2 => Ok(ConfidentialityMode::OpaqueScope),
        _ => Err(format!(
            "Invalid ConfidentialityMode tag {v} in graph metadata"
        )),
    }
}

const fn secret_kind_to_u8(kind: SecretValueKind) -> u8 {
    match kind {
        SecretValueKind::String => 0,
        SecretValueKind::Url => 1,
        SecretValueKind::Int => 2,
        SecretValueKind::Bool => 3,
        SecretValueKind::Secret => 4,
    }
}

fn secret_kind_from_u8(v: u8) -> Result<SecretValueKind, String> {
    match v {
        0 => Ok(SecretValueKind::String),
        1 => Ok(SecretValueKind::Url),
        2 => Ok(SecretValueKind::Int),
        3 => Ok(SecretValueKind::Bool),
        4 => Ok(SecretValueKind::Secret),
        _ => Err(format!("Invalid SecretValueKind tag {v} in graph metadata")),
    }
}

fn write_opt_str_le(dst: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            dst.push(1);
            write_str_le(dst, s);
        }
        None => dst.push(0),
    }
}

fn read_opt_str_le(r: &mut ByteReader<'_>) -> Result<Option<String>, String> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => r.read_string().map(Some),
        t => Err(format!("Invalid opt string tag {t} in graph metadata")),
    }
}

fn write_str_list_le(dst: &mut Vec<u8>, items: &[String]) {
    write_u32_le(dst, items.len() as u32);
    for s in items {
        write_str_le(dst, s);
    }
}

fn read_str_list_le(r: &mut ByteReader<'_>) -> Result<Vec<String>, String> {
    let len = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(len.min(r.remaining() / 4));
    for _ in 0..len {
        out.push(r.read_string()?);
    }
    Ok(out)
}

fn approx_node_meta_bytes(node: &SemanticNode) -> usize {
    let mut b = 128
        + node.id.len()
        + node.module.len()
        + node.name.len()
        + node.language.len()
        + node.contract.signature.len()
        + node.file_path.as_deref().map_or(0, str::len)
        + node.directive.as_deref().map_or(0, str::len);
    for p in &node.previous_names {
        b += p.len() + 8;
    }
    for t in &node.contract.behavior_tags {
        b += t.len() + 8;
    }
    b += node.contract.signature_spans.len() * 32;
    for e in &node.edges {
        b += e.to.len() + 16;
    }
    for ei in &node.external_imports {
        b += ei.specifier.len() + ei.clause.len() + 16;
    }
    if node.blob_ref.is_some() {
        b += 256;
    }
    if node.secret_metadata.is_some() {
        b += 256;
    }
    b
}

fn write_node_meta_from_node(dst: &mut Vec<u8>, node: &SemanticNode) {
    let confidentiality_mode = node.confidentiality_mode();
    let (confidentiality_scope, confidentiality_envelope_sha512) = match &node.confidentiality {
        Some(c) if c.mode != ConfidentialityMode::Public => (
            Some(c.scope_id.as_str()),
            Some(c.envelope.envelope_sha512.as_str()),
        ),
        _ => (None, None),
    };
    let body_has_test_attr =
        node.body.contains("#[test]") || node.body.contains("#[tokio::test]");
    let body_refs = ket_core::extract_node_refs(node);
    let body_byte_len = u32::try_from(node.body.len()).unwrap_or(u32::MAX);

    let mut flags: u16 = 0;
    if node.exported {
        flags |= META_FLAG_EXPORTED;
    }
    if node.is_default_export {
        flags |= META_FLAG_DEFAULT_EXPORT;
    }
    if node.is_span_indexed() {
        flags |= META_FLAG_SPAN_INDEXED;
    }
    if body_has_test_attr {
        flags |= META_FLAG_BODY_HAS_TEST_ATTR;
    }
    if node.file_path.is_some() {
        flags |= META_FLAG_HAS_FILE_PATH;
    }
    if node.directive.is_some() {
        flags |= META_FLAG_HAS_DIRECTIVE;
    }
    if node.order_rank.is_some() {
        flags |= META_FLAG_HAS_ORDER_RANK;
    }
    if !node.previous_names.is_empty() {
        flags |= META_FLAG_HAS_PREVIOUS_NAMES;
    }
    if !node.contract.behavior_tags.is_empty() {
        flags |= META_FLAG_HAS_BEHAVIOR_TAGS;
    }
    if !node.contract.signature_spans.is_empty() {
        flags |= META_FLAG_HAS_SIG_SPANS;
    }
    if !node.edges.is_empty() {
        flags |= META_FLAG_HAS_EDGES;
    }
    if !node.external_imports.is_empty() {
        flags |= META_FLAG_HAS_EXT_IMPORTS;
    }
    if !body_refs.is_empty() {
        flags |= META_FLAG_HAS_BODY_REFS;
    }
    if confidentiality_mode != ConfidentialityMode::Public {
        flags |= META_FLAG_HAS_CONFIDENTIALITY;
    }
    if node.secret_metadata.is_some() {
        flags |= META_FLAG_HAS_SECRET_META;
    }
    if node.blob_ref.is_some() {
        flags |= META_FLAG_HAS_BLOB_REF;
    }

    write_str_le(dst, &node.id);
    write_str_le(dst, &node.module);
    write_str_le(dst, &node.name);
    write_str_le(dst, &node.language);
    dst.push(node_kind_to_u8(&node.kind));
    dst.extend_from_slice(&flags.to_le_bytes());
    write_u32_le(dst, body_byte_len);
    write_str_le(dst, &node.contract.signature);

    if let Some(ref fp) = node.file_path {
        write_str_le(dst, fp);
    }
    if let Some(ref d) = node.directive {
        write_str_le(dst, d);
    }
    if let Some(rank) = node.order_rank {
        dst.extend_from_slice(&rank.to_le_bytes());
    }
    if !node.previous_names.is_empty() {
        write_str_list_le(dst, &node.previous_names);
    }
    if !node.contract.behavior_tags.is_empty() {
        write_str_list_le(dst, &node.contract.behavior_tags);
    }
    if !node.contract.signature_spans.is_empty() {
        write_u32_le(dst, node.contract.signature_spans.len() as u32);
        for s in &node.contract.signature_spans {
            write_u32_le(dst, s.start as u32);
            write_u32_le(dst, s.end as u32);
            match &s.target {
                SymbolRefTarget::SelfDecl => dst.push(0),
                SymbolRefTarget::Node { node_id } => {
                    dst.push(1);
                    write_str_le(dst, node_id);
                }
            }
            dst.push(span_kind_to_u8(s.kind));
            dst.push(span_binding_mode_to_u8(s.binding_mode));
        }
    }
    if !node.edges.is_empty() {
        write_u32_le(dst, node.edges.len() as u32);
        for e in &node.edges {
            write_str_le(dst, &e.to);
            dst.push(edge_kind_to_u8(&e.kind));
        }
    }
    if !node.external_imports.is_empty() {
        write_u32_le(dst, node.external_imports.len() as u32);
        for ei in &node.external_imports {
            write_str_le(dst, &ei.specifier);
            write_str_le(dst, &ei.clause);
            dst.push(u8::from(ei.is_type_only));
        }
    }
    if !body_refs.is_empty() {
        write_str_list_le(dst, &body_refs);
    }
    if confidentiality_mode != ConfidentialityMode::Public {
        dst.push(conf_mode_to_u8(confidentiality_mode));
        write_opt_str_le(dst, confidentiality_scope);
        write_opt_str_le(dst, confidentiality_envelope_sha512);
    }
    if let Some(ref raw_sm) = node.secret_metadata {
        let sm = ket_core::SecretMetaSummary::from_secret_metadata(raw_sm);
        write_str_le(dst, &sm.key_name);
        dst.push(secret_kind_to_u8(sm.value_kind));
        write_str_le(dst, &sm.scope_id);
        write_str_list_le(dst, &sm.required_envs);
        write_str_list_le(dst, &sm.configured_envs);
        match sm.rotation_ttl_secs {
            Some(ttl) => {
                dst.push(1);
                write_u64_le(dst, ttl);
            }
            None => dst.push(0),
        }
        write_opt_str_le(dst, sm.default_value.as_deref());
        dst.push(u8::from(sm.client_exposed));
        write_opt_str_le(dst, sm.description.as_deref());
    }
    if let Some(ref br) = node.blob_ref {
        write_str_le(dst, &br.sha512);
        write_u64_le(dst, br.byte_len);
        write_str_le(dst, &br.media_type);
        write_str_le(dst, &br.tree_root);
        write_str_le(dst, &br.codec_id);
        write_opt_str_le(dst, br.chunk_manifest.as_deref());
    }
}

fn write_node_meta(dst: &mut Vec<u8>, m: &SemanticNodeMeta) {
    let mut flags: u16 = 0;
    if m.exported {
        flags |= META_FLAG_EXPORTED;
    }
    if m.is_default_export {
        flags |= META_FLAG_DEFAULT_EXPORT;
    }
    if m.span_indexed {
        flags |= META_FLAG_SPAN_INDEXED;
    }
    if m.body_has_test_attr {
        flags |= META_FLAG_BODY_HAS_TEST_ATTR;
    }
    if m.file_path.is_some() {
        flags |= META_FLAG_HAS_FILE_PATH;
    }
    if m.directive.is_some() {
        flags |= META_FLAG_HAS_DIRECTIVE;
    }
    if m.order_rank.is_some() {
        flags |= META_FLAG_HAS_ORDER_RANK;
    }
    if !m.previous_names.is_empty() {
        flags |= META_FLAG_HAS_PREVIOUS_NAMES;
    }
    if !m.contract.behavior_tags.is_empty() {
        flags |= META_FLAG_HAS_BEHAVIOR_TAGS;
    }
    if !m.contract.signature_spans.is_empty() {
        flags |= META_FLAG_HAS_SIG_SPANS;
    }
    if !m.edges.is_empty() {
        flags |= META_FLAG_HAS_EDGES;
    }
    if !m.external_imports.is_empty() {
        flags |= META_FLAG_HAS_EXT_IMPORTS;
    }
    if !m.body_refs.is_empty() {
        flags |= META_FLAG_HAS_BODY_REFS;
    }
    if m.confidentiality_mode != ConfidentialityMode::Public {
        flags |= META_FLAG_HAS_CONFIDENTIALITY;
    }
    if m.secret_meta.is_some() {
        flags |= META_FLAG_HAS_SECRET_META;
    }
    if m.blob_ref.is_some() {
        flags |= META_FLAG_HAS_BLOB_REF;
    }

    write_str_le(dst, &m.id);
    write_str_le(dst, &m.module);
    write_str_le(dst, &m.name);
    write_str_le(dst, &m.language);
    dst.push(node_kind_to_u8(&m.kind));
    dst.extend_from_slice(&flags.to_le_bytes());
    write_u32_le(dst, m.body_byte_len);
    write_str_le(dst, &m.contract.signature);

    if let Some(ref fp) = m.file_path {
        write_str_le(dst, fp);
    }
    if let Some(ref d) = m.directive {
        write_str_le(dst, d);
    }
    if let Some(rank) = m.order_rank {
        dst.extend_from_slice(&rank.to_le_bytes());
    }
    if !m.previous_names.is_empty() {
        write_str_list_le(dst, &m.previous_names);
    }
    if !m.contract.behavior_tags.is_empty() {
        write_str_list_le(dst, &m.contract.behavior_tags);
    }
    if !m.contract.signature_spans.is_empty() {
        write_u32_le(dst, m.contract.signature_spans.len() as u32);
        for s in &m.contract.signature_spans {
            write_u32_le(dst, s.start as u32);
            write_u32_le(dst, s.end as u32);
            match &s.target {
                SymbolRefTarget::SelfDecl => dst.push(0),
                SymbolRefTarget::Node { node_id } => {
                    dst.push(1);
                    write_str_le(dst, node_id);
                }
            }
            dst.push(span_kind_to_u8(s.kind));
            dst.push(span_binding_mode_to_u8(s.binding_mode));
        }
    }
    if !m.edges.is_empty() {
        write_u32_le(dst, m.edges.len() as u32);
        for e in &m.edges {
            write_str_le(dst, &e.to);
            dst.push(edge_kind_to_u8(&e.kind));
        }
    }
    if !m.external_imports.is_empty() {
        write_u32_le(dst, m.external_imports.len() as u32);
        for ei in &m.external_imports {
            write_str_le(dst, &ei.specifier);
            write_str_le(dst, &ei.clause);
            dst.push(u8::from(ei.is_type_only));
        }
    }
    if !m.body_refs.is_empty() {
        write_shared_str_list_le(dst, &m.body_refs);
    }
    if m.confidentiality_mode != ConfidentialityMode::Public {
        dst.push(conf_mode_to_u8(m.confidentiality_mode));
        write_opt_str_le(dst, m.confidentiality_scope.as_deref());
        write_opt_str_le(dst, m.confidentiality_envelope_sha512.as_deref());
    }
    if let Some(ref sm) = m.secret_meta {
        write_str_le(dst, &sm.key_name);
        dst.push(secret_kind_to_u8(sm.value_kind));
        write_str_le(dst, &sm.scope_id);
        write_str_list_le(dst, &sm.required_envs);
        write_str_list_le(dst, &sm.configured_envs);
        match sm.rotation_ttl_secs {
            Some(ttl) => {
                dst.push(1);
                write_u64_le(dst, ttl);
            }
            None => dst.push(0),
        }
        write_opt_str_le(dst, sm.default_value.as_deref());
        dst.push(u8::from(sm.client_exposed));
        write_opt_str_le(dst, sm.description.as_deref());
    }
    if let Some(ref br) = m.blob_ref {
        write_str_le(dst, &br.sha512);
        write_u64_le(dst, br.byte_len);
        write_str_le(dst, &br.media_type);
        write_str_le(dst, &br.tree_root);
        write_str_le(dst, &br.codec_id);
        write_opt_str_le(dst, br.chunk_manifest.as_deref());
    }
}

fn write_shared_str_list_le(dst: &mut Vec<u8>, items: &[SharedStr]) {
    write_u32_le(dst, items.len() as u32);
    for s in items {
        write_str_le(dst, s);
    }
}

fn read_node_meta_interned(
    r: &mut ByteReader<'_>,
    interner: &mut ScopedNodeInterner,
) -> Result<SemanticNodeMeta, String> {
    let id = r.read_string()?;
    let module = interner.intern_module(r.read_str()?);
    let name = r.read_string()?;
    let language = interner.intern_language(r.read_str()?);
    let kind = node_kind_from_u8(r.read_u8()?)?;
    let flags = u16::from_le_bytes(r.read_fixed::<2>()?);
    let body_byte_len = r.read_u32()?;
    let signature = r.read_string()?;

    let file_path = if (flags & META_FLAG_HAS_FILE_PATH) != 0 {
        Some(interner.intern_file_path(r.read_str()?))
    } else {
        None
    };
    let directive = if (flags & META_FLAG_HAS_DIRECTIVE) != 0 {
        Some(interner.intern_short_token(r.read_str()?))
    } else {
        None
    };
    let order_rank = if (flags & META_FLAG_HAS_ORDER_RANK) != 0 {
        Some(i64::from_le_bytes(r.read_fixed::<8>()?))
    } else {
        None
    };
    let previous_names = if (flags & META_FLAG_HAS_PREVIOUS_NAMES) != 0 {
        read_str_list_le(r)?
    } else {
        Vec::new()
    };
    let behavior_tags = if (flags & META_FLAG_HAS_BEHAVIOR_TAGS) != 0 {
        read_str_list_le(r)?
    } else {
        Vec::new()
    };
    let signature_spans = if (flags & META_FLAG_HAS_SIG_SPANS) != 0 {
        let len = r.read_u32()? as usize;
        let mut spans = Vec::with_capacity(len.min(r.remaining() / 8));
        for _ in 0..len {
            let start = r.read_u32()? as usize;
            let end = r.read_u32()? as usize;
            let target = match r.read_u8()? {
                0 => SymbolRefTarget::SelfDecl,
                1 => SymbolRefTarget::Node {
                    node_id: interner.intern_node_id(r.read_str()?),
                },
                t => return Err(format!("Invalid SymbolRefTarget tag {t} in graph metadata")),
            };
            let span_kind = span_kind_from_u8(r.read_u8()?)?;
            let binding_mode = span_binding_mode_from_u8(r.read_u8()?)?;
            spans.push(SymbolSpanRef {
                start,
                end,
                target,
                kind: span_kind,
                binding_mode,
            });
        }
        spans
    } else {
        Vec::new()
    };
    let edges = if (flags & META_FLAG_HAS_EDGES) != 0 {
        let len = r.read_u32()? as usize;
        let mut out = Vec::with_capacity(len.min(r.remaining() / 5));
        for _ in 0..len {
            let to = interner.intern_node_id(r.read_str()?);
            let ek = edge_kind_from_u8(r.read_u8()?)?;
            out.push(Edge { to, kind: ek });
        }
        out
    } else {
        Vec::new()
    };
    let external_imports = if (flags & META_FLAG_HAS_EXT_IMPORTS) != 0 {
        let len = r.read_u32()? as usize;
        let mut out = Vec::with_capacity(len.min(r.remaining() / 9));
        for _ in 0..len {
            let specifier = interner.intern_import_str(r.read_str()?);
            let clause = interner.intern_import_str(r.read_str()?);
            let is_type_only = r.read_u8()? != 0;
            out.push(ExternalImport {
                specifier,
                clause,
                is_type_only,
            });
        }
        interner.intern_external_imports_vec(out)
    } else {
        SharedExternalImports::empty()
    };
    let body_refs = if (flags & META_FLAG_HAS_BODY_REFS) != 0 {
        let len = r.read_u32()? as usize;
        let mut out = Vec::with_capacity(len.min(r.remaining() / 4));
        for _ in 0..len {
            out.push(interner.intern_node_id(r.read_str()?));
        }
        out
    } else {
        Vec::new()
    };
    let (confidentiality_mode, confidentiality_scope, confidentiality_envelope_sha512) =
        if (flags & META_FLAG_HAS_CONFIDENTIALITY) != 0 {
            let mode = conf_mode_from_u8(r.read_u8()?)?;
            let scope = read_opt_str_le(r)?;
            let sha = read_opt_str_le(r)?;
            (mode, scope, sha)
        } else {
            (ConfidentialityMode::Public, None, None)
        };
    let secret_meta = if (flags & META_FLAG_HAS_SECRET_META) != 0 {
        let key_name = r.read_string()?;
        let value_kind = secret_kind_from_u8(r.read_u8()?)?;
        let scope_id = r.read_string()?;
        let required_envs = read_str_list_le(r)?;
        let configured_envs = read_str_list_le(r)?;
        let rotation_ttl_secs = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_u64()?),
            t => return Err(format!("Invalid ttl tag {t} in graph metadata")),
        };
        let default_value = read_opt_str_le(r)?;
        let client_exposed = r.read_u8()? != 0;
        let description = read_opt_str_le(r)?;
        Some(Box::new(SecretMetaSummary {
            key_name,
            value_kind,
            scope_id,
            required_envs,
            configured_envs,
            rotation_ttl_secs,
            default_value,
            client_exposed,
            description,
        }))
    } else {
        None
    };
    let blob_ref = if (flags & META_FLAG_HAS_BLOB_REF) != 0 {
        let sha512 = r.read_string()?;
        let byte_len = r.read_u64()?;
        let media_type = r.read_string()?;
        let tree_root = r.read_string()?;
        let codec_id = r.read_string()?;
        let chunk_manifest = read_opt_str_le(r)?;
        Some(Box::new(BlobRef {
            sha512,
            byte_len,
            media_type,
            tree_root,
            codec_id,
            chunk_manifest,
        }))
    } else {
        None
    };

    Ok(SemanticNodeMeta {
        id,
        module,
        kind,
        name,
        language,
        file_path,
        directive,
        order_rank,
        previous_names,
        exported: (flags & META_FLAG_EXPORTED) != 0,
        is_default_export: (flags & META_FLAG_DEFAULT_EXPORT) != 0,
        contract: Contract {
            signature,
            behavior_tags,
            signature_spans,
        },
        edges,
        external_imports,
        span_indexed: (flags & META_FLAG_SPAN_INDEXED) != 0,
        body_refs,
        body_has_test_attr: (flags & META_FLAG_BODY_HAS_TEST_ATTR) != 0,
        body_byte_len,
        confidentiality_mode,
        confidentiality_scope,
        confidentiality_envelope_sha512,
        secret_meta,
        blob_ref,
    })
}

fn pack_indexed_key_list_blocks(
    map: &BTreeMap<SharedStr, Vec<u32>>,
    node_ids: &[Arc<str>],
    raw_blocks: &mut Vec<Vec<u8>>,
) -> Vec<(String, usize)> {
    let mut meta = Vec::new();
    let mut cur_entries: Vec<(&str, &[u32])> = Vec::new();
    let mut cur_est = 4usize;

    let flush = |entries: &mut Vec<(&str, &[u32])>,
                 raw_blocks: &mut Vec<Vec<u8>>,
                 meta: &mut Vec<(String, usize)>| {
        if entries.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(INDEX_TARGET_BLOCK_BYTES);
        write_u32_le(&mut buf, entries.len() as u32);
        for (k, vals) in entries.iter() {
            write_str_le(&mut buf, k);
            write_u32_le(&mut buf, vals.len() as u32);
            for &idx in *vals {
                write_str_le(&mut buf, &node_ids[idx as usize]);
            }
        }
        meta.push((entries[0].0.to_owned(), raw_blocks.len()));
        raw_blocks.push(buf);
        entries.clear();
    };

    for (k, vals) in map {
        let est = 8
            + k.len()
            + vals
                .iter()
                .map(|&idx| 4 + node_ids[idx as usize].len())
                .sum::<usize>();
        if !cur_entries.is_empty() && cur_est + est > INDEX_TARGET_BLOCK_BYTES {
            flush(&mut cur_entries, raw_blocks, &mut meta);
            cur_est = 4;
        }
        cur_entries.push((k.as_str(), vals.as_slice()));
        cur_est += est;
    }
    flush(&mut cur_entries, raw_blocks, &mut meta);
    meta
}

fn pack_indexed_name_lang_blocks(
    map: &BTreeMap<String, Vec<(u32, u8)>>,
    node_ids: &[Arc<str>],
    global_langs: &[SharedStr],
    raw_blocks: &mut Vec<Vec<u8>>,
) -> Vec<(String, usize)> {
    let mut meta = Vec::new();
    let mut cur_entries: Vec<(&str, &[(u32, u8)])> = Vec::new();
    let mut cur_est = 4usize;

    let flush = |entries: &mut Vec<(&str, &[(u32, u8)])>,
                 raw_blocks: &mut Vec<Vec<u8>>,
                 meta: &mut Vec<(String, usize)>| {
        if entries.is_empty() {
            return;
        }
        let mut local_langs: Vec<&str> = Vec::new();
        let mut global_to_local: [u8; 256] = [u8::MAX; 256];
        for (_, vals) in entries.iter() {
            for &(_, gl) in *vals {
                let g = usize::from(gl);
                if global_to_local[g] == u8::MAX {
                    let local_idx = u8::try_from(local_langs.len()).unwrap_or(u8::MAX);
                    local_langs.push(global_langs[g].as_str());
                    global_to_local[g] = local_idx;
                }
            }
        }
        let mut buf = Vec::with_capacity(INDEX_TARGET_BLOCK_BYTES);
        write_u32_le(&mut buf, local_langs.len() as u32);
        for lang in &local_langs {
            write_str_le(&mut buf, lang);
        }
        write_u32_le(&mut buf, entries.len() as u32);
        for (k, vals) in entries.iter() {
            write_str_le(&mut buf, k);
            write_u32_le(&mut buf, vals.len() as u32);
            for &(idx, gl) in *vals {
                write_str_le(&mut buf, &node_ids[idx as usize]);
                buf.push(global_to_local[usize::from(gl)]);
            }
        }
        meta.push((entries[0].0.to_owned(), raw_blocks.len()));
        raw_blocks.push(buf);
        entries.clear();
    };

    for (k, vals) in map {
        let est = 8
            + k.len()
            + vals
                .iter()
                .map(|&(idx, _)| 5 + node_ids[idx as usize].len())
                .sum::<usize>();
        if !cur_entries.is_empty() && cur_est + est > INDEX_TARGET_BLOCK_BYTES {
            flush(&mut cur_entries, raw_blocks, &mut meta);
            cur_est = 4;
        }
        cur_entries.push((k.as_str(), vals.as_slice()));
        cur_est += est;
    }
    flush(&mut cur_entries, raw_blocks, &mut meta);
    meta
}

fn pack_key_list_blocks(
    map: &BTreeMap<String, Vec<String>>,
    raw_blocks: &mut Vec<Vec<u8>>,
) -> Vec<(String, usize)> {
    let mut meta = Vec::new();
    let mut cur_entries: Vec<(&String, &Vec<String>)> = Vec::new();
    let mut cur_est = 4usize;

    let flush = |entries: &mut Vec<(&String, &Vec<String>)>,
                 raw_blocks: &mut Vec<Vec<u8>>,
                 meta: &mut Vec<(String, usize)>| {
        if entries.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(INDEX_TARGET_BLOCK_BYTES);
        write_u32_le(&mut buf, entries.len() as u32);
        for (k, vals) in entries.iter() {
            write_str_le(&mut buf, k);
            write_u32_le(&mut buf, vals.len() as u32);
            for v in *vals {
                write_str_le(&mut buf, v);
            }
        }
        meta.push((entries[0].0.clone(), raw_blocks.len()));
        raw_blocks.push(buf);
        entries.clear();
    };

    for (k, vals) in map {
        let est = 8 + k.len() + vals.iter().map(|v| 4 + v.len()).sum::<usize>();
        if !cur_entries.is_empty() && cur_est + est > INDEX_TARGET_BLOCK_BYTES {
            flush(&mut cur_entries, raw_blocks, &mut meta);
            cur_est = 4;
        }
        cur_entries.push((k, vals));
        cur_est += est;
    }
    flush(&mut cur_entries, raw_blocks, &mut meta);
    meta
}

fn pack_name_lang_blocks(
    map: &BTreeMap<String, Vec<(String, String)>>,
    raw_blocks: &mut Vec<Vec<u8>>,
) -> Vec<(String, usize)> {
    let mut meta = Vec::new();
    let mut cur_entries: Vec<(&str, &[(String, String)])> = Vec::new();
    let mut cur_est = 4usize;

    let flush = |entries: &mut Vec<(&str, &[(String, String)])>,
                 raw_blocks: &mut Vec<Vec<u8>>,
                 meta: &mut Vec<(String, usize)>| {
        if entries.is_empty() {
            return;
        }
        let mut langs: Vec<&str> = Vec::new();
        let mut lang_map: HashMap<&str, u8> = HashMap::new();
        for (_, vals) in entries.iter() {
            for (_, lang) in *vals {
                if !lang_map.contains_key(lang.as_str()) {
                    let idx = u8::try_from(langs.len()).unwrap_or(u8::MAX);
                    langs.push(lang.as_str());
                    lang_map.insert(lang.as_str(), idx);
                }
            }
        }
        let mut buf = Vec::with_capacity(INDEX_TARGET_BLOCK_BYTES);
        write_u32_le(&mut buf, langs.len() as u32);
        for lang in &langs {
            write_str_le(&mut buf, lang);
        }
        write_u32_le(&mut buf, entries.len() as u32);
        for (k, vals) in entries.iter() {
            write_str_le(&mut buf, k);
            write_u32_le(&mut buf, vals.len() as u32);
            for (v, lang) in *vals {
                write_str_le(&mut buf, v);
                buf.push(lang_map[lang.as_str()]);
            }
        }
        meta.push((entries[0].0.to_owned(), raw_blocks.len()));
        raw_blocks.push(buf);
        entries.clear();
    };

    for (k, vals) in map {
        let est = 8
            + k.len()
            + vals.iter().map(|(v, _)| 5 + v.len()).sum::<usize>();
        if !cur_entries.is_empty() && cur_est + est > INDEX_TARGET_BLOCK_BYTES {
            flush(&mut cur_entries, raw_blocks, &mut meta);
            cur_est = 4;
        }
        cur_entries.push((k.as_str(), vals.as_slice()));
        cur_est += est;
    }
    flush(&mut cur_entries, raw_blocks, &mut meta);
    meta
}

fn decode_sha512_hex(hex_str: &str) -> Result<[u8; 64], String> {
    if hex_str.len() != 128 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid SHA-512 hex digest '{hex_str}'"));
    }
    let decoded = hex::decode(hex_str).map_err(|e| format!("Invalid SHA-512 hex: {e}"))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn decompress_section(flags: u32, compressed: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > MAX_KGRAPH_BLOCK_UNCOMP_BYTES {
        return Err("Section exceeds maximum uncompressed block size".into());
    }
    if (flags & KGRAPH_FLAG_ZSTD) != 0 {
        let out = ket_lang::zstd_decompress_block(compressed, expected_len)
            .map_err(|e| format!("Corrupt zstd section: {e}"))?;
        if out.len() != expected_len {
            return Err("Decompressed section length mismatch".into());
        }
        Ok(out)
    } else {
        if compressed.len() != expected_len {
            return Err("Raw section length mismatch".into());
        }
        Ok(compressed.to_vec())
    }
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

fn write_arc_str_vec(dst: &mut Vec<u8>, items: &[Arc<str>]) {
    let mut uniq: BTreeSet<&str> = BTreeSet::new();
    for s in items {
        uniq.insert(s);
    }
    write_u32_le(dst, uniq.len() as u32);
    for s in uniq {
        write_str_le(dst, s);
    }
}

fn write_aux_meta(dst: &mut Vec<u8>, aux: &GraphAuxMeta) {
    write_arc_str_vec(dst, &aux.restricted_nodes);
    write_arc_str_vec(dst, &aux.secret_nodes);
    write_arc_str_vec(dst, &aux.plugin_contract_nodes);
    write_arc_str_vec(dst, &aux.polyglot_resources);
    write_arc_str_vec(dst, &aux.nodes_with_assumptions);
    let mut sorted_map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (k, vs) in &aux.by_assumed_resource {
        let entry = sorted_map.entry(k.as_str()).or_default();
        for v in vs {
            entry.insert(v);
        }
    }
    write_u32_le(dst, sorted_map.len() as u32);
    for (k, vs) in sorted_map {
        write_str_le(dst, k);
        write_u32_le(dst, vs.len() as u32);
        for v in vs {
            write_str_le(dst, v);
        }
    }
}

fn write_keyed_dir(
    dst: &mut Vec<u8>,
    meta: &[(String, usize)],
    offsets: &[u64],
    comp_blocks: &[(Vec<u8>, u32, [u8; 64])],
) {
    write_u32_le(dst, meta.len() as u32);
    for (first_key, idx) in meta {
        let (comp, uncomp_len, sha) = &comp_blocks[*idx];
        write_str_le(dst, first_key);
        write_u64_le(dst, offsets[*idx]);
        write_u32_le(dst, comp.len() as u32);
        write_u32_le(dst, *uncomp_len);
        dst.extend_from_slice(sha);
    }
}

fn write_opt_fixed_desc(
    dst: &mut Vec<u8>,
    idx_opt: Option<usize>,
    offsets: &[u64],
    comp_blocks: &[(Vec<u8>, u32, [u8; 64])],
) {
    if let Some(idx) = idx_opt {
        let (comp, uncomp_len, sha) = &comp_blocks[idx];
        dst.push(1);
        write_u64_le(dst, offsets[idx]);
        write_u32_le(dst, comp.len() as u32);
        write_u32_le(dst, *uncomp_len);
        dst.extend_from_slice(sha);
    } else {
        dst.push(0);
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
            .ok_or_else(|| "Graph index integer overflow".to_string())?;
        if end > self.buf.len() {
            return Err("Unexpected EOF in graph index".into());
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

    fn read_str(&mut self) -> Result<&'a str, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8 in graph index".to_string())
    }

    fn read_string(&mut self) -> Result<String, String> {
        self.read_str().map(str::to_owned)
    }
}

fn read_arc_str_vec(r: &mut ByteReader<'_>) -> Result<Vec<Arc<str>>, String> {
    let len = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(len.min(r.remaining() / 4));
    for _ in 0..len {
        out.push(Arc::from(r.read_str()?));
    }
    Ok(out)
}

fn read_aux_meta(r: &mut ByteReader<'_>) -> Result<GraphAuxMeta, String> {
    let restricted_nodes = read_arc_str_vec(r)?;
    let secret_nodes = read_arc_str_vec(r)?;
    let plugin_contract_nodes = read_arc_str_vec(r)?;
    let polyglot_resources = read_arc_str_vec(r)?;
    let nodes_with_assumptions = read_arc_str_vec(r)?;
    let map_len = r.read_u32()? as usize;
    let mut by_assumed_resource = HashMap::with_capacity(map_len.min(4096));
    for _ in 0..map_len {
        let k = r.read_string()?;
        let vs = read_arc_str_vec(r)?;
        by_assumed_resource.insert(k, vs);
    }
    Ok(GraphAuxMeta {
        by_assumed_resource,
        nodes_with_assumptions,
        polyglot_resources,
        restricted_nodes,
        secret_nodes,
        plugin_contract_nodes,
    })
}

fn read_keyed_dir(
    r: &mut ByteReader<'_>,
    data_start: u64,
    file_len: u64,
) -> Result<KeyedBlockDir, String> {
    let count = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(count.min(65_536));
    let mut arena_builder = CompactStrArenaBuilder::with_capacity(count.min(65_536) * 48);
    let mut prev: Option<&str> = None;
    for _ in 0..count {
        let first_key_str = r.read_str()?;
        if let Some(p) = prev {
            if first_key_str <= p {
                return Err("Graph index directory keys are not strictly sorted".into());
            }
        }
        prev = Some(first_key_str);
        let first_key = arena_builder.push(first_key_str)?;
        let rel_offset = r.read_u64()?;
        let comp_len = r.read_u32()?;
        let uncomp_len = r.read_u32()?;
        let sha512 = r.read_fixed::<64>()?;
        let file_offset = data_start
            .checked_add(rel_offset)
            .ok_or_else(|| "Graph block offset overflow".to_string())?;
        let end = file_offset
            .checked_add(u64::from(comp_len))
            .ok_or_else(|| "Graph block offset overflow".to_string())?;
        if end > file_len {
            return Err("Graph index block offset out of bounds".into());
        }
        if uncomp_len as usize > MAX_KGRAPH_BLOCK_UNCOMP_BYTES {
            return Err("Graph index block exceeds maximum uncompressed size".into());
        }
        out.push(KeyedBlockEntry {
            first_key,
            file_offset,
            comp_len,
            uncomp_len,
            sha512,
        });
    }
    Ok(KeyedBlockDir {
        arena: arena_builder.finish(),
        entries: out.into_boxed_slice(),
    })
}

fn read_opt_fixed_desc(
    r: &mut ByteReader<'_>,
    data_start: u64,
    file_len: u64,
) -> Result<Option<FixedBlockDesc>, String> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => {
            let rel_offset = r.read_u64()?;
            let comp_len = r.read_u32()?;
            let uncomp_len = r.read_u32()?;
            let sha512 = r.read_fixed::<64>()?;
            let file_offset = data_start
                .checked_add(rel_offset)
                .ok_or_else(|| "Graph block offset overflow".to_string())?;
            let end = file_offset
                .checked_add(u64::from(comp_len))
                .ok_or_else(|| "Graph block offset overflow".to_string())?;
            if end > file_len {
                return Err("Graph index block offset out of bounds".into());
            }
            if uncomp_len as usize > MAX_KGRAPH_BLOCK_UNCOMP_BYTES {
                return Err("Graph index block exceeds maximum uncompressed size".into());
            }
            Ok(Some(FixedBlockDesc {
                file_offset,
                comp_len,
                uncomp_len,
                sha512,
            }))
        }
        tag => Err(format!("Invalid optional block tag {tag} in graph index")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Manual profiler for real repositories; set KET_PROFILE_WORKSPACE=/path/to/repo"]
    fn profile_kpack_decoded_node_body_breakdown() {
        let ws_dir = PathBuf::from(
            std::env::var("KET_PROFILE_WORKSPACE")
                .expect("set KET_PROFILE_WORKSPACE to a workspace containing .ket/objects/packs"),
        );
        let packs_dir = ws_dir.join(".ket/objects/packs");
        let mut kpacks: Vec<PathBuf> = fs::read_dir(&packs_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("kpack"))
            .collect();
        kpacks.sort();
        assert!(
            !kpacks.is_empty(),
            "no .kpack found in {}",
            packs_dir.display()
        );

        let mut total_nodes = 0u64;
        let mut total_raw_json_bytes = 0u64;
        let mut total_body_bytes = 0u64;
        let mut total_spans_bytes = 0u64;
        let mut total_trivia_bytes = 0u64;
        let mut total_layout_bytes = 0u64;
        let mut total_assumptions_bytes = 0u64;
        let mut total_meta_heap_bytes = 0u64;
        let mut total_node_heap_bytes = 0u64;
        let mut by_lang: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();

        for pack in &kpacks {
            let pack_id = pack.file_stem().unwrap().to_str().unwrap();
            let layout = read_kpack_layout_for_graph(pack, pack_id).unwrap();
            let file = PositionalFile::open(pack).unwrap();
            let mut per_block: Vec<Vec<(u32, u32)>> = vec![Vec::new(); layout.blocks.len()];
            for entry in &layout.entries {
                per_block[entry.block_idx as usize].push((entry.offset_in_block, entry.raw_len));
            }
            for (b_idx, bmeta) in layout.blocks.iter().enumerate() {
                let comp = file
                    .read_vec_at(bmeta.file_offset, bmeta.compressed_len as usize)
                    .unwrap();
                let raw_block =
                    decompress_section(layout.flags, &comp, bmeta.uncompressed_len as usize)
                        .unwrap();
                for &(off, len) in &per_block[b_idx] {
                    let s = off as usize;
                    let e = s + len as usize;
                    let slice = &raw_block[s..e];
                    let node: SemanticNode = serde_json::from_slice(slice).unwrap();
                    total_nodes += 1;
                    total_raw_json_bytes += u64::from(len);
                    let body_len = node.body.len() as u64;
                    let spans_len = (node.symbol_spans.len()
                        * std::mem::size_of::<ket_core::SymbolSpanRef>())
                        as u64
                        + node
                            .symbol_spans
                            .iter()
                            .map(|sp| sp.target_node_id().map_or(0, str::len) as u64)
                            .sum::<u64>();
                    let trivia_len = node.leading_trivia.as_ref().map_or(0, String::len) as u64;
                    let layout_len = node
                        .source_layout
                        .as_ref()
                        .map_or(0, |l| serde_json::to_vec(l).unwrap().len() as u64);
                    let assumptions_len = if node.assumptions.is_empty() {
                        0
                    } else {
                        serde_json::to_vec(&node.assumptions).unwrap().len() as u64
                    };
                    let meta = SemanticNodeMeta::from_node(&node);
                    let meta_bytes = meta.approx_heap_bytes() as u64;
                    let heavy_bytes =
                        body_len + spans_len + trivia_len + layout_len + assumptions_len;
                    let node_bytes = meta_bytes + heavy_bytes;

                    total_body_bytes += body_len;
                    total_spans_bytes += spans_len;
                    total_trivia_bytes += trivia_len;
                    total_layout_bytes += layout_len;
                    total_assumptions_bytes += assumptions_len;
                    total_meta_heap_bytes += meta_bytes;
                    total_node_heap_bytes += node_bytes;

                    let entry = by_lang.entry(node.language.to_string()).or_default();
                    entry.0 += 1;
                    entry.1 += body_len;
                    entry.2 += node_bytes;
                }
            }
        }

        let heavy_total = total_body_bytes
            + total_spans_bytes
            + total_trivia_bytes
            + total_layout_bytes
            + total_assumptions_bytes;
        let out = serde_json::json!({
            "workspace": ws_dir.display().to_string(),
            "nodes": total_nodes,
            "rawJsonMb": (total_raw_json_bytes as f64) / (1024.0 * 1024.0),
            "decodedNodeApproxMb": (total_node_heap_bytes as f64) / (1024.0 * 1024.0),
            "lightweightMetaApproxMb": (total_meta_heap_bytes as f64) / (1024.0 * 1024.0),
            "heavyBodyPayloadApproxMb": (heavy_total as f64) / (1024.0 * 1024.0),
            "heavySharePct": if total_node_heap_bytes > 0 { (heavy_total as f64) * 100.0 / (total_node_heap_bytes as f64) } else { 0.0 },
            "breakdownMb": {
                "body": (total_body_bytes as f64) / (1024.0 * 1024.0),
                "symbolSpans": (total_spans_bytes as f64) / (1024.0 * 1024.0),
                "leadingTrivia": (total_trivia_bytes as f64) / (1024.0 * 1024.0),
                "sourceLayout": (total_layout_bytes as f64) / (1024.0 * 1024.0),
                "assumptions": (total_assumptions_bytes as f64) / (1024.0 * 1024.0),
            },
            "byLanguage": by_lang,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    }

    #[test]
    fn write_node_meta_from_node_matches_from_node_wire_bytes() {
        let node = SemanticNode {
            id: "rs_fn_mod_a_foo".to_string(),
            module: "mod_a".into(),
            kind: NodeKind::Function,
            name: "foo".to_string(),
            language: "rs".into(),
            file_path: Some("src/mod_a.rs".into()),
            directive: Some("use strict".into()),
            order_rank: Some(7),
            leading_trivia: Some("/// doc".to_string()),
            previous_names: vec!["old_foo".to_string()],
            exported: true,
            is_default_export: true,
            contract: ket_core::Contract {
                signature: "pub fn foo(x: i32) -> i32".to_string(),
                behavior_tags: vec!["pure".to_string()],
                signature_spans: vec![ket_core::SymbolSpanRef {
                    start: 7,
                    end: 10,
                    target: SymbolRefTarget::SelfDecl,
                    kind: SymbolSpanKind::Declaration,
                    binding_mode: SpanBindingMode::Direct,
                }],
            },
            body: "#[test]\npub fn foo(x: i32) -> i32 { bar(x) }".to_string(),
            edges: vec![ket_core::Edge {
                to: "rs_fn_mod_b_bar".into(),
                kind: EdgeKind::Calls,
            }],
            external_imports: vec![ket_core::ExternalImport {
                specifier: "serde".into(),
                clause: "Serialize".into(),
                is_type_only: false,
            }].into(),
            symbol_spans: vec![ket_core::SymbolSpanRef {
                start: 34,
                end: 37,
                target: SymbolRefTarget::Node {
                    node_id: "rs_fn_mod_b_bar".into(),
                },
                kind: SymbolSpanKind::Reference,
                binding_mode: SpanBindingMode::Direct,
            }],
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: Some(Box::new(ket_core::BlobRef {
                sha512: "a".repeat(128),
                byte_len: 123,
                media_type: "text/plain".to_string(),
                tree_root: "b".repeat(128),
                codec_id: "raw".to_string(),
                chunk_manifest: Some("c".repeat(128)),
            })),
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        let meta = SemanticNodeMeta::from_node(&node);
        let mut expected = Vec::new();
        write_node_meta(&mut expected, &meta);
        let mut actual = Vec::new();
        write_node_meta_from_node(&mut actual, &node);
        assert_eq!(actual, expected);
    }
}
