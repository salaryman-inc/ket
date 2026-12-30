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
    prehash_semantic_node_with_digest, GraphAuxMeta, GraphIndexBacking, MerkleBacking,
    MerkleShardLeaf, MerkleShardSummary, ModuleName, NodeId, PrehashedMerkleEntry, SemanticGraph,
    SemanticNode,
};
use ket_crypto::persistence::{ensure_directory, sync_directory};
use ket_crypto::{fast_sha384, fast_sha512, FastSha384};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const KGRAPH_MAGIC: &[u8; 8] = b"KETGRPH1";
const KGRAPH_SCHEMA_VERSION: u32 = 1;
const KGRAPH_FLAG_ZSTD: u32 = 1;
const KGRAPH_PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 4 + 4 + 4 + 8 + 64;
const MAX_KGRAPH_HEADER_COMP_BYTES: usize = 32 * 1024 * 1024;
const MAX_KGRAPH_HEADER_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_KGRAPH_BLOCK_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const KGRAPH_ZSTD_LEVEL: i32 = 1;
const NODE_LOC_ENTRIES_PER_BLOCK: usize = 2048;
const INDEX_TARGET_BLOCK_BYTES: usize = 64 * 1024;
const STREAM_HASH_BUF_BYTES: usize = 256 * 1024;
const STREAM_BUILD_BATCH_BLOCKS: usize = 8;

const DEFAULT_NODE_CACHE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_KPACK_BLOCK_CACHE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_INDEX_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_LOC_BLOCK_CACHE_BYTES: usize = 4 * 1024 * 1024;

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

/// Bounded byte-budget LRU cache with `O(log C)` eviction and zero `unsafe` code.
#[derive(Debug)]
pub(crate) struct ByteLruCache<K, V> {
    max_bytes: usize,
    cur_bytes: usize,
    clock: u64,
    entries: HashMap<K, (V, usize, u64)>,
    order: BTreeSet<(u64, K)>,
}

impl<K, V> ByteLruCache<K, V>
where
    K: Eq + std::hash::Hash + Ord + Clone,
    V: Clone,
{
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            cur_bytes: 0,
            clock: 0,
            entries: HashMap::new(),
            order: BTreeSet::new(),
        }
    }

    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        let (val, old_tick) = {
            let entry = self.entries.get_mut(key)?;
            let old = entry.2;
            self.clock = self.clock.wrapping_add(1);
            entry.2 = self.clock;
            (entry.0.clone(), old)
        };
        self.order.remove(&(old_tick, key.clone()));
        self.order.insert((self.clock, key.clone()));
        Some(val)
    }

    pub(crate) fn insert(&mut self, key: K, value: V, byte_cost: usize) {
        let cost = byte_cost.max(64);
        if cost > self.max_bytes {
            return;
        }
        if let Some((_, old_cost, old_tick)) = self.entries.remove(&key) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old_cost);
            self.order.remove(&(old_tick, key.clone()));
        }
        while self.cur_bytes.saturating_add(cost) > self.max_bytes {
            let Some((evict_tick, evict_key)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, evict_cost, tick)) = self.entries.get(&evict_key) {
                if *tick == evict_tick {
                    self.cur_bytes = self.cur_bytes.saturating_sub(*evict_cost);
                    self.entries.remove(&evict_key);
                }
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.cur_bytes = self.cur_bytes.saturating_add(cost);
        self.order.insert((self.clock, key.clone()));
        self.entries.insert(key, (value, cost, self.clock));
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct KpackBlockInfo {
    pub(crate) file_offset: u64,
    pub(crate) compressed_len: u32,
    pub(crate) uncompressed_len: u32,
}

#[derive(Debug, Clone)]
struct KeyedBlockDesc {
    first_key: String,
    file_offset: u64,
    comp_len: u32,
    uncomp_len: u32,
    sha512: [u8; 64],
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

#[derive(Debug, Clone)]
struct KeyListBlock {
    entries: Vec<(String, Vec<String>)>,
}

/// Directory storing derived, content-addressed `.kgraph` companion indexes under `.ket/graph/`.
pub(crate) fn graph_index_dir(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join("graph")
}

/// Path to the derived `.kgraph` companion index for `pack_id`.
pub(crate) fn graph_index_path(store_root: &Path, pack_id: &str) -> PathBuf {
    graph_index_dir(store_root).join(format!("{pack_id}.kgraph"))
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
    node_loc_blocks: Vec<KeyedBlockDesc>,
    module_blocks: Vec<KeyedBlockDesc>,
    all_modules_block: Option<FixedBlockDesc>,
    name_blocks: Vec<KeyedBlockDesc>,
    rev_edge_blocks: Vec<KeyedBlockDesc>,
    merkle_shard_blocks: Box<[Option<FixedBlockDesc>; 256]>,
    node_cache: Mutex<ByteLruCache<String, Arc<SemanticNode>>>,
    kpack_block_cache: Mutex<ByteLruCache<u32, Arc<Vec<u8>>>>,
    loc_block_cache: Mutex<ByteLruCache<usize, Arc<Vec<NodeLocEntry>>>>,
    module_block_cache: Mutex<ByteLruCache<usize, Arc<KeyListBlock>>>,
    name_block_cache: Mutex<ByteLruCache<usize, Arc<KeyListBlock>>>,
    rev_block_cache: Mutex<ByteLruCache<usize, Arc<KeyListBlock>>>,
    all_modules_cache: Mutex<Option<Arc<Vec<ModuleName>>>>,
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
        if version == 0 || version > KGRAPH_SCHEMA_VERSION {
            return Err(format!(
                "{}: Unsupported graph index schemaVersion {version}. Upgrade ket.",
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
        let node_loc_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let module_blocks = read_keyed_dir(&mut r, data_start, file_len)?;
        let all_modules_block = read_opt_fixed_desc(&mut r, data_start, file_len)?;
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
            node_loc_blocks,
            module_blocks,
            all_modules_block,
            name_blocks,
            rev_edge_blocks,
            merkle_shard_blocks,
            node_cache: Mutex::new(ByteLruCache::new(DEFAULT_NODE_CACHE_BYTES)),
            kpack_block_cache: Mutex::new(ByteLruCache::new(DEFAULT_KPACK_BLOCK_CACHE_BYTES)),
            loc_block_cache: Mutex::new(ByteLruCache::new(DEFAULT_LOC_BLOCK_CACHE_BYTES)),
            module_block_cache: Mutex::new(ByteLruCache::new(DEFAULT_INDEX_BLOCK_CACHE_BYTES)),
            name_block_cache: Mutex::new(ByteLruCache::new(DEFAULT_INDEX_BLOCK_CACHE_BYTES)),
            rev_block_cache: Mutex::new(ByteLruCache::new(DEFAULT_INDEX_BLOCK_CACHE_BYTES)),
            all_modules_cache: Mutex::new(None),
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
        let info = *self
            .kpack_blocks
            .get(block_idx as usize)
            .ok_or_else(|| format!("kpack block index {block_idx} out of range"))?;
        let comp = self
            .kpack_file
            .read_vec_at(info.file_offset, info.compressed_len as usize)?;
        let raw = decompress_section(self.kpack_flags, &comp, info.uncompressed_len as usize)?;
        let byte_len = raw.len();
        let arc = Arc::new(raw);
        let mut cache = self
            .kpack_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(block_idx, Arc::clone(&arc), byte_len);
        Ok(arc)
    }

    fn find_node_loc(&self, node_id: &str) -> Result<Option<NodeLocEntry>, String> {
        if self.node_loc_blocks.is_empty() {
            return Ok(None);
        }
        let pos = self
            .node_loc_blocks
            .partition_point(|b| b.first_key.as_str() <= node_id);
        if pos == 0 {
            return Ok(None);
        }
        let block_idx = pos - 1;
        let block = self.load_loc_block(block_idx)?;
        Ok(block
            .binary_search_by(|e| e.node_id.as_str().cmp(node_id))
            .ok()
            .map(|i| block[i].clone()))
    }

    fn load_loc_block(&self, block_idx: usize) -> Result<Arc<Vec<NodeLocEntry>>, String> {
        {
            let mut cache = self
                .loc_block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&block_idx) {
                return Ok(hit);
            }
        }
        let desc = &self.node_loc_blocks[block_idx];
        let raw = self.read_verified_block(
            desc.file_offset,
            desc.comp_len,
            desc.uncomp_len,
            &desc.sha512,
        )?;
        let mut r = ByteReader::new(&raw);
        let count = r.read_u32()? as usize;
        let mut entries = Vec::with_capacity(count.min(NODE_LOC_ENTRIES_PER_BLOCK + 16));
        let mut approx_bytes = 64usize;
        for _ in 0..count {
            let node_id = r.read_string()?;
            let kpack_block_idx = r.read_u32()?;
            let offset_in_block = r.read_u32()?;
            let raw_len = r.read_u32()?;
            let sha384 = r.read_fixed::<48>()?;
            approx_bytes += node_id.len() + 80;
            entries.push(NodeLocEntry {
                node_id,
                block_idx: kpack_block_idx,
                offset_in_block,
                raw_len,
                sha384,
            });
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in node_loc block".into());
        }
        let arc = Arc::new(entries);
        let mut cache = self
            .loc_block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(block_idx, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn lookup_key_list(
        &self,
        dir: &[KeyedBlockDesc],
        cache_mutex: &Mutex<ByteLruCache<usize, Arc<KeyListBlock>>>,
        key: &str,
    ) -> Result<Vec<String>, String> {
        if dir.is_empty() {
            return Ok(Vec::new());
        }
        let pos = dir.partition_point(|b| b.first_key.as_str() <= key);
        if pos == 0 {
            return Ok(Vec::new());
        }
        let block_idx = pos - 1;
        let block = {
            let hit = {
                let mut cache = cache_mutex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.get(&block_idx)
            };
            if let Some(b) = hit {
                b
            } else {
                let desc = &dir[block_idx];
                let raw = self.read_verified_block(
                    desc.file_offset,
                    desc.comp_len,
                    desc.uncomp_len,
                    &desc.sha512,
                )?;
                let mut r = ByteReader::new(&raw);
                let count = r.read_u32()? as usize;
                let mut entries = Vec::with_capacity(count.min(4096));
                let mut approx_bytes = 64usize;
                for _ in 0..count {
                    let k = r.read_string()?;
                    let vcount = r.read_u32()? as usize;
                    let mut vals = Vec::with_capacity(vcount.min(r.remaining()));
                    approx_bytes += k.len() + 48;
                    for _ in 0..vcount {
                        let v = r.read_string()?;
                        approx_bytes += v.len() + 24;
                        vals.push(v);
                    }
                    entries.push((k, vals));
                }
                if r.remaining() != 0 {
                    return Err("Trailing bytes in graph key-list block".into());
                }
                let arc = Arc::new(KeyListBlock { entries });
                let mut cache = cache_mutex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.insert(block_idx, Arc::clone(&arc), approx_bytes);
                arc
            }
        };
        Ok(block
            .entries
            .binary_search_by(|(k, _)| k.as_str().cmp(key))
            .ok()
            .map_or_else(Vec::new, |i| block.entries[i].1.clone()))
    }

    fn hydrate_node_from_loc(&self, loc: &NodeLocEntry) -> Result<Arc<SemanticNode>, String> {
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
                "SHA-384 mismatch reading packed node {} from {}",
                loc.node_id,
                self.kpack_file.path().display()
            ));
        }
        let mut node: SemanticNode = serde_json::from_slice(slice)
            .map_err(|e| format!("Corrupt packed node {}: {e}", loc.node_id))?;
        node.compact();
        let node = hydrate_legacy_binary_asset(&self.store_root, node)?;
        let approx_cost = 256 + node.body.len() + node.contract.signature.len() + node.edges.len() * 48;
        let arc = Arc::new(node);
        let mut cache = self
            .node_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(loc.node_id.clone(), Arc::clone(&arc), approx_cost);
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
        {
            let mut cache = self
                .node_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key.to_owned()) {
                return Ok(Some(hit));
            }
        }
        let Some(loc) = self.find_node_loc(key)? else {
            return Ok(None);
        };
        self.hydrate_node_from_loc(&loc).map(Some)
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
        Ok(self.find_node_loc(key)?.is_some())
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
        let mut per_block: Vec<Vec<(u32, u32, [u8; 48])>> = vec![Vec::new(); self.kpack_blocks.len()];
        for idx in 0..self.node_loc_blocks.len() {
            let locs = self.load_loc_block(idx)?;
            for loc in locs.iter() {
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
                let (_, _, entry) =
                    prehash_semantic_node_with_digest(Arc::new(node), &mut scratch, fast_sha512);
                all.push(entry);
            }
        }
        Ok(all)
    }
}

impl GraphIndexBacking for FileBackedGraphStore {
    fn module_node_ids(&self, module: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.module_blocks, &self.module_block_cache, module)
    }

    fn name_node_ids(&self, name: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.name_blocks, &self.name_block_cache, name)
    }

    fn reverse_edge_referrers(&self, target_id: &str) -> Result<Vec<NodeId>, String> {
        self.lookup_key_list(&self.rev_edge_blocks, &self.rev_block_cache, target_id)
    }

    fn all_modules(&self) -> Result<Vec<ModuleName>, String> {
        {
            let guard = self
                .all_modules_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref cached) = *guard {
                return Ok((**cached).clone());
            }
        }
        let Some(desc) = self.all_modules_block else {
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
        let mut mods = Vec::with_capacity(count.min(131_072));
        for _ in 0..count {
            mods.push(r.read_string()?);
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in all_modules block".into());
        }
        let arc = Arc::new(mods);
        let mut guard = self
            .all_modules_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(Arc::clone(&arc));
        Ok((*arc).clone())
    }
}

/// Precomputed in-memory graph index tables and verified Merkle shard summaries that can be
/// built concurrently with `.kpack` writing and then written to `.kgraph` as soon as the
/// `.kpack` layout is available.
pub(crate) struct PreparedDirectGraphIndex {
    node_count: usize,
    computed_root: [u8; 64],
    aux_meta: GraphAuxMeta,
    shard_summaries: Box<[MerkleShardSummary; 256]>,
    by_module: BTreeMap<String, Vec<String>>,
    by_name: BTreeMap<String, Vec<String>>,
    rev_edges: BTreeMap<String, Vec<String>>,
    shard_leaves: Vec<Vec<MerkleShardLeaf>>,
}

struct DirectNodeRecord {
    node_id: String,
    module: String,
    name: String,
    refs: Vec<String>,
    leaf: MerkleShardLeaf,
}

impl PreparedDirectGraphIndex {
    /// Build secondary indexes and Merkle shard summaries directly from an in-memory
    /// [`SemanticGraph`] in parallel, verifying the exact Merkle root against
    /// `expected_merkle_root_hex`.
    pub(crate) fn build_from_graph(
        graph: &SemanticGraph,
        expected_merkle_root_hex: &str,
    ) -> Result<Self, String> {
        let expected_root_bytes = decode_sha512_hex(expected_merkle_root_hex)?;
        let t_index = std::time::Instant::now();
        let nodes: Vec<Arc<SemanticNode>> = graph.nodes.values_arc();
        let node_count = nodes.len();

        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(node_count.max(1));

        let process_slice = |slice: &[Arc<SemanticNode>]| -> (Vec<DirectNodeRecord>, GraphAuxMeta) {
            let mut recs = Vec::with_capacity(slice.len());
            let mut local_aux = GraphAuxMeta::default();
            let mut scratch = Vec::with_capacity(8192);
            for node_arc in slice {
                let mut refs_set = BTreeSet::new();
                for edge in &node_arc.edges {
                    refs_set.insert(edge.to.clone());
                }
                for r_id in ket_core::extract_node_refs(node_arc) {
                    refs_set.insert(r_id);
                }
                let module = node_arc.module.clone();
                let name = node_arc.name.clone();
                let node_id = node_arc.id.clone();
                let (_, value_digest, entry) = prehash_semantic_node_with_digest(
                    Arc::clone(node_arc),
                    &mut scratch,
                    fast_sha512,
                );
                local_aux.record_node(&entry.key, &entry.value);
                recs.push(DirectNodeRecord {
                    node_id,
                    module,
                    name,
                    refs: refs_set.into_iter().collect(),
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
            vec![process_slice(&nodes)]
        } else {
            let chunk_size = node_count.div_ceil(workers);
            std::thread::scope(|scope| {
                let handles: Vec<_> = nodes
                    .chunks(chunk_size)
                    .map(|chunk| scope.spawn(move || process_slice(chunk)))
                    .collect();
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

        let mut by_module: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut rev_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut shard_leaves: Vec<Vec<MerkleShardLeaf>> = (0..256).map(|_| Vec::new()).collect();
        let mut aux_meta = GraphAuxMeta::default();

        for (recs, local_aux) in partials {
            aux_meta.merge(local_aux);
            for rec in recs {
                let id = rec.node_id;
                by_module.entry(rec.module).or_default().push(id.clone());
                by_name.entry(rec.name).or_default().push(id.clone());
                for target in rec.refs {
                    rev_edges.entry(target).or_default().push(id.clone());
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
        let (shard_summaries_vec, (), (), ()) = std::thread::scope(|scope| {
            let shard_handle = scope.spawn(|| {
                let chunk_size = 256usize.div_ceil(workers.max(1));
                std::thread::scope(|s2| {
                    let handles: Vec<_> = shard_leaves
                        .chunks(chunk_size)
                        .map(|chunk| {
                            s2.spawn(move || {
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
                            })
                        })
                        .collect();
                    let mut out = Vec::with_capacity(256);
                    for h in handles {
                        out.extend(
                            h.join()
                                .map_err(|_| "Direct graph shard worker panicked".to_string())?,
                        );
                    }
                    Ok::<_, String>(out)
                })
            });
            let mod_handle = scope.spawn(|| {
                for v in by_module.values_mut() {
                    v.sort_unstable();
                    v.dedup();
                }
            });
            let name_handle = scope.spawn(|| {
                for v in by_name.values_mut() {
                    v.sort_unstable();
                    v.dedup();
                }
            });
            let rev_handle = scope.spawn(|| {
                for v in rev_edges.values_mut() {
                    v.sort_unstable();
                    v.dedup();
                }
            });
            let summaries = shard_handle
                .join()
                .map_err(|_| "Direct graph shard coordinator panicked".to_string())??;
            let _ = mod_handle.join();
            let _ = name_handle.join();
            let _ = rev_handle.join();
            Ok::<_, String>((summaries, (), (), ()))
        })?;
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
            by_module,
            by_name,
            rev_edges,
            shard_leaves,
        })
    }
}

/// Write a precomputed [`PreparedDirectGraphIndex`] paired with a freshly written
/// [`KpackDirectLayout`] to `.ket/graph/<pack_id>.kgraph` and open the verified file-backed
/// [`SemanticGraph`].
pub(crate) fn finish_and_open_file_backed_graph(
    store_root: &Path,
    pack_path: &Path,
    pack_id: &str,
    expected_merkle_root_hex: &str,
    prepared: &PreparedDirectGraphIndex,
    mut layout: KpackDirectLayout,
) -> Result<SemanticGraph, String> {
    let expected_pack_bytes = decode_sha384_hex(pack_id)?;
    if prepared.node_count != layout.node_locs.len() {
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
    write_kgraph_file(
        store_root,
        pack_id,
        expected_pack_bytes,
        prepared.computed_root,
        layout.flags,
        layout.file_len,
        &layout.blocks,
        &prepared.aux_meta,
        &prepared.shard_summaries,
        &layout.node_locs,
        &prepared.by_module,
        &prepared.by_name,
        &prepared.rev_edges,
        &prepared.shard_leaves,
    )?;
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
        &prepared,
        layout,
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
    loc: NodeLocEntry,
    module: String,
    name: String,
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

    let mut node_locs: Vec<NodeLocEntry> = Vec::with_capacity(layout.entries.len());
    let mut by_module: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rev_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut shard_leaves: Vec<Vec<MerkleShardLeaf>> = (0..256).map(|_| Vec::new()).collect();
    let mut aux_meta = GraphAuxMeta::default();

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8);

    let block_count = layout.blocks.len();
    let mut batch_start = 0usize;
    while batch_start < block_count {
        let batch_end = (batch_start + STREAM_BUILD_BATCH_BLOCKS).min(block_count);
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
                let mut refs_set = BTreeSet::new();
                for edge in &node.edges {
                    refs_set.insert(edge.to.clone());
                }
                for r_id in ket_core::extract_node_refs(&node) {
                    refs_set.insert(r_id);
                }
                let module = node.module.clone();
                let name = node.name.clone();
                let node_id = node.id.clone();
                let (_, value_digest, entry) =
                    prehash_semantic_node_with_digest(Arc::new(node), &mut scratch, fast_sha512);
                local_aux.record_node(&entry.key, &entry.value);
                recs.push(BatchNodeRecord {
                    loc: NodeLocEntry {
                        node_id,
                        block_idx: *b_idx as u32,
                        offset_in_block: off,
                        raw_len: len,
                        sha384: expected_sha,
                    },
                    module,
                    name,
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
                let id = rec.loc.node_id.clone();
                by_module.entry(rec.module).or_default().push(id.clone());
                by_name.entry(rec.name).or_default().push(id.clone());
                for target in rec.refs {
                    rev_edges.entry(target).or_default().push(id.clone());
                }
                let byte_idx = rec.leaf.key_hash[0] as usize;
                shard_leaves[byte_idx].push(rec.leaf);
                node_locs.push(rec.loc);
            }
        }
        batch_start = batch_end;
    }

    ket_core::startup_profile_span(
        "kgraph.decode_and_index",
        t_decode,
        &format!("blocks={block_count} nodes={}", node_locs.len()),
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

    node_locs.sort_unstable_by(|a, b| a.node_id.cmp(&b.node_id));
    for v in by_module.values_mut() {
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
        &node_locs,
        &by_module,
        &by_name,
        &rev_edges,
        &shard_leaves,
    );
    ket_core::startup_profile_span("kgraph.write_compress_sync", t_write, "");
    res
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
    node_locs: &[NodeLocEntry],
    by_module: &BTreeMap<String, Vec<String>>,
    by_name: &BTreeMap<String, Vec<String>>,
    rev_edges: &BTreeMap<String, Vec<String>>,
    shard_leaves: &[Vec<MerkleShardLeaf>],
) -> Result<(), String> {
    let mut raw_blocks: Vec<Vec<u8>> = Vec::new();
    let mut comp_blocks: Vec<(Vec<u8>, u32, [u8; 64])> = Vec::new();

    let mut loc_meta: Vec<(String, usize)> = Vec::new();
    for chunk in node_locs.chunks(NODE_LOC_ENTRIES_PER_BLOCK) {
        let mut buf = Vec::with_capacity(chunk.len() * 88);
        write_u32_le(&mut buf, chunk.len() as u32);
        for e in chunk {
            write_str_le(&mut buf, &e.node_id);
            write_u32_le(&mut buf, e.block_idx);
            write_u32_le(&mut buf, e.offset_in_block);
            write_u32_le(&mut buf, e.raw_len);
            buf.extend_from_slice(&e.sha384);
        }
        loc_meta.push((chunk[0].node_id.clone(), raw_blocks.len()));
        raw_blocks.push(buf);
    }

    let module_meta = pack_key_list_blocks(by_module, &mut raw_blocks);
    let all_modules_idx = if by_module.is_empty() {
        None
    } else {
        let mut buf = Vec::with_capacity(by_module.len() * 32);
        write_u32_le(&mut buf, by_module.len() as u32);
        for m in by_module.keys() {
            write_str_le(&mut buf, m);
        }
        let idx = raw_blocks.len();
        raw_blocks.push(buf);
        Some(idx)
    };
    let name_meta = pack_key_list_blocks(by_name, &mut raw_blocks);
    let rev_meta = pack_key_list_blocks(rev_edges, &mut raw_blocks);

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
        shard_block_indices[byte_idx] = Some(raw_blocks.len());
        raw_blocks.push(buf);
    }

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16)
        .min(raw_blocks.len().max(1));
    let compress_one = |raw: &Vec<u8>| -> Result<(Vec<u8>, u32, [u8; 64]), String> {
        let comp = ket_lang::zstd_compress_block(raw, KGRAPH_ZSTD_LEVEL)
            .map_err(|e| format!("Compress graph index block: {e}"))?;
        let sha = fast_sha512(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Graph index block exceeds u32 length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };
    if workers <= 1 {
        for raw in &raw_blocks {
            comp_blocks.push(compress_one(raw)?);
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
        comp_blocks = parts;
    }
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
    write_keyed_dir(&mut header_raw, &loc_meta, &rel_offsets, &comp_blocks);
    write_keyed_dir(&mut header_raw, &module_meta, &rel_offsets, &comp_blocks);
    write_opt_fixed_desc(&mut header_raw, all_modules_idx, &rel_offsets, &comp_blocks);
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
    preamble_prefix[16..20].copy_from_slice(&(node_locs.len() as u32).to_le_bytes());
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

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Invalid UTF-8 in graph index".to_string())
    }
}

fn read_arc_str_vec(r: &mut ByteReader<'_>) -> Result<Vec<Arc<str>>, String> {
    let len = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(len.min(r.remaining() / 4));
    for _ in 0..len {
        out.push(Arc::from(r.read_string()?.as_str()));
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
) -> Result<Vec<KeyedBlockDesc>, String> {
    let count = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(count.min(65_536));
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let first_key = r.read_string()?;
        if let Some(ref p) = prev {
            if first_key <= *p {
                return Err("Graph index directory keys are not strictly sorted".into());
            }
        }
        prev = Some(first_key.clone());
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
        out.push(KeyedBlockDesc {
            first_key,
            file_offset,
            comp_len,
            uncomp_len,
            sha512,
        });
    }
    Ok(out)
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
