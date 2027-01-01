//! File-backed sectioned v3 witness index with bounded positional block reads, per-block
//! SHA-512 verification, and byte-budget LRU caching.
//!
//! Layout of a self-contained v3 `.ket/witness-index.bin`:
//! - 104-byte preamble (`KETWIDX\0`, version `3`, `FLAG_ZSTD`, header lengths, exact total file
//!   length, reserved `0`, and `hdr_sha512 = SHA-512(preamble[0..40] || hdr_comp)`).
//! - Zstd-compressed header containing metadata, `rust_stmt_self_fallback`, block directories
//!   (all offsets relative to `data_start`), and section descriptors for deferred `hot_v2` and
//!   `edit_v2` payloads.
//! - Independently zstd-compressed, SHA-512-verified blocks:
//!   - `suite_blocks`: fixed-size chunks of `(id, description, self_fallback_idents)`
//!   - `direct_blocks`: sorted `(target_node_id, suite_idx)` chunks never splitting a node ID
//!   - `ident_blocks`: sorted `(ident, rs_suites, ts_suites, py_suites)` chunks
//!   - `hot_v2`: deferred v2 hot section (read only on edits or full expansion)
//!   - `edit_v2`: deferred v2 edit metadata section (read only on edits)
//! - Trailing 64-byte full-file SHA-512 over `file[0 .. total_len - 64]`.

use super::{
    decompress_bounded, merge_sorted_u32, read_varint_u32_slice, write_sorted_u32_deltas,
    write_str, write_u32, write_varint_u32, ExpandedWitnessSummary, HotCaseRecord,
    HotSourceRecord, InternTable, PluginLangBucket, PluginWitnessRecord, Reader, WitnessLang,
    FLAG_ZSTD, MAGIC, MAX_ENCODED_BYTES, MAX_UNCOMPRESSED_BYTES, WITNESS_INDEX_SEMANTICS_VERSION,
};
#[cfg(test)]
use super::{write_str_vec, ZSTD_LEVEL};
use ket_core::{
    ArenaSpan, BoundedArcLru, CacheMetricsSnapshot, CompactStrArena, CompactStrArenaBuilder,
    NodeId, NodeKind, SemanticGraph, SemanticNodeMeta, WorkspaceCacheBudgets,
};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

pub(super) const WITNESS_INDEX_FORMAT_VERSION_V3: u32 = 3;
pub(super) const WITNESS_INDEX_FORMAT_VERSION_V4: u32 = 4;
const FLAG_SUITE_TARGETS: u32 = 4;
const V3_PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 4 + 8 + 8 + 64;
const V3_TRAILER_LEN: usize = 64;
const MAX_V3_HEADER_COMP_BYTES: usize = 32 * 1024 * 1024;
const MAX_V3_BLOCK_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
const SUITE_BLOCK_SIZE: usize = 512;
const SUITE_TARGET_BLOCK_SIZE_V3: usize = 64;
const SUITE_TARGET_BLOCK_SIZE_V4: usize = 256;
const DIRECT_BLOCK_TARGET_BYTES: usize = 64 * 1024;
const IDENT_BLOCK_TARGET_BYTES: usize = 64 * 1024;
const ZSTD_LEVEL_V4: i32 = 3;

/// Owned witness summary suitable for file-backed contextual reads without borrowing index arenas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessSummaryOwned {
    pub id: String,
    pub description: String,
    pub kind: &'static str,
    pub status: &'static str,
}

/// Cross-platform safe positional file reader using zero `unsafe` code.
#[derive(Debug)]
struct PositionalWitnessFile {
    path: PathBuf,
    len: u64,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
}

impl PositionalWitnessFile {
    fn open(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Stat witness index {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "Witness index {} must be a regular non-symlink file",
                path.display()
            ));
        }
        let len = meta.len();
        if len < (V3_PREAMBLE_LEN + V3_TRAILER_LEN) as u64 || len > MAX_ENCODED_BYTES as u64 {
            return Err("Invalid witness index v3 file size".into());
        }
        let file = open_shared_readonly(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            len,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
        })
    }

    const fn len(&self) -> u64 {
        self.len
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| "Witness index read offset overflow".to_string())?;
        if end > self.len {
            return Err(format!(
                "Witness index {} truncated at offset {}",
                self.path.display(),
                offset
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let mut done = 0usize;
            while done < buf.len() {
                let n = self
                    .file
                    .read_at(&mut buf[done..], offset + done as u64)
                    .map_err(|e| format!("Read witness index {}: {e}", self.path.display()))?;
                if n == 0 {
                    return Err(format!(
                        "Unexpected EOF reading witness index {} at offset {}",
                        self.path.display(),
                        offset + done as u64
                    ));
                }
                done += n;
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let guard = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut done = 0usize;
            while done < buf.len() {
                let n = guard
                    .seek_read(&mut buf[done..], offset + done as u64)
                    .map_err(|e| format!("Read witness index {}: {e}", self.path.display()))?;
                if n == 0 {
                    return Err(format!(
                        "Unexpected EOF reading witness index {} at offset {}",
                        self.path.display(),
                        offset + done as u64
                    ));
                }
                done += n;
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::{Seek, SeekFrom};
            let mut guard = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .seek(SeekFrom::Start(offset))
                .map_err(|e| format!("Seek witness index {}: {e}", self.path.display()))?;
            guard
                .read_exact(buf)
                .map_err(|e| format!("Read witness index {}: {e}", self.path.display()))
        }
    }

    fn read_vec_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; len];
        self.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }
}

fn open_shared_readonly(path: &Path) -> Result<File, String> {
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
            .map_err(|e| format!("Open witness index {}: {e}", path.display()))
    }
    #[cfg(not(windows))]
    {
        File::open(path).map_err(|e| format!("Open witness index {}: {e}", path.display()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum WitnessBlockKey {
    Suite(usize),
    SuiteTarget(usize),
    Direct(usize),
    Ident(usize),
    InternTable,
}

#[derive(Debug)]
enum WitnessBlockEntry {
    Suite(DecodedSuiteBlock),
    SuiteTarget(DecodedSuiteTargetBlock),
    Direct(DecodedDirectBlock),
    Ident(DecodedIdentBlock),
    InternTable(InternTable),
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BlockDesc {
    pub(super) file_offset: u64,
    pub(super) comp_len: u32,
    pub(super) uncomp_len: u32,
    pub(super) sha512: [u8; 64],
}

#[derive(Debug, Clone)]
struct SuiteBlockDesc {
    first_suite_idx: u32,
    count: u32,
    desc: BlockDesc,
}

#[derive(Debug, Clone, Copy)]
struct KeyRangeBlockDesc {
    first_key: ArenaSpan,
    last_key: ArenaSpan,
    desc: BlockDesc,
}

#[derive(Debug)]
pub(super) struct SuiteInputV4 {
    pub(super) id: String,
    pub(super) description: String,
    pub(super) self_fallback_ident_ids: Vec<u32>,
    pub(super) lang: Option<WitnessLang>,
    pub(super) self_if_empty_source: Option<NodeId>,
    pub(super) direct_targets: Vec<NodeId>,
    pub(super) unbound_ident_ids: Vec<u32>,
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct SuiteInputV3 {
    pub(super) id: String,
    pub(super) description: String,
    pub(super) self_fallback_idents: Vec<String>,
    pub(super) lang: Option<WitnessLang>,
    pub(super) self_if_empty_source: Option<NodeId>,
    pub(super) direct_targets: Vec<NodeId>,
    pub(super) unbound_idents: Vec<String>,
}

#[derive(Debug)]
struct SuiteRecordV3 {
    id: String,
    description: String,
    self_fallback_idents: Vec<String>,
    self_fallback_ident_ids: Vec<u32>,
}

#[derive(Debug)]
struct DecodedSuiteBlock {
    first_suite_idx: u32,
    suites: Vec<SuiteRecordV3>,
}

#[derive(Debug)]
struct SuiteTargetRecordV3 {
    lang: Option<WitnessLang>,
    self_if_empty_source: Option<NodeId>,
    direct_targets: Vec<NodeId>,
    unbound_idents: Vec<String>,
    unbound_ident_ids: Vec<u32>,
}

#[derive(Debug)]
struct DecodedSuiteTargetBlock {
    first_suite_idx: u32,
    targets: Vec<SuiteTargetRecordV3>,
}

#[derive(Debug)]
struct DecodedDirectBlock {
    entries: Vec<(String, Vec<u32>)>,
}

type IdentBlockEntry = (String, Vec<u32>, Vec<u32>, Vec<u32>);

pub(super) type IdentPostingSlice<'a> = (&'a str, &'a [u32], &'a [u32], &'a [u32]);

#[derive(Debug)]
struct DecodedIdentBlock {
    entries: Vec<IdentBlockEntry>,
}

/// Immutable, integrity-verified file-backed v3/v4 witness index serving contextual `ket_read`
/// queries via bounded positional block reads and LRU caching.
#[derive(Debug)]
pub(super) struct BackedWitnessIndex {
    file: PositionalWitnessFile,
    pub(super) format_version: u32,
    has_suite_targets: bool,
    pub(super) graph_merkle_root: String,
    pub(super) registry_fingerprints: BTreeMap<String, String>,
    pub(super) suite_count: usize,
    rust_stmt_self_fallback: HashMap<NodeId, Vec<u32>>,
    suite_blocks: Vec<SuiteBlockDesc>,
    suite_target_blocks: Vec<SuiteBlockDesc>,
    key_dir_arena: CompactStrArena,
    direct_blocks: Vec<KeyRangeBlockDesc>,
    ident_blocks: Vec<KeyRangeBlockDesc>,
    pub(super) intern_table_desc: Option<BlockDesc>,
    pub(super) sources_meta_desc: Option<BlockDesc>,
    pub(super) hot_v2: Option<BlockDesc>,
    pub(super) edit_v2: BlockDesc,
    block_cache: Mutex<BoundedArcLru<WitnessBlockKey, WitnessBlockEntry>>,
    pub(super) legacy_hot_fallback: OnceLock<Box<super::WitnessIndex>>,
}

impl BackedWitnessIndex {
    const fn suite_target_block_size(&self) -> usize {
        if self.format_version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            SUITE_TARGET_BLOCK_SIZE_V4
        } else {
            SUITE_TARGET_BLOCK_SIZE_V3
        }
    }

    pub(super) const fn has_suite_targets(&self) -> bool {
        self.has_suite_targets
    }

    pub(super) fn path(&self) -> &Path {
        self.file.path()
    }

    pub(super) fn apply_cache_budgets(&self, budgets: &WorkspaceCacheBudgets) {
        self.block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(budgets.witness_block_bytes);
    }

    pub(super) fn invalidate_caches(&self) {
        self.block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
    }

    pub(super) fn cache_metrics(&self, shared_holders: usize) -> CacheMetricsSnapshot {
        self.block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot("witness_blocks", shared_holders)
    }

    pub(super) fn directory_bytes(&self) -> u64 {
        let mut bytes = 256u64
            + self.graph_merkle_root.len() as u64
            + (self.suite_blocks.len() * std::mem::size_of::<SuiteBlockDesc>()) as u64
            + (self.suite_target_blocks.len() * std::mem::size_of::<SuiteBlockDesc>()) as u64
            + self.key_dir_arena.byte_len() as u64
            + ((self.direct_blocks.len() + self.ident_blocks.len()) * std::mem::size_of::<KeyRangeBlockDesc>()) as u64;
        for (k, v) in &self.rust_stmt_self_fallback {
            bytes = bytes.saturating_add(k.len() as u64 + (v.len() * 4) as u64 + 64);
        }
        if let Some(hot) = self.legacy_hot_fallback.get() {
            bytes = bytes.saturating_add(hot.approx_in_memory_bytes());
        }
        bytes
    }

    pub(super) fn read_verified_block(&self, desc: BlockDesc) -> Result<Vec<u8>, String> {
        let comp = self.file.read_vec_at(desc.file_offset, desc.comp_len as usize)?;
        let actual: [u8; 64] = Sha512::digest(&comp).into();
        if actual != desc.sha512 {
            return Err(format!(
                "SHA-512 mismatch in witness index {} at offset {}",
                self.file.path().display(),
                desc.file_offset
            ));
        }
        decompress_bounded(&comp, desc.uncomp_len as usize)
    }

    pub(super) fn read_hot_v2_compressed(&self) -> Result<Vec<u8>, String> {
        let hot_v2 = self
            .hot_v2
            .ok_or_else(|| "Witness index v4 does not contain legacy hot_v2 section".to_string())?;
        let comp = self
            .file
            .read_vec_at(hot_v2.file_offset, hot_v2.comp_len as usize)?;
        let actual: [u8; 64] = Sha512::digest(&comp).into();
        if actual != hot_v2.sha512 {
            return Err("Witness index v3 hot_v2 SHA-512 checksum mismatch".into());
        }
        Ok(comp)
    }

    fn load_intern_table(&self) -> Result<Arc<WitnessBlockEntry>, String> {
        let key = WitnessBlockKey::InternTable;
        {
            let mut cache = self
                .block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
        }
        let desc = self
            .intern_table_desc
            .ok_or_else(|| "Missing v4 intern_table descriptor".to_string())?;
        let t0 = Instant::now();
        let raw = self.read_verified_block(desc)?;
        let raw_len = raw.len() as u64;
        let intern = decode_intern_table_v4(&raw)?;
        let approx_bytes = 64 + intern.sorted_bytes.len() + intern.sorted_offsets.len() * 4;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(WitnessBlockEntry::InternTable(intern));
        let mut cache = self
            .block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, raw_len, elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn load_suite_block(&self, block_idx: usize) -> Result<Arc<WitnessBlockEntry>, String> {
        let key = WitnessBlockKey::Suite(block_idx);
        {
            let mut cache = self
                .block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let bdesc = self
            .suite_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Witness suite block {block_idx} out of range"))?;
        let raw = self.read_verified_block(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        let (suites, approx_bytes) = if self.format_version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            decode_suite_block_v4(&raw, bdesc.count as usize)?
        } else {
            let mut r = Reader::new(&raw);
            let count = r.read_u32()? as usize;
            if count != bdesc.count as usize {
                return Err("Witness suite block count mismatch".into());
            }
            let mut suites = Vec::with_capacity(count);
            let mut approx_bytes = 64usize;
            for _ in 0..count {
                let id = r.read_str()?;
                let description = r.read_str()?;
                let self_fallback_idents = r.read_str_vec()?;
                approx_bytes += id.len() + description.len() + self_fallback_idents.len() * 32 + 64;
                suites.push(SuiteRecordV3 {
                    id,
                    description,
                    self_fallback_idents,
                    self_fallback_ident_ids: Vec::new(),
                });
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness suite block".into());
            }
            (suites, approx_bytes)
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(WitnessBlockEntry::Suite(DecodedSuiteBlock {
            first_suite_idx: bdesc.first_suite_idx,
            suites,
        }));
        let mut cache = self
            .block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, raw_len, elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn load_suite_target_block(
        &self,
        block_idx: usize,
    ) -> Result<Arc<WitnessBlockEntry>, String> {
        let key = WitnessBlockKey::SuiteTarget(block_idx);
        {
            let mut cache = self
                .block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let bdesc = self
            .suite_target_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Witness suite target block {block_idx} out of range"))?;
        let raw = self.read_verified_block(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        let (targets, approx_bytes) = if self.format_version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            decode_suite_target_block_v4(&raw, bdesc.count as usize)?
        } else {
            let mut r = Reader::new(&raw);
            let count = r.read_u32()? as usize;
            if count != bdesc.count as usize {
                return Err("Witness suite target block count mismatch".into());
            }
            let mut targets = Vec::with_capacity(count);
            let mut approx_bytes = 64usize;
            for _ in 0..count {
                let lang = match r.read_u8()? {
                    0 => None,
                    1 => Some(WitnessLang::Rust),
                    2 => Some(WitnessLang::TypeScript),
                    3 => Some(WitnessLang::Python),
                    other => return Err(format!("Invalid suite language tag {other}")),
                };
                let self_if_empty_source = match r.read_u8()? {
                    0 => None,
                    1 => Some(r.read_str()?),
                    other => return Err(format!("Invalid self-fallback tag {other}")),
                };
                let direct_targets = r.read_str_vec()?;
                let unbound_idents = r.read_str_vec()?;
                approx_bytes += direct_targets.len() * 32 + unbound_idents.len() * 24 + 48;
                targets.push(SuiteTargetRecordV3 {
                    lang,
                    self_if_empty_source,
                    direct_targets,
                    unbound_idents,
                    unbound_ident_ids: Vec::new(),
                });
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness suite target block".into());
            }
            (targets, approx_bytes)
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(WitnessBlockEntry::SuiteTarget(DecodedSuiteTargetBlock {
            first_suite_idx: bdesc.first_suite_idx,
            targets,
        }));
        let mut cache = self
            .block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, raw_len, elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn load_direct_block(&self, block_idx: usize) -> Result<Arc<WitnessBlockEntry>, String> {
        let key = WitnessBlockKey::Direct(block_idx);
        {
            let mut cache = self
                .block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let bdesc = self
            .direct_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Witness direct block {block_idx} out of range"))?;
        let raw = self.read_verified_block(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        let mut r = Reader::new(&raw);
        let (entries, approx_bytes) = if self.format_version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            let keys = read_front_coded_strings_witness(&mut r, true)?;
            let mut entries = Vec::with_capacity(keys.len());
            let mut approx_bytes = 64usize;
            for k in keys {
                let suites = read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?;
                approx_bytes += k.len() + suites.len() * 4 + 32;
                entries.push((k, suites));
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness v4 direct block".into());
            }
            (entries, approx_bytes)
        } else {
            let count = r.read_u32()? as usize;
            let mut entries = Vec::with_capacity(count.min(16_384));
            let mut approx_bytes = 64usize;
            for _ in 0..count {
                let k = r.read_str()?;
                let suites = read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?;
                approx_bytes += k.len() + suites.len() * 4 + 32;
                entries.push((k, suites));
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness direct block".into());
            }
            (entries, approx_bytes)
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(WitnessBlockEntry::Direct(DecodedDirectBlock { entries }));
        let mut cache = self
            .block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, raw_len, elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn load_ident_block(&self, block_idx: usize) -> Result<Arc<WitnessBlockEntry>, String> {
        let key = WitnessBlockKey::Ident(block_idx);
        {
            let mut cache = self
                .block_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
        }
        let t0 = Instant::now();
        let bdesc = self
            .ident_blocks
            .get(block_idx)
            .ok_or_else(|| format!("Witness ident block {block_idx} out of range"))?;
        let raw = self.read_verified_block(bdesc.desc)?;
        let raw_len = raw.len() as u64;
        let mut r = Reader::new(&raw);
        let (entries, approx_bytes) = if self.format_version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            let keys = read_front_coded_strings_witness(&mut r, true)?;
            let mut entries = Vec::with_capacity(keys.len());
            let mut approx_bytes = 64usize;
            for ident in keys {
                let mask = r.read_u8()?;
                if (mask & !0x07) != 0 {
                    return Err(format!("Invalid witness v4 ident lang mask {mask}"));
                }
                let rs = if (mask & 1) != 0 {
                    read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?
                } else {
                    Vec::new()
                };
                let ts = if (mask & 2) != 0 {
                    read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?
                } else {
                    Vec::new()
                };
                let py = if (mask & 4) != 0 {
                    read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?
                } else {
                    Vec::new()
                };
                approx_bytes += ident.len() + (rs.len() + ts.len() + py.len()) * 4 + 64;
                entries.push((ident, rs, ts, py));
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness v4 ident block".into());
            }
            (entries, approx_bytes)
        } else {
            let count = r.read_u32()? as usize;
            let mut entries = Vec::with_capacity(count.min(16_384));
            let mut approx_bytes = 64usize;
            for _ in 0..count {
                let ident = r.read_str()?;
                let rs = read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?;
                let ts = read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?;
                let py = read_sorted_u32_deltas_bounded(&mut r, self.suite_count as u32)?;
                approx_bytes += ident.len() + (rs.len() + ts.len() + py.len()) * 4 + 64;
                entries.push((ident, rs, ts, py));
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness ident block".into());
            }
            (entries, approx_bytes)
        };
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(WitnessBlockEntry::Ident(DecodedIdentBlock { entries }));
        let mut cache = self
            .block_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, raw_len, elapsed_us);
        cache.insert(key, Arc::clone(&arc), approx_bytes);
        Ok(arc)
    }

    fn lookup_direct_suites(&self, node_id: &str) -> Result<Vec<u32>, String> {
        if self.direct_blocks.is_empty() {
            return Ok(Vec::new());
        }
        let pos = self
            .direct_blocks
            .partition_point(|b| self.key_dir_arena.get(b.first_key) <= node_id);
        if pos == 0 {
            return Ok(Vec::new());
        }
        let block_idx = pos - 1;
        if node_id > self.key_dir_arena.get(self.direct_blocks[block_idx].last_key) {
            return Ok(Vec::new());
        }
        let entry = self.load_direct_block(block_idx)?;
        let WitnessBlockEntry::Direct(ref block) = *entry else {
            return Err("Mismatched witness direct block cache entry".into());
        };
        Ok(block
            .entries
            .binary_search_by(|(k, _)| k.as_str().cmp(node_id))
            .ok()
            .map_or_default(|i| block.entries[i].1.clone()))
    }

    fn lookup_ident_suites(&self, lang: WitnessLang, name: &str) -> Result<Vec<u32>, String> {
        if self.ident_blocks.is_empty() {
            return Ok(Vec::new());
        }
        let pos = self
            .ident_blocks
            .partition_point(|b| self.key_dir_arena.get(b.first_key) <= name);
        if pos == 0 {
            return Ok(Vec::new());
        }
        let block_idx = pos - 1;
        if name > self.key_dir_arena.get(self.ident_blocks[block_idx].last_key) {
            return Ok(Vec::new());
        }
        let entry = self.load_ident_block(block_idx)?;
        let WitnessBlockEntry::Ident(ref block) = *entry else {
            return Err("Mismatched witness ident block cache entry".into());
        };
        Ok(block
            .entries
            .binary_search_by(|(k, _, _, _)| k.as_str().cmp(name))
            .ok()
            .map_or_default(|i| match lang {
                WitnessLang::Rust => block.entries[i].1.clone(),
                WitnessLang::TypeScript => block.entries[i].2.clone(),
                WitnessLang::Python => block.entries[i].3.clone(),
            }))
    }

    fn rust_stmt_targets_empty(&self, graph: &SemanticGraph, suite_idx: u32) -> Result<bool, String> {
        let block_idx = (suite_idx as usize) / SUITE_BLOCK_SIZE;
        let entry = self.load_suite_block(block_idx)?;
        let WitnessBlockEntry::Suite(ref block) = *entry else {
            return Err("Mismatched witness suite block cache entry".into());
        };
        let local = (suite_idx as usize)
            .checked_sub(block.first_suite_idx as usize)
            .ok_or_else(|| "Suite index out of block bounds".to_string())?;
        let suite = block
            .suites
            .get(local)
            .ok_or_else(|| "Suite local index out of bounds".to_string())?;
        for ident in &suite.self_fallback_idents {
            let mut found = false;
            graph.visit_node_ids_by_name_and_lang(ident, "rs", |_| {
                found = true;
            });
            if found {
                return Ok(false);
            }
        }
        if !suite.self_fallback_ident_ids.is_empty() {
            let intern_entry = self.load_intern_table()?;
            let WitnessBlockEntry::InternTable(ref intern) = *intern_entry else {
                return Err("Mismatched witness intern table cache entry".into());
            };
            let intern_len = intern.sorted_len();
            for &id in &suite.self_fallback_ident_ids {
                if (id as usize) >= intern_len {
                    return Err("Witness v4 fallback ident id out of bounds".into());
                }
                let ident = intern.sorted_str(id as usize);
                let mut found = false;
                graph.visit_node_ids_by_name_and_lang(ident, "rs", |_| {
                    found = true;
                });
                if found {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn collect_matching_suite_indices_for_parts(
        &self,
        graph: &SemanticGraph,
        node_id: &str,
        language: &str,
        name: &str,
        kind: &NodeKind,
    ) -> Result<Vec<u32>, String> {
        let direct = self.lookup_direct_suites(node_id)?;
        let ident = match WitnessLang::from_str(language) {
            Some(lang) => self.lookup_ident_suites(lang, name)?,
            None => Vec::new(),
        };
        let mut matched = Vec::new();
        merge_sorted_u32(&direct, &ident, &mut matched);

        if language == "rs" && *kind == NodeKind::Statement {
            if let Some(stmt_cases) = self.rust_stmt_self_fallback.get(node_id) {
                let mut added_any = false;
                for &suite_idx in stmt_cases {
                    if self.rust_stmt_targets_empty(graph, suite_idx)? {
                        matched.push(suite_idx);
                        added_any = true;
                    }
                }
                if added_any {
                    matched.sort_unstable();
                    matched.dedup();
                }
            }
        }
        Ok(matched)
    }

    pub(super) fn witnesses_for_parts_owned(
        &self,
        graph: &SemanticGraph,
        node_id: &str,
        language: &str,
        name: &str,
        kind: &NodeKind,
    ) -> Result<Vec<WitnessSummaryOwned>, String> {
        let matched =
            self.collect_matching_suite_indices_for_parts(graph, node_id, language, name, kind)?;

        let mut out = Vec::with_capacity(matched.len());
        let mut cached_block_idx = usize::MAX;
        let mut cached_block: Option<Arc<WitnessBlockEntry>> = None;
        for suite_idx in matched {
            let block_idx = (suite_idx as usize) / SUITE_BLOCK_SIZE;
            if block_idx != cached_block_idx || cached_block.is_none() {
                cached_block = Some(self.load_suite_block(block_idx)?);
                cached_block_idx = block_idx;
            }
            let WitnessBlockEntry::Suite(ref block) = **cached_block.as_ref().unwrap() else {
                return Err("Mismatched witness suite block cache entry".into());
            };
            let local = (suite_idx as usize)
                .checked_sub(block.first_suite_idx as usize)
                .ok_or_else(|| "Suite index out of block range".to_string())?;
            let suite = block
                .suites
                .get(local)
                .ok_or_else(|| "Suite entry out of bounds".to_string())?;
            out.push(WitnessSummaryOwned {
                id: suite.id.clone(),
                description: suite.description.clone(),
                kind: "discovered",
                status: "discovered",
            });
        }
        Ok(out)
    }

    pub(super) fn expanded_witnesses_for_node_metas(
        &self,
        graph: &SemanticGraph,
        metas: &[&SemanticNodeMeta],
    ) -> Result<Option<Vec<ExpandedWitnessSummary>>, String> {
        if !self.has_suite_targets {
            return Ok(None);
        }
        let mut matched_set: BTreeSet<u32> = BTreeSet::new();
        for meta in metas {
            let m = self.collect_matching_suite_indices_for_parts(
                graph,
                &meta.id,
                &meta.language,
                &meta.name,
                &meta.kind,
            )?;
            matched_set.extend(m);
        }
        let mut out = Vec::with_capacity(matched_set.len());
        let mut cached_block_idx = usize::MAX;
        let mut cached_block: Option<Arc<WitnessBlockEntry>> = None;
        let mut cached_target_idx = usize::MAX;
        let mut cached_target_block: Option<Arc<WitnessBlockEntry>> = None;
        let target_block_size = self.suite_target_block_size();
        let mut cached_intern: Option<Arc<WitnessBlockEntry>> = None;
        for suite_idx in matched_set {
            let block_idx = (suite_idx as usize) / SUITE_BLOCK_SIZE;
            if block_idx != cached_block_idx || cached_block.is_none() {
                cached_block = Some(self.load_suite_block(block_idx)?);
                cached_block_idx = block_idx;
            }
            let WitnessBlockEntry::Suite(ref block) = **cached_block.as_ref().unwrap() else {
                return Err("Mismatched witness suite block cache entry".into());
            };
            let local = (suite_idx as usize)
                .checked_sub(block.first_suite_idx as usize)
                .ok_or_else(|| "Suite index out of block range".to_string())?;
            let suite = block
                .suites
                .get(local)
                .ok_or_else(|| "Suite entry out of bounds".to_string())?;

            let tblock_idx = (suite_idx as usize) / target_block_size;
            if tblock_idx != cached_target_idx || cached_target_block.is_none() {
                cached_target_block = Some(self.load_suite_target_block(tblock_idx)?);
                cached_target_idx = tblock_idx;
            }
            let WitnessBlockEntry::SuiteTarget(ref tblock) =
                **cached_target_block.as_ref().unwrap()
            else {
                return Err("Mismatched witness suite target block cache entry".into());
            };
            let tlocal = (suite_idx as usize)
                .checked_sub(tblock.first_suite_idx as usize)
                .ok_or_else(|| "Suite target index out of block range".to_string())?;
            let target_rec = tblock
                .targets
                .get(tlocal)
                .ok_or_else(|| "Suite target entry out of bounds".to_string())?;

            let target_nodes = if let Some(lang) = target_rec.lang {
                let lang_str = lang.as_str();
                let mut targets: BTreeSet<NodeId> =
                    target_rec.direct_targets.iter().cloned().collect();
                for ident in &target_rec.unbound_idents {
                    graph.visit_node_ids_by_name_and_lang(ident, lang_str, |id| {
                        targets.insert(id.to_owned());
                    });
                }
                if !target_rec.unbound_ident_ids.is_empty() {
                    if cached_intern.is_none() {
                        cached_intern = Some(self.load_intern_table()?);
                    }
                    let WitnessBlockEntry::InternTable(ref intern) = **cached_intern.as_ref().unwrap()
                    else {
                        return Err("Mismatched witness intern table cache entry".into());
                    };
                    let intern_len = intern.sorted_len();
                    for &ident_id in &target_rec.unbound_ident_ids {
                        if (ident_id as usize) >= intern_len {
                            return Err("Witness v4 unbound ident id out of bounds".into());
                        }
                        let ident = intern.sorted_str(ident_id as usize);
                        graph.visit_node_ids_by_name_and_lang(ident, lang_str, |id| {
                            targets.insert(id.to_owned());
                        });
                    }
                }
                if targets.is_empty() {
                    if let Some(ref src_id) = target_rec.self_if_empty_source {
                        targets.insert(src_id.clone());
                    }
                }
                targets.into_iter().collect()
            } else {
                target_rec.direct_targets.clone()
            };
            out.push(ExpandedWitnessSummary {
                id: suite.id.clone(),
                description: suite.description.clone(),
                target_nodes,
            });
        }
        Ok(Some(out))
    }

    pub(super) fn materialize_v4_hot(
        &self,
    ) -> Result<(InternTable, Vec<HotSourceRecord>, Vec<PluginLangBucket>), String> {
        let intern_desc = self
            .intern_table_desc
            .ok_or_else(|| "Missing v4 intern table descriptor".to_string())?;
        let sources_desc = self
            .sources_meta_desc
            .ok_or_else(|| "Missing v4 sources_meta descriptor".to_string())?;
        let intern = decode_intern_table_v4(&self.read_verified_block(intern_desc)?)?;
        let sources_raw = self.read_verified_block(sources_desc)?;
        let mut all_suites = Vec::with_capacity(self.suite_count);
        for sb in &self.suite_blocks {
            let raw = self.read_verified_block(sb.desc)?;
            let (recs, _) = decode_suite_block_v4(&raw, sb.count as usize)?;
            all_suites.extend(recs);
        }
        let mut all_targets = Vec::with_capacity(self.suite_count);
        for tb in &self.suite_target_blocks {
            let raw = self.read_verified_block(tb.desc)?;
            let (recs, _) = decode_suite_target_block_v4(&raw, tb.count as usize)?;
            all_targets.extend(recs);
        }
        assemble_v4_hot_records(intern, &sources_raw, all_suites, all_targets)
    }
}

/// Open and verify a v3 witness index file on disk (streaming full-file SHA-512 check + header
/// verification without decompressing data blocks or `hot_v2`/`edit_v2`).
pub(super) fn open_v3_file(
    path: &Path,
    _sha512_fn: fn(&[u8]) -> [u8; 64],
) -> Result<Arc<BackedWitnessIndex>, String> {
    let file = PositionalWitnessFile::open(path)?;
    let total_len = file.len();

    let mut verify_file = open_shared_readonly(path)?;
    let mut hasher = Sha512::new();
    let payload_len = total_len - V3_TRAILER_LEN as u64;
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = payload_len;
    while remaining > 0 {
        let take = (remaining as usize).min(buf.len());
        verify_file
            .read_exact(&mut buf[..take])
            .map_err(|e| format!("Verify witness index {}: {e}", path.display()))?;
        hasher.update(&buf[..take]);
        remaining -= take as u64;
    }
    let mut expected_file_sha = [0u8; 64];
    verify_file
        .read_exact(&mut expected_file_sha)
        .map_err(|e| format!("Read witness index trailer {}: {e}", path.display()))?;
    let actual_file_sha: [u8; 64] = hasher.finalize().into();
    if actual_file_sha != expected_file_sha {
        return Err("Witness index v3 full-file SHA-512 checksum mismatch".into());
    }
    drop(verify_file);

    let mut preamble = [0u8; V3_PREAMBLE_LEN];
    file.read_exact_at(0, &mut preamble)?;
    let parsed_preamble = parse_v3_preamble(&preamble, total_len)?;

    let hdr_comp = file.read_vec_at(V3_PREAMBLE_LEN as u64, parsed_preamble.comp_len)?;
    let mut hdr_hasher = Sha512::new();
    hdr_hasher.update(&preamble[..40]);
    hdr_hasher.update(&hdr_comp);
    let actual_hdr_sha: [u8; 64] = hdr_hasher.finalize().into();
    if actual_hdr_sha != parsed_preamble.sha512 {
        return Err("Witness index v3 header SHA-512 checksum mismatch".into());
    }

    let hdr_raw = decompress_bounded(&hdr_comp, parsed_preamble.uncomp_len)?;
    let data_start = (V3_PREAMBLE_LEN + parsed_preamble.comp_len) as u64;
    let data_end = total_len - V3_TRAILER_LEN as u64;
    let parsed_hdr = parse_v3_header(
        &hdr_raw,
        parsed_preamble.version,
        parsed_preamble.flags,
        data_start,
        data_end,
    )?;

    Ok(Arc::new(BackedWitnessIndex {
        file,
        format_version: parsed_preamble.version,
        has_suite_targets: (parsed_preamble.flags & FLAG_SUITE_TARGETS) != 0,
        graph_merkle_root: parsed_hdr.graph_merkle_root,
        registry_fingerprints: parsed_hdr.registry_fingerprints,
        suite_count: parsed_hdr.suite_count,
        rust_stmt_self_fallback: parsed_hdr.rust_stmt_self_fallback,
        suite_blocks: parsed_hdr.suite_blocks,
        suite_target_blocks: parsed_hdr.suite_target_blocks,
        key_dir_arena: parsed_hdr.key_dir_arena,
        direct_blocks: parsed_hdr.direct_blocks,
        ident_blocks: parsed_hdr.ident_blocks,
        intern_table_desc: parsed_hdr.intern_table_desc,
        sources_meta_desc: parsed_hdr.sources_meta_desc,
        hot_v2: parsed_hdr.hot_v2,
        edit_v2: parsed_hdr.edit_v2,
        block_cache: Mutex::new(BoundedArcLru::new(
            WorkspaceCacheBudgets::from_env().witness_block_bytes,
        )),
        legacy_hot_fallback: OnceLock::new(),
    }))
}

pub(super) struct V4InMemoryDecoded<'a> {
    pub(super) graph_merkle_root: String,
    pub(super) registry_fingerprints: BTreeMap<String, String>,
    pub(super) intern: InternTable,
    pub(super) builtin_sources: Vec<HotSourceRecord>,
    pub(super) plugin_buckets: Vec<PluginLangBucket>,
    pub(super) edit_comp: &'a [u8],
    pub(super) edit_uncomp_len: usize,
    pub(super) edit_sha512: [u8; 64],
}

pub(super) fn parse_v4_in_memory(bytes: &[u8]) -> Result<V4InMemoryDecoded<'_>, String> {
    if bytes.len() < V3_PREAMBLE_LEN + V3_TRAILER_LEN || bytes.len() > MAX_ENCODED_BYTES {
        return Err("Invalid witness index v4 buffer size".into());
    }
    let payload_end = bytes.len() - V3_TRAILER_LEN;
    let actual_file_sha: [u8; 64] = Sha512::digest(&bytes[..payload_end]).into();
    if actual_file_sha.as_slice() != &bytes[payload_end..] {
        return Err("Witness index v4 full-file SHA-512 checksum mismatch".into());
    }
    let parsed_preamble = parse_v3_preamble(&bytes[..V3_PREAMBLE_LEN], bytes.len() as u64)?;
    if parsed_preamble.version != WITNESS_INDEX_FORMAT_VERSION_V4 {
        return Err(format!(
            "Expected witness index v4, got {}",
            parsed_preamble.version
        ));
    }
    let hdr_start = V3_PREAMBLE_LEN;
    let hdr_end = hdr_start + parsed_preamble.comp_len;
    if hdr_end > payload_end {
        return Err("Witness index v4 header out of bounds".into());
    }
    let hdr_comp = &bytes[hdr_start..hdr_end];
    let mut hdr_hasher = Sha512::new();
    hdr_hasher.update(&bytes[..40]);
    hdr_hasher.update(hdr_comp);
    let actual_hdr_sha: [u8; 64] = hdr_hasher.finalize().into();
    if actual_hdr_sha != parsed_preamble.sha512 {
        return Err("Witness index v4 header SHA-512 checksum mismatch".into());
    }
    let hdr_raw = decompress_bounded(hdr_comp, parsed_preamble.uncomp_len)?;
    let parsed_hdr = parse_v3_header(
        &hdr_raw,
        parsed_preamble.version,
        parsed_preamble.flags,
        hdr_end as u64,
        payload_end as u64,
    )?;

    let read_block = |desc: BlockDesc| -> Result<Vec<u8>, String> {
        let s = desc.file_offset as usize;
        let e = s + desc.comp_len as usize;
        let comp = bytes
            .get(s..e)
            .ok_or_else(|| "Witness v4 block out of bounds".to_string())?;
        let actual: [u8; 64] = Sha512::digest(comp).into();
        if actual != desc.sha512 {
            return Err("Witness v4 block SHA-512 mismatch".into());
        }
        decompress_bounded(comp, desc.uncomp_len as usize)
    };

    let intern_desc = parsed_hdr
        .intern_table_desc
        .ok_or_else(|| "Missing v4 intern table".to_string())?;
    let sources_desc = parsed_hdr
        .sources_meta_desc
        .ok_or_else(|| "Missing v4 sources meta".to_string())?;
    let intern = decode_intern_table_v4(&read_block(intern_desc)?)?;
    let sources_raw = read_block(sources_desc)?;

    let mut all_suites = Vec::with_capacity(parsed_hdr.suite_count);
    for sb in &parsed_hdr.suite_blocks {
        let raw = read_block(sb.desc)?;
        let (recs, _) = decode_suite_block_v4(&raw, sb.count as usize)?;
        all_suites.extend(recs);
    }
    let mut all_targets = Vec::with_capacity(parsed_hdr.suite_count);
    for tb in &parsed_hdr.suite_target_blocks {
        let raw = read_block(tb.desc)?;
        let (recs, _) = decode_suite_target_block_v4(&raw, tb.count as usize)?;
        all_targets.extend(recs);
    }
    let (intern, builtin_sources, plugin_buckets) =
        assemble_v4_hot_records(intern, &sources_raw, all_suites, all_targets)?;

    let edit_start = parsed_hdr.edit_v2.file_offset as usize;
    let edit_end = edit_start + parsed_hdr.edit_v2.comp_len as usize;
    let edit_comp = &bytes[edit_start..edit_end];
    let actual_edit_sha: [u8; 64] = Sha512::digest(edit_comp).into();
    if actual_edit_sha != parsed_hdr.edit_v2.sha512 {
        return Err("Witness index v4 edit section SHA-512 checksum mismatch".into());
    }
    Ok(V4InMemoryDecoded {
        graph_merkle_root: parsed_hdr.graph_merkle_root,
        registry_fingerprints: parsed_hdr.registry_fingerprints,
        intern,
        builtin_sources,
        plugin_buckets,
        edit_comp,
        edit_uncomp_len: parsed_hdr.edit_v2.uncomp_len as usize,
        edit_sha512: parsed_hdr.edit_v2.sha512,
    })
}

/// Extract validated `(hot_v2_comp, hot_v2_uncomp, hot_v2_sha, edit_v2_comp, edit_v2_uncomp, edit_v2_sha)`
/// from an in-memory v3 byte buffer after verifying full-file and header SHA-512 integrity.
pub(super) struct V3InMemorySections<'a> {
    pub(super) hot_comp: &'a [u8],
    pub(super) hot_uncomp_len: usize,
    pub(super) hot_sha512: [u8; 64],
    pub(super) edit_comp: &'a [u8],
    pub(super) edit_uncomp_len: usize,
    pub(super) edit_sha512: [u8; 64],
}

pub(super) fn parse_v3_in_memory(bytes: &[u8]) -> Result<V3InMemorySections<'_>, String> {
    if bytes.len() < V3_PREAMBLE_LEN + V3_TRAILER_LEN || bytes.len() > MAX_ENCODED_BYTES {
        return Err("Invalid witness index v3 buffer size".into());
    }
    let payload_end = bytes.len() - V3_TRAILER_LEN;
    let actual_file_sha: [u8; 64] = Sha512::digest(&bytes[..payload_end]).into();
    if actual_file_sha.as_slice() != &bytes[payload_end..] {
        return Err("Witness index v3 full-file SHA-512 checksum mismatch".into());
    }
    let parsed_preamble = parse_v3_preamble(&bytes[..V3_PREAMBLE_LEN], bytes.len() as u64)?;
    let hdr_start = V3_PREAMBLE_LEN;
    let hdr_end = hdr_start + parsed_preamble.comp_len;
    if hdr_end > payload_end {
        return Err("Witness index v3 header out of bounds".into());
    }
    let hdr_comp = &bytes[hdr_start..hdr_end];
    let mut hdr_hasher = Sha512::new();
    hdr_hasher.update(&bytes[..40]);
    hdr_hasher.update(hdr_comp);
    let actual_hdr_sha: [u8; 64] = hdr_hasher.finalize().into();
    if actual_hdr_sha != parsed_preamble.sha512 {
        return Err("Witness index v3 header SHA-512 checksum mismatch".into());
    }
    let hdr_raw = decompress_bounded(hdr_comp, parsed_preamble.uncomp_len)?;
    let parsed_hdr = parse_v3_header(
        &hdr_raw,
        parsed_preamble.version,
        parsed_preamble.flags,
        hdr_end as u64,
        payload_end as u64,
    )?;

    let hot_v2 = parsed_hdr
        .hot_v2
        .ok_or_else(|| "Witness index v3 missing hot_v2 section".to_string())?;
    let hot_start = hot_v2.file_offset as usize;
    let hot_end = hot_start + hot_v2.comp_len as usize;
    let edit_start = parsed_hdr.edit_v2.file_offset as usize;
    let edit_end = edit_start + parsed_hdr.edit_v2.comp_len as usize;
    let hot_comp = &bytes[hot_start..hot_end];
    let edit_comp = &bytes[edit_start..edit_end];

    let actual_edit_sha: [u8; 64] = Sha512::digest(edit_comp).into();
    if actual_edit_sha != parsed_hdr.edit_v2.sha512 {
        return Err("Witness index v3 edit section SHA-512 checksum mismatch".into());
    }
    Ok(V3InMemorySections {
        hot_comp,
        hot_uncomp_len: hot_v2.uncomp_len as usize,
        hot_sha512: hot_v2.sha512,
        edit_comp,
        edit_uncomp_len: parsed_hdr.edit_v2.uncomp_len as usize,
        edit_sha512: parsed_hdr.edit_v2.sha512,
    })
}

struct PendingSuiteBlock {
    first_suite_idx: u32,
    count: u32,
    block_idx: usize,
}

struct PendingKeyRangeBlock {
    first_key: String,
    last_key: String,
    block_idx: usize,
}

/// Encode a materialized witness index into a compact, self-contained v4 sectioned binary
/// envelope eliminating duplicate `hot_v2` storage, interning suite targets, and front-coding
/// sorted keys and paths.
#[allow(clippy::too_many_arguments)]
pub(super) fn encode_v4_binary(
    graph_merkle_root: &str,
    registry_fingerprints: &BTreeMap<String, String>,
    rust_stmt_self_fallback: &HashMap<NodeId, Vec<u32>>,
    intern: &InternTable,
    builtin_sources: &[HotSourceRecord],
    plugin_buckets: &[PluginLangBucket],
    suites_data: &[SuiteInputV4],
    direct_target_pairs: &[(NodeId, u32)],
    ident_postings: &[IdentPostingSlice<'_>],
    edit_v4_payload: &[u8],
    sha512: fn(&[u8]) -> [u8; 64],
) -> Result<Vec<u8>, String> {
    if edit_v4_payload.len() > MAX_UNCOMPRESSED_BYTES {
        return Err("Witness index v4 edit payload exceeds maximum uncompressed size limit".into());
    }

    let mut raw_blocks: Vec<Vec<u8>> = Vec::new();

    let mut pending_suite_blocks = Vec::new();
    for (chunk_idx, chunk) in suites_data.chunks(SUITE_BLOCK_SIZE).enumerate() {
        let first_suite_idx = (chunk_idx * SUITE_BLOCK_SIZE) as u32;
        let mut buf = Vec::with_capacity(chunk.len() * 32);
        let ids: Vec<&str> = chunk.iter().map(|s| s.id.as_str()).collect();
        write_front_coded_strings_witness(&mut buf, &ids)?;
        for s in chunk {
            if let Some(rest) = s.id.strip_prefix("suite:") {
                if s.description.len() == rest.len() + 2
                    && s.description.starts_with("./")
                    && &s.description[2..] == rest
                {
                    buf.push(0);
                } else if rest
                    .rsplit_once(':')
                    .is_some_and(|(_, tail)| tail == s.description)
                {
                    buf.push(1);
                } else {
                    buf.push(2);
                    write_str(&mut buf, &s.description)?;
                }
            } else {
                buf.push(2);
                write_str(&mut buf, &s.description)?;
            }
            write_sorted_u32_deltas(&mut buf, &s.self_fallback_ident_ids)?;
        }
        let block_idx = raw_blocks.len();
        raw_blocks.push(buf);
        pending_suite_blocks.push(PendingSuiteBlock {
            first_suite_idx,
            count: chunk.len() as u32,
            block_idx,
        });
    }

    let mut pending_suite_target_blocks = Vec::new();
    for (chunk_idx, chunk) in suites_data.chunks(SUITE_TARGET_BLOCK_SIZE_V4).enumerate() {
        let first_suite_idx = (chunk_idx * SUITE_TARGET_BLOCK_SIZE_V4) as u32;
        let mut buf = Vec::with_capacity(chunk.len() * 48);
        write_varint_u32(&mut buf, chunk.len() as u32);
        for s in chunk {
            let lang_bits = match s.lang {
                None => 0u8,
                Some(WitnessLang::Rust) => 1u8,
                Some(WitnessLang::TypeScript) => 2u8,
                Some(WitnessLang::Python) => 3u8,
            };
            let mut hdr = lang_bits;
            if s.self_if_empty_source.is_some() {
                hdr |= 1 << 2;
            }
            if !s.direct_targets.is_empty() {
                hdr |= 1 << 3;
            }
            if !s.unbound_ident_ids.is_empty() {
                hdr |= 1 << 4;
            }
            buf.push(hdr);
            if let Some(ref src_id) = s.self_if_empty_source {
                write_str(&mut buf, src_id)?;
            }
            if !s.direct_targets.is_empty() {
                let refs: Vec<&str> = s.direct_targets.iter().map(String::as_str).collect();
                write_front_coded_strings_witness(&mut buf, &refs)?;
            }
            if !s.unbound_ident_ids.is_empty() {
                write_sorted_u32_deltas(&mut buf, &s.unbound_ident_ids)?;
            }
        }
        let block_idx = raw_blocks.len();
        raw_blocks.push(buf);
        pending_suite_target_blocks.push(PendingSuiteBlock {
            first_suite_idx,
            count: chunk.len() as u32,
            block_idx,
        });
    }

    let mut pending_direct_blocks = Vec::new();
    if !direct_target_pairs.is_empty() {
        let mut cur_entries: Vec<(&str, Vec<u32>)> = Vec::new();
        let mut cur_bytes = 0usize;
        let mut i = 0usize;
        let flush_direct = |cur_entries: &mut Vec<(&str, Vec<u32>)>,
                            raw_blocks: &mut Vec<Vec<u8>>,
                            pending: &mut Vec<PendingKeyRangeBlock>|
         -> Result<(), String> {
            if cur_entries.is_empty() {
                return Ok(());
            }
            let first_key = cur_entries[0].0.to_owned();
            let last_key = cur_entries[cur_entries.len() - 1].0.to_owned();
            let mut buf = Vec::with_capacity(DIRECT_BLOCK_TARGET_BYTES);
            let keys: Vec<&str> = cur_entries.iter().map(|(k, _)| *k).collect();
            write_front_coded_strings_witness(&mut buf, &keys)?;
            for (_, sv) in cur_entries.drain(..) {
                write_sorted_u32_deltas(&mut buf, &sv)?;
            }
            let block_idx = raw_blocks.len();
            raw_blocks.push(buf);
            pending.push(PendingKeyRangeBlock {
                first_key,
                last_key,
                block_idx,
            });
            Ok(())
        };
        while i < direct_target_pairs.len() {
            let key = direct_target_pairs[i].0.as_str();
            let mut suites = Vec::new();
            while i < direct_target_pairs.len() && direct_target_pairs[i].0.as_str() == key {
                let s = direct_target_pairs[i].1;
                if suites.last().copied() != Some(s) {
                    suites.push(s);
                }
                i += 1;
            }
            let est = key.len() / 2 + suites.len() * 2 + 6;
            if !cur_entries.is_empty() && cur_bytes + est > DIRECT_BLOCK_TARGET_BYTES {
                flush_direct(&mut cur_entries, &mut raw_blocks, &mut pending_direct_blocks)?;
                cur_bytes = 0;
            }
            cur_bytes += est;
            cur_entries.push((key, suites));
        }
        flush_direct(&mut cur_entries, &mut raw_blocks, &mut pending_direct_blocks)?;
    }

    let mut pending_ident_blocks = Vec::new();
    if !ident_postings.is_empty() {
        let mut cur_start = 0usize;
        let mut cur_bytes = 0usize;
        let flush_ident = |slice: &[IdentPostingSlice<'_>],
                           raw_blocks: &mut Vec<Vec<u8>>,
                           pending: &mut Vec<PendingKeyRangeBlock>|
         -> Result<(), String> {
            if slice.is_empty() {
                return Ok(());
            }
            let first_key = slice[0].0.to_owned();
            let last_key = slice[slice.len() - 1].0.to_owned();
            let mut buf = Vec::with_capacity(IDENT_BLOCK_TARGET_BYTES);
            let keys: Vec<&str> = slice.iter().map(|(id, _, _, _)| *id).collect();
            write_front_coded_strings_witness(&mut buf, &keys)?;
            for &(_, r, t, p) in slice {
                let mut mask = 0u8;
                if !r.is_empty() {
                    mask |= 1;
                }
                if !t.is_empty() {
                    mask |= 2;
                }
                if !p.is_empty() {
                    mask |= 4;
                }
                buf.push(mask);
                if !r.is_empty() {
                    write_sorted_u32_deltas(&mut buf, r)?;
                }
                if !t.is_empty() {
                    write_sorted_u32_deltas(&mut buf, t)?;
                }
                if !p.is_empty() {
                    write_sorted_u32_deltas(&mut buf, p)?;
                }
            }
            let block_idx = raw_blocks.len();
            raw_blocks.push(buf);
            pending.push(PendingKeyRangeBlock {
                first_key,
                last_key,
                block_idx,
            });
            Ok(())
        };
        for (idx, &(ident, rs, ts, py)) in ident_postings.iter().enumerate() {
            let est = ident.len() / 2 + (rs.len() + ts.len() + py.len()) * 2 + 8;
            if idx > cur_start && cur_bytes + est > IDENT_BLOCK_TARGET_BYTES {
                flush_ident(
                    &ident_postings[cur_start..idx],
                    &mut raw_blocks,
                    &mut pending_ident_blocks,
                )?;
                cur_start = idx;
                cur_bytes = 0;
            }
            cur_bytes += est;
        }
        flush_ident(
            &ident_postings[cur_start..],
            &mut raw_blocks,
            &mut pending_ident_blocks,
        )?;
    }

    let intern_raw = encode_intern_table_v4(intern)?;
    let intern_block_idx = raw_blocks.len();
    raw_blocks.push(intern_raw);

    let sources_meta_raw = encode_sources_meta_v4(builtin_sources, plugin_buckets)?;
    let sources_meta_idx = raw_blocks.len();
    raw_blocks.push(sources_meta_raw);

    let compress_block = |raw: &[u8]| -> Result<(Vec<u8>, u32, [u8; 64]), String> {
        let comp = zstd::stream::encode_all(raw, ZSTD_LEVEL_V4)
            .map_err(|e| format!("Failed to compress witness v4 block: {e}"))?;
        let sha = sha512(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Witness v4 block exceeds u32 uncompressed length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8)
        .min(raw_blocks.len().max(1));
    let (mut comp_blocks, edit_v4_comp) = std::thread::scope(|scope| {
        let compress_ref = &compress_block;
        let edit_handle = scope.spawn(move || compress_ref(edit_v4_payload));
        let blocks: Vec<(Vec<u8>, u32, [u8; 64])> = if workers <= 1 || raw_blocks.len() < 4 {
            raw_blocks
                .iter()
                .map(|b| compress_ref(b))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let chunk_size = raw_blocks.len().div_ceil(workers);
            let handles: Vec<_> = raw_blocks
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|b| compress_ref(b))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(raw_blocks.len() + 1);
            for h in handles {
                let part = h
                    .join()
                    .map_err(|_| "Witness v4 compression thread panicked".to_string())??;
                all.extend(part);
            }
            all
        };
        let edit = edit_handle
            .join()
            .map_err(|_| "Witness v4 edit compression thread panicked".to_string())??;
        Ok::<_, String>((blocks, edit))
    })?;
    drop(raw_blocks);

    let edit_v4_idx = comp_blocks.len();
    comp_blocks.push(edit_v4_comp);

    let mut rel_offsets = Vec::with_capacity(comp_blocks.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_blocks {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }

    let mut hdr_raw = Vec::with_capacity(4096);
    write_str(&mut hdr_raw, graph_merkle_root)?;
    hdr_raw.extend_from_slice(&WITNESS_INDEX_SEMANTICS_VERSION.to_le_bytes());
    write_u32(&mut hdr_raw, registry_fingerprints.len())?;
    for (k, v) in registry_fingerprints {
        write_str(&mut hdr_raw, k)?;
        write_str(&mut hdr_raw, v)?;
    }
    write_u32(&mut hdr_raw, suites_data.len())?;

    let mut sorted_fallbacks: Vec<(&NodeId, &Vec<u32>)> = rust_stmt_self_fallback.iter().collect();
    sorted_fallbacks.sort_by(|a, b| a.0.cmp(b.0));
    write_u32(&mut hdr_raw, sorted_fallbacks.len())?;
    for (nid, sids) in sorted_fallbacks {
        write_str(&mut hdr_raw, nid)?;
        let mut sorted_sids = sids.clone();
        sorted_sids.sort_unstable();
        sorted_sids.dedup();
        write_sorted_u32_deltas(&mut hdr_raw, &sorted_sids)?;
    }

    write_u32(&mut hdr_raw, pending_suite_blocks.len())?;
    for pb in &pending_suite_blocks {
        hdr_raw.extend_from_slice(&pb.first_suite_idx.to_le_bytes());
        hdr_raw.extend_from_slice(&pb.count.to_le_bytes());
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_u32(&mut hdr_raw, pending_direct_blocks.len())?;
    for pb in &pending_direct_blocks {
        write_str(&mut hdr_raw, &pb.first_key)?;
        write_str(&mut hdr_raw, &pb.last_key)?;
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_u32(&mut hdr_raw, pending_ident_blocks.len())?;
    for pb in &pending_ident_blocks {
        write_str(&mut hdr_raw, &pb.first_key)?;
        write_str(&mut hdr_raw, &pb.last_key)?;
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_block_desc(&mut hdr_raw, intern_block_idx, &rel_offsets, &comp_blocks)?;
    write_block_desc(&mut hdr_raw, sources_meta_idx, &rel_offsets, &comp_blocks)?;
    write_block_desc(&mut hdr_raw, edit_v4_idx, &rel_offsets, &comp_blocks)?;

    write_u32(&mut hdr_raw, pending_suite_target_blocks.len())?;
    for pb in &pending_suite_target_blocks {
        hdr_raw.extend_from_slice(&pb.first_suite_idx.to_le_bytes());
        hdr_raw.extend_from_slice(&pb.count.to_le_bytes());
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    let hdr_comp = zstd::stream::encode_all(hdr_raw.as_slice(), ZSTD_LEVEL_V4)
        .map_err(|e| format!("Failed to compress witness v4 header: {e}"))?;
    let total_len = (V3_PREAMBLE_LEN + hdr_comp.len()) as u64 + rel_cur + V3_TRAILER_LEN as u64;
    if total_len > MAX_ENCODED_BYTES as u64 {
        return Err("Encoded witness index v4 exceeds maximum file size limit".into());
    }

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(MAGIC);
    preamble_prefix[8..12].copy_from_slice(&WITNESS_INDEX_FORMAT_VERSION_V4.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&(FLAG_ZSTD | FLAG_SUITE_TARGETS).to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&(hdr_comp.len() as u32).to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(hdr_raw.len() as u32).to_le_bytes());
    preamble_prefix[24..32].copy_from_slice(&total_len.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&0u64.to_le_bytes());

    let mut hdr_hasher = Sha512::new();
    hdr_hasher.update(preamble_prefix);
    hdr_hasher.update(&hdr_comp);
    let hdr_sha512: [u8; 64] = hdr_hasher.finalize().into();

    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&preamble_prefix);
    out.extend_from_slice(&hdr_sha512);
    out.extend_from_slice(&hdr_comp);
    for (comp, _, _) in &comp_blocks {
        out.extend_from_slice(comp);
    }
    let file_sha512 = sha512(&out);
    out.extend_from_slice(&file_sha512);
    Ok(out)
}

/// Legacy v3 encoder retained for backward-compatibility tests.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn encode_v3_binary(
    graph_merkle_root: &str,
    registry_fingerprints: &BTreeMap<String, String>,
    rust_stmt_self_fallback: &HashMap<NodeId, Vec<u32>>,
    suites_data: &[SuiteInputV3],
    direct_target_pairs: &[(NodeId, u32)],
    ident_postings: &[IdentPostingSlice<'_>],
    hot_v2_payload: &[u8],
    edit_v2_payload: &[u8],
    sha512: fn(&[u8]) -> [u8; 64],
) -> Result<Vec<u8>, String> {
    if hot_v2_payload.len() > MAX_UNCOMPRESSED_BYTES
        || edit_v2_payload.len() > MAX_UNCOMPRESSED_BYTES
    {
        return Err("Witness index payload exceeds maximum uncompressed size limit".into());
    }

    let mut raw_blocks: Vec<Vec<u8>> = Vec::new();

    let mut pending_suite_blocks = Vec::new();
    for (chunk_idx, chunk) in suites_data.chunks(SUITE_BLOCK_SIZE).enumerate() {
        let first_suite_idx = (chunk_idx * SUITE_BLOCK_SIZE) as u32;
        let mut buf = Vec::with_capacity(chunk.len() * 64);
        write_u32(&mut buf, chunk.len())?;
        for s in chunk {
            write_str(&mut buf, &s.id)?;
            write_str(&mut buf, &s.description)?;
            write_str_vec(&mut buf, &s.self_fallback_idents)?;
        }
        let block_idx = raw_blocks.len();
        raw_blocks.push(buf);
        pending_suite_blocks.push(PendingSuiteBlock {
            first_suite_idx,
            count: chunk.len() as u32,
            block_idx,
        });
    }

    let mut pending_suite_target_blocks = Vec::new();
    for (chunk_idx, chunk) in suites_data.chunks(SUITE_TARGET_BLOCK_SIZE_V3).enumerate() {
        let first_suite_idx = (chunk_idx * SUITE_TARGET_BLOCK_SIZE_V3) as u32;
        let mut buf = Vec::with_capacity(chunk.len() * 96);
        write_u32(&mut buf, chunk.len())?;
        for s in chunk {
            buf.push(match s.lang {
                None => 0,
                Some(WitnessLang::Rust) => 1,
                Some(WitnessLang::TypeScript) => 2,
                Some(WitnessLang::Python) => 3,
            });
            match s.self_if_empty_source {
                None => buf.push(0),
                Some(ref src_id) => {
                    buf.push(1);
                    write_str(&mut buf, src_id)?;
                }
            }
            write_str_vec(&mut buf, &s.direct_targets)?;
            write_str_vec(&mut buf, &s.unbound_idents)?;
        }
        let block_idx = raw_blocks.len();
        raw_blocks.push(buf);
        pending_suite_target_blocks.push(PendingSuiteBlock {
            first_suite_idx,
            count: chunk.len() as u32,
            block_idx,
        });
    }

    let mut pending_direct_blocks = Vec::new();
    if !direct_target_pairs.is_empty() {
        let mut cur_entries: Vec<(&str, Vec<u32>)> = Vec::new();
        let mut cur_bytes = 0usize;
        let mut i = 0usize;
        while i < direct_target_pairs.len() {
            let key = direct_target_pairs[i].0.as_str();
            let mut suites = Vec::new();
            while i < direct_target_pairs.len() && direct_target_pairs[i].0.as_str() == key {
                let s = direct_target_pairs[i].1;
                if suites.last().copied() != Some(s) {
                    suites.push(s);
                }
                i += 1;
            }
            let est = key.len() + suites.len() * 3 + 8;
            if !cur_entries.is_empty() && cur_bytes + est > DIRECT_BLOCK_TARGET_BYTES {
                let first_key = cur_entries[0].0.to_owned();
                let last_key = cur_entries[cur_entries.len() - 1].0.to_owned();
                let mut buf = Vec::with_capacity(cur_bytes + 16);
                write_u32(&mut buf, cur_entries.len())?;
                for (k, sv) in std::mem::take(&mut cur_entries) {
                    write_str(&mut buf, k)?;
                    write_sorted_u32_deltas(&mut buf, &sv)?;
                }
                let block_idx = raw_blocks.len();
                raw_blocks.push(buf);
                pending_direct_blocks.push(PendingKeyRangeBlock {
                    first_key,
                    last_key,
                    block_idx,
                });
                cur_bytes = 0;
            }
            cur_bytes += est;
            cur_entries.push((key, suites));
        }
        if !cur_entries.is_empty() {
            let first_key = cur_entries[0].0.to_owned();
            let last_key = cur_entries[cur_entries.len() - 1].0.to_owned();
            let mut buf = Vec::with_capacity(cur_bytes + 16);
            write_u32(&mut buf, cur_entries.len())?;
            for (k, sv) in cur_entries {
                write_str(&mut buf, k)?;
                write_sorted_u32_deltas(&mut buf, &sv)?;
            }
            let block_idx = raw_blocks.len();
            raw_blocks.push(buf);
            pending_direct_blocks.push(PendingKeyRangeBlock {
                first_key,
                last_key,
                block_idx,
            });
        }
    }

    let mut pending_ident_blocks = Vec::new();
    if !ident_postings.is_empty() {
        let mut cur_start = 0usize;
        let mut cur_bytes = 0usize;
        for (idx, &(ident, rs, ts, py)) in ident_postings.iter().enumerate() {
            let est = ident.len() + (rs.len() + ts.len() + py.len()) * 2 + 12;
            if idx > cur_start && cur_bytes + est > IDENT_BLOCK_TARGET_BYTES {
                let slice = &ident_postings[cur_start..idx];
                let first_key = slice[0].0.to_owned();
                let last_key = slice[slice.len() - 1].0.to_owned();
                let mut buf = Vec::with_capacity(cur_bytes + 16);
                write_u32(&mut buf, slice.len())?;
                for &(id, r, t, p) in slice {
                    write_str(&mut buf, id)?;
                    write_sorted_u32_deltas(&mut buf, r)?;
                    write_sorted_u32_deltas(&mut buf, t)?;
                    write_sorted_u32_deltas(&mut buf, p)?;
                }
                let block_idx = raw_blocks.len();
                raw_blocks.push(buf);
                pending_ident_blocks.push(PendingKeyRangeBlock {
                    first_key,
                    last_key,
                    block_idx,
                });
                cur_start = idx;
                cur_bytes = 0;
            }
            cur_bytes += est;
        }
        let slice = &ident_postings[cur_start..];
        let first_key = slice[0].0.to_owned();
        let last_key = slice[slice.len() - 1].0.to_owned();
        let mut buf = Vec::with_capacity(cur_bytes + 16);
        write_u32(&mut buf, slice.len())?;
        for &(id, r, t, p) in slice {
            write_str(&mut buf, id)?;
            write_sorted_u32_deltas(&mut buf, r)?;
            write_sorted_u32_deltas(&mut buf, t)?;
            write_sorted_u32_deltas(&mut buf, p)?;
        }
        let block_idx = raw_blocks.len();
        raw_blocks.push(buf);
        pending_ident_blocks.push(PendingKeyRangeBlock {
            first_key,
            last_key,
            block_idx,
        });
    }

    let compress_block = |raw: &[u8]| -> Result<(Vec<u8>, u32, [u8; 64]), String> {
        let comp = zstd::stream::encode_all(raw, ZSTD_LEVEL)
            .map_err(|e| format!("Failed to compress witness v3 block: {e}"))?;
        let sha = sha512(&comp);
        let uncomp_len = u32::try_from(raw.len())
            .map_err(|_| "Witness v3 block exceeds u32 uncompressed length".to_string())?;
        Ok((comp, uncomp_len, sha))
    };

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8)
        .min(raw_blocks.len().max(1));
    let (mut comp_blocks, hot_v2_comp, edit_v2_comp) = std::thread::scope(|scope| {
        let compress_ref = &compress_block;
        let hot_handle = scope.spawn(move || compress_ref(hot_v2_payload));
        let edit_handle = scope.spawn(move || compress_ref(edit_v2_payload));
        let blocks: Vec<(Vec<u8>, u32, [u8; 64])> = if workers <= 1 || raw_blocks.len() < 4 {
            raw_blocks
                .iter()
                .map(|b| compress_ref(b))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let chunk_size = raw_blocks.len().div_ceil(workers);
            let handles: Vec<_> = raw_blocks
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|b| compress_ref(b))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(raw_blocks.len() + 2);
            for h in handles {
                let part = h
                    .join()
                    .map_err(|_| "Witness v3 compression thread panicked".to_string())??;
                all.extend(part);
            }
            all
        };
        let hot = hot_handle
            .join()
            .map_err(|_| "Witness v3 hot compression thread panicked".to_string())??;
        let edit = edit_handle
            .join()
            .map_err(|_| "Witness v3 edit compression thread panicked".to_string())??;
        Ok::<_, String>((blocks, hot, edit))
    })?;
    drop(raw_blocks);

    let hot_v2_idx = comp_blocks.len();
    comp_blocks.push(hot_v2_comp);
    let edit_v2_idx = comp_blocks.len();
    comp_blocks.push(edit_v2_comp);

    let mut rel_offsets = Vec::with_capacity(comp_blocks.len());
    let mut rel_cur = 0u64;
    for (comp, _, _) in &comp_blocks {
        rel_offsets.push(rel_cur);
        rel_cur += comp.len() as u64;
    }

    let mut hdr_raw = Vec::with_capacity(4096);
    write_str(&mut hdr_raw, graph_merkle_root)?;
    hdr_raw.extend_from_slice(&WITNESS_INDEX_SEMANTICS_VERSION.to_le_bytes());
    write_u32(&mut hdr_raw, registry_fingerprints.len())?;
    for (k, v) in registry_fingerprints {
        write_str(&mut hdr_raw, k)?;
        write_str(&mut hdr_raw, v)?;
    }
    write_u32(&mut hdr_raw, suites_data.len())?;

    let mut sorted_fallbacks: Vec<(&NodeId, &Vec<u32>)> = rust_stmt_self_fallback.iter().collect();
    sorted_fallbacks.sort_by(|a, b| a.0.cmp(b.0));
    write_u32(&mut hdr_raw, sorted_fallbacks.len())?;
    for (nid, sids) in sorted_fallbacks {
        write_str(&mut hdr_raw, nid)?;
        let mut sorted_sids = sids.clone();
        sorted_sids.sort_unstable();
        sorted_sids.dedup();
        write_sorted_u32_deltas(&mut hdr_raw, &sorted_sids)?;
    }

    write_u32(&mut hdr_raw, pending_suite_blocks.len())?;
    for pb in &pending_suite_blocks {
        hdr_raw.extend_from_slice(&pb.first_suite_idx.to_le_bytes());
        hdr_raw.extend_from_slice(&pb.count.to_le_bytes());
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_u32(&mut hdr_raw, pending_direct_blocks.len())?;
    for pb in &pending_direct_blocks {
        write_str(&mut hdr_raw, &pb.first_key)?;
        write_str(&mut hdr_raw, &pb.last_key)?;
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_u32(&mut hdr_raw, pending_ident_blocks.len())?;
    for pb in &pending_ident_blocks {
        write_str(&mut hdr_raw, &pb.first_key)?;
        write_str(&mut hdr_raw, &pb.last_key)?;
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    write_block_desc(&mut hdr_raw, hot_v2_idx, &rel_offsets, &comp_blocks)?;
    write_block_desc(&mut hdr_raw, edit_v2_idx, &rel_offsets, &comp_blocks)?;

    write_u32(&mut hdr_raw, pending_suite_target_blocks.len())?;
    for pb in &pending_suite_target_blocks {
        hdr_raw.extend_from_slice(&pb.first_suite_idx.to_le_bytes());
        hdr_raw.extend_from_slice(&pb.count.to_le_bytes());
        write_block_desc(&mut hdr_raw, pb.block_idx, &rel_offsets, &comp_blocks)?;
    }

    let hdr_comp = zstd::stream::encode_all(hdr_raw.as_slice(), ZSTD_LEVEL)
        .map_err(|e| format!("Failed to compress witness v3 header: {e}"))?;
    let total_len = (V3_PREAMBLE_LEN + hdr_comp.len()) as u64 + rel_cur + V3_TRAILER_LEN as u64;
    if total_len > MAX_ENCODED_BYTES as u64 {
        return Err("Encoded witness index v3 exceeds maximum file size limit".into());
    }

    let mut preamble_prefix = [0u8; 40];
    preamble_prefix[0..8].copy_from_slice(MAGIC);
    preamble_prefix[8..12].copy_from_slice(&WITNESS_INDEX_FORMAT_VERSION_V3.to_le_bytes());
    preamble_prefix[12..16].copy_from_slice(&(FLAG_ZSTD | FLAG_SUITE_TARGETS).to_le_bytes());
    preamble_prefix[16..20].copy_from_slice(&(hdr_comp.len() as u32).to_le_bytes());
    preamble_prefix[20..24].copy_from_slice(&(hdr_raw.len() as u32).to_le_bytes());
    preamble_prefix[24..32].copy_from_slice(&total_len.to_le_bytes());
    preamble_prefix[32..40].copy_from_slice(&0u64.to_le_bytes());

    let mut hdr_hasher = Sha512::new();
    hdr_hasher.update(preamble_prefix);
    hdr_hasher.update(&hdr_comp);
    let hdr_sha512: [u8; 64] = hdr_hasher.finalize().into();

    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&preamble_prefix);
    out.extend_from_slice(&hdr_sha512);
    out.extend_from_slice(&hdr_comp);
    for (comp, _, _) in &comp_blocks {
        out.extend_from_slice(comp);
    }
    let file_sha512 = sha512(&out);
    out.extend_from_slice(&file_sha512);
    Ok(out)
}

struct ParsedV3Preamble {
    version: u32,
    flags: u32,
    comp_len: usize,
    uncomp_len: usize,
    sha512: [u8; 64],
}

fn parse_v3_preamble(bytes: &[u8], file_len: u64) -> Result<ParsedV3Preamble, String> {
    if bytes.len() < V3_PREAMBLE_LEN {
        return Err("Truncated witness index preamble".into());
    }
    if &bytes[..8] != MAGIC {
        return Err("Invalid witness index magic".into());
    }
    let ver = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if ver != WITNESS_INDEX_FORMAT_VERSION_V3 && ver != WITNESS_INDEX_FORMAT_VERSION_V4 {
        return Err(format!("Unsupported witness index version {ver}"));
    }
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if (flags & FLAG_ZSTD) == 0 || (flags & !(FLAG_ZSTD | FLAG_SUITE_TARGETS)) != 0 {
        return Err(format!("Unsupported witness index flags {flags}"));
    }
    if ver == WITNESS_INDEX_FORMAT_VERSION_V4 && (flags & FLAG_SUITE_TARGETS) == 0 {
        return Err("Witness index v4 requires FLAG_SUITE_TARGETS".into());
    }
    let comp_len = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let uncomp_len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
    let declared_total = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let reserved = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    if reserved != 0
        || declared_total != file_len
        || comp_len > MAX_V3_HEADER_COMP_BYTES
        || uncomp_len > MAX_UNCOMPRESSED_BYTES
    {
        return Err("Invalid witness index preamble bounds".into());
    }
    let hdr_end = (V3_PREAMBLE_LEN as u64)
        .checked_add(comp_len as u64)
        .and_then(|v| v.checked_add(V3_TRAILER_LEN as u64))
        .ok_or_else(|| "Witness index header overflow".to_string())?;
    if hdr_end > file_len {
        return Err("Witness index header exceeds file length".into());
    }
    let sha512: [u8; 64] = bytes[40..104].try_into().unwrap();
    Ok(ParsedV3Preamble {
        version: ver,
        flags,
        comp_len,
        uncomp_len,
        sha512,
    })
}

struct ParsedV3Header {
    graph_merkle_root: String,
    registry_fingerprints: BTreeMap<String, String>,
    suite_count: usize,
    rust_stmt_self_fallback: HashMap<NodeId, Vec<u32>>,
    suite_blocks: Vec<SuiteBlockDesc>,
    suite_target_blocks: Vec<SuiteBlockDesc>,
    key_dir_arena: CompactStrArena,
    direct_blocks: Vec<KeyRangeBlockDesc>,
    ident_blocks: Vec<KeyRangeBlockDesc>,
    intern_table_desc: Option<BlockDesc>,
    sources_meta_desc: Option<BlockDesc>,
    hot_v2: Option<BlockDesc>,
    edit_v2: BlockDesc,
}

fn parse_v3_header(
    raw: &[u8],
    version: u32,
    flags: u32,
    data_start: u64,
    data_end: u64,
) -> Result<ParsedV3Header, String> {
    let mut r = Reader::new(raw);
    let graph_merkle_root = r.read_str()?;
    let semantics_version = r.read_u32()?;
    if semantics_version != WITNESS_INDEX_SEMANTICS_VERSION {
        return Err(format!(
            "Unsupported witness index semantics version {semantics_version}"
        ));
    }
    let fp_len = r.read_u32()? as usize;
    let mut registry_fingerprints = BTreeMap::new();
    for _ in 0..fp_len {
        let k = r.read_str()?;
        let v = r.read_str()?;
        registry_fingerprints.insert(k, v);
    }
    let suite_count = r.read_u32()? as usize;

    let fallback_count = r.read_u32()? as usize;
    let mut rust_stmt_self_fallback = HashMap::with_capacity(fallback_count.min(4096));
    for _ in 0..fallback_count {
        let nid = r.read_str()?;
        let sids = read_sorted_u32_deltas_bounded(&mut r, suite_count as u32)?;
        rust_stmt_self_fallback.insert(nid, sids);
    }

    let sb_count = r.read_u32()? as usize;
    let mut suite_blocks = Vec::with_capacity(sb_count.min(4096));
    let mut expected_suite_idx = 0u32;
    for _ in 0..sb_count {
        let first_suite_idx = r.read_u32()?;
        let count = r.read_u32()?;
        if first_suite_idx != expected_suite_idx || count == 0 {
            return Err("Invalid witness suite block range".into());
        }
        expected_suite_idx = expected_suite_idx
            .checked_add(count)
            .ok_or_else(|| "Suite block count overflow".to_string())?;
        let desc = read_block_desc(&mut r, data_start, data_end, MAX_V3_BLOCK_UNCOMP_BYTES)?;
        suite_blocks.push(SuiteBlockDesc {
            first_suite_idx,
            count,
            desc,
        });
    }
    if expected_suite_idx as usize != suite_count {
        return Err("Witness suite block total does not match suite_count".into());
    }

    let mut key_dir_builder = CompactStrArenaBuilder::default();
    let db_count = r.read_u32()? as usize;
    let mut direct_blocks = Vec::with_capacity(db_count.min(4096));
    let mut prev_last: Option<String> = None;
    for _ in 0..db_count {
        let first_key = r.read_str()?;
        let last_key = r.read_str()?;
        if first_key > last_key {
            return Err("Witness direct block key range inverted".into());
        }
        if let Some(ref prev) = prev_last {
            if first_key <= *prev {
                return Err("Witness direct blocks are not strictly sorted".into());
            }
        }
        let first_span = key_dir_builder.push(&first_key)?;
        let last_span = key_dir_builder.push(&last_key)?;
        prev_last = Some(last_key);
        let desc = read_block_desc(&mut r, data_start, data_end, MAX_V3_BLOCK_UNCOMP_BYTES)?;
        direct_blocks.push(KeyRangeBlockDesc {
            first_key: first_span,
            last_key: last_span,
            desc,
        });
    }

    let ib_count = r.read_u32()? as usize;
    let mut ident_blocks = Vec::with_capacity(ib_count.min(4096));
    let mut prev_ident: Option<String> = None;
    for _ in 0..ib_count {
        let first_key = r.read_str()?;
        let last_key = r.read_str()?;
        if first_key > last_key {
            return Err("Witness ident block key range inverted".into());
        }
        if let Some(ref prev) = prev_ident {
            if first_key <= *prev {
                return Err("Witness ident blocks are not strictly sorted".into());
            }
        }
        let first_span = key_dir_builder.push(&first_key)?;
        let last_span = key_dir_builder.push(&last_key)?;
        prev_ident = Some(last_key);
        let desc = read_block_desc(&mut r, data_start, data_end, MAX_V3_BLOCK_UNCOMP_BYTES)?;
        ident_blocks.push(KeyRangeBlockDesc {
            first_key: first_span,
            last_key: last_span,
            desc,
        });
    }
    let key_dir_arena = key_dir_builder.finish();

    let (intern_table_desc, sources_meta_desc, hot_v2, edit_v2) =
        if version >= WITNESS_INDEX_FORMAT_VERSION_V4 {
            let intern_desc = read_block_desc(&mut r, data_start, data_end, MAX_UNCOMPRESSED_BYTES)?;
            let sources_desc =
                read_block_desc(&mut r, data_start, data_end, MAX_UNCOMPRESSED_BYTES)?;
            let edit_desc = read_block_desc(&mut r, data_start, data_end, MAX_UNCOMPRESSED_BYTES)?;
            (Some(intern_desc), Some(sources_desc), None, edit_desc)
        } else {
            let hot_desc = read_block_desc(&mut r, data_start, data_end, MAX_UNCOMPRESSED_BYTES)?;
            let edit_desc = read_block_desc(&mut r, data_start, data_end, MAX_UNCOMPRESSED_BYTES)?;
            (None, None, Some(hot_desc), edit_desc)
        };
    let suite_target_blocks = if (flags & FLAG_SUITE_TARGETS) != 0 {
        let target_block_count = r.read_u32()? as usize;
        let mut blocks = Vec::with_capacity(target_block_count.min(16_384));
        let mut expected_idx = 0u32;
        for _ in 0..target_block_count {
            let first_suite_idx = r.read_u32()?;
            let count = r.read_u32()?;
            if first_suite_idx != expected_idx || count == 0 {
                return Err("Invalid witness suite target block range".into());
            }
            expected_idx = expected_idx
                .checked_add(count)
                .ok_or_else(|| "Suite target block count overflow".to_string())?;
            let desc = read_block_desc(&mut r, data_start, data_end, MAX_V3_BLOCK_UNCOMP_BYTES)?;
            blocks.push(SuiteBlockDesc {
                first_suite_idx,
                count,
                desc,
            });
        }
        if expected_idx as usize != suite_count {
            return Err("Witness suite target block total does not match suite_count".into());
        }
        blocks
    } else {
        Vec::new()
    };
    if r.remaining() != 0 {
        return Err("Trailing bytes in witness index header".into());
    }

    Ok(ParsedV3Header {
        graph_merkle_root,
        registry_fingerprints,
        suite_count,
        rust_stmt_self_fallback,
        suite_blocks,
        suite_target_blocks,
        key_dir_arena,
        direct_blocks,
        ident_blocks,
        intern_table_desc,
        sources_meta_desc,
        hot_v2,
        edit_v2,
    })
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

pub(super) fn write_front_coded_strings_witness(
    out: &mut Vec<u8>,
    items: &[&str],
) -> Result<(), String> {
    write_varint_u32(
        out,
        u32::try_from(items.len()).map_err(|_| "Witness front-coded list exceeds u32")?,
    );
    let mut prev = "";
    for &s in items {
        let shared = shared_prefix_utf8_bytes(prev, s);
        let suffix = &s.as_bytes()[shared..];
        write_varint_u32(out, shared as u32);
        write_varint_u32(out, suffix.len() as u32);
        out.extend_from_slice(suffix);
        prev = s;
    }
    Ok(())
}

pub(super) fn read_front_coded_strings_witness(
    r: &mut Reader<'_>,
    require_sorted: bool,
) -> Result<Vec<String>, String> {
    let count = read_varint_u32_slice(r)? as usize;
    let mut out: Vec<String> = Vec::with_capacity(count.min(65_536));
    let mut buf: Vec<u8> = Vec::new();
    for i in 0..count {
        let shared = read_varint_u32_slice(r)? as usize;
        let suffix_len = read_varint_u32_slice(r)? as usize;
        if shared > buf.len() {
            return Err("Witness front-coded shared prefix out of bounds".into());
        }
        let suffix = r.read_bytes(suffix_len)?;
        buf.truncate(shared);
        buf.extend_from_slice(suffix);
        let s = std::str::from_utf8(&buf)
            .map_err(|_| "Invalid UTF-8 in front-coded witness string".to_string())?;
        if require_sorted && i > 0 && s <= out[i - 1].as_str() {
            return Err("Witness front-coded strings are not strictly sorted".into());
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn encode_intern_table_v4(intern: &InternTable) -> Result<Vec<u8>, String> {
    let count = intern.sorted_len();
    let mut out = Vec::with_capacity(intern.sorted_bytes.len() / 2 + 16);
    let mut items = Vec::with_capacity(count);
    for i in 0..count {
        items.push(intern.sorted_str(i));
    }
    write_front_coded_strings_witness(&mut out, &items)?;
    Ok(out)
}

fn decode_intern_table_v4(raw: &[u8]) -> Result<InternTable, String> {
    let mut r = Reader::new(raw);
    let count = read_varint_u32_slice(&mut r)? as usize;
    let mut sorted_bytes: Vec<u8> = Vec::with_capacity(raw.len());
    let mut sorted_offsets: Vec<u32> = Vec::with_capacity(count.saturating_add(1));
    if count > 0 {
        sorted_offsets.push(0);
    }
    let mut prev_start = 0usize;
    let mut prev_end = 0usize;
    for i in 0..count {
        let shared = read_varint_u32_slice(&mut r)? as usize;
        let suffix_len = read_varint_u32_slice(&mut r)? as usize;
        let prev_len = prev_end - prev_start;
        if shared > prev_len {
            return Err("Witness v4 intern shared prefix out of bounds".into());
        }
        let suffix = r.read_bytes(suffix_len)?;
        let cur_start = sorted_bytes.len();
        if shared > 0 {
            sorted_bytes.reserve(shared + suffix_len);
            sorted_bytes.extend_from_within(prev_start..prev_start + shared);
        }
        sorted_bytes.extend_from_slice(suffix);
        let cur_end = sorted_bytes.len();
        let cur_str = std::str::from_utf8(&sorted_bytes[cur_start..cur_end])
            .map_err(|_| "Invalid UTF-8 in witness v4 intern table".to_string())?;
        if i > 0 {
            let prev_str = std::str::from_utf8(&sorted_bytes[prev_start..prev_end])
                .map_err(|_| "Invalid UTF-8 in witness v4 intern table".to_string())?;
            if prev_str >= cur_str {
                return Err("Witness v4 intern table is not strictly sorted".into());
            }
        }
        let off_u32 = u32::try_from(cur_end)
            .map_err(|_| "Witness v4 intern table exceeds u32".to_string())?;
        sorted_offsets.push(off_u32);
        prev_start = cur_start;
        prev_end = cur_end;
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in witness v4 intern table".into());
    }
    Ok(InternTable {
        sorted_bytes,
        sorted_offsets,
        extra: Vec::new(),
        extra_map: HashMap::new(),
    })
}

fn encode_sources_meta_v4(
    builtin_sources: &[HotSourceRecord],
    plugin_buckets: &[PluginLangBucket],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(builtin_sources.len() * 24 + 64);
    let src_ids: Vec<&str> = builtin_sources
        .iter()
        .map(|s| s.source_node_id.as_str())
        .collect();
    let paths: Vec<&str> = builtin_sources.iter().map(|s| s.path.as_str()).collect();
    write_front_coded_strings_witness(&mut out, &src_ids)?;
    write_front_coded_strings_witness(&mut out, &paths)?;
    for src in builtin_sources {
        let meta_byte = (src.language as u8) | if src.is_rust_statement { 4 } else { 0 };
        out.push(meta_byte);
        write_varint_u32(
            &mut out,
            u32::try_from(src.cases.len()).map_err(|_| "Witness case count overflow")?,
        );
    }
    write_varint_u32(
        &mut out,
        u32::try_from(plugin_buckets.len()).map_err(|_| "Witness plugin bucket count overflow")?,
    );
    for b in plugin_buckets {
        write_str(&mut out, &b.lang_id)?;
        write_varint_u32(
            &mut out,
            u32::try_from(b.witnesses.len()).map_err(|_| "Witness plugin count overflow")?,
        );
    }
    Ok(out)
}

fn decode_suite_block_v4(
    raw: &[u8],
    expected_count: usize,
) -> Result<(Vec<SuiteRecordV3>, usize), String> {
    let mut r = Reader::new(raw);
    let ids = read_front_coded_strings_witness(&mut r, false)?;
    if ids.len() != expected_count {
        return Err("Witness v4 suite block count mismatch".into());
    }
    let mut suites = Vec::with_capacity(expected_count);
    let mut approx_bytes = 64usize;
    for id in ids {
        let desc_tag = r.read_u8()?;
        let description = match desc_tag {
            0 => {
                let rest = id
                    .strip_prefix("suite:")
                    .ok_or_else(|| "Invalid witness v4 suite prefix for tag 0".to_string())?;
                format!("./{rest}")
            }
            1 => {
                let rest = id
                    .strip_prefix("suite:")
                    .ok_or_else(|| "Invalid witness v4 suite prefix for tag 1".to_string())?;
                let (_, tail) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| "Invalid witness v4 suite selector for tag 1".to_string())?;
                tail.to_owned()
            }
            2 => r.read_str()?,
            other => return Err(format!("Invalid witness v4 description tag {other}")),
        };
        let self_fallback_ident_ids = read_sorted_u32_deltas_unbounded(&mut r)?;
        approx_bytes += id.len() + description.len() + self_fallback_ident_ids.len() * 4 + 64;
        suites.push(SuiteRecordV3 {
            id,
            description,
            self_fallback_idents: Vec::new(),
            self_fallback_ident_ids,
        });
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in witness v4 suite block".into());
    }
    Ok((suites, approx_bytes))
}

fn decode_suite_target_block_v4(
    raw: &[u8],
    expected_count: usize,
) -> Result<(Vec<SuiteTargetRecordV3>, usize), String> {
    let mut r = Reader::new(raw);
    let count = read_varint_u32_slice(&mut r)? as usize;
    if count != expected_count {
        return Err("Witness v4 suite target block count mismatch".into());
    }
    let mut targets = Vec::with_capacity(count);
    let mut approx_bytes = 64usize;
    for _ in 0..count {
        let hdr = r.read_u8()?;
        if (hdr & !0x1f) != 0 {
            return Err(format!("Invalid witness v4 suite target header {hdr}"));
        }
        let lang = match hdr & 0x03 {
            0 => None,
            1 => Some(WitnessLang::Rust),
            2 => Some(WitnessLang::TypeScript),
            3 => Some(WitnessLang::Python),
            _ => unreachable!(),
        };
        let self_if_empty_source = if (hdr & (1 << 2)) != 0 {
            Some(r.read_str()?)
        } else {
            None
        };
        let direct_targets = if (hdr & (1 << 3)) != 0 {
            read_front_coded_strings_witness(&mut r, false)?
        } else {
            Vec::new()
        };
        let unbound_ident_ids = if (hdr & (1 << 4)) != 0 {
            read_sorted_u32_deltas_unbounded(&mut r)?
        } else {
            Vec::new()
        };
        approx_bytes += direct_targets.len() * 32 + unbound_ident_ids.len() * 4 + 48;
        targets.push(SuiteTargetRecordV3 {
            lang,
            self_if_empty_source,
            direct_targets,
            unbound_idents: Vec::new(),
            unbound_ident_ids,
        });
    }
    if r.remaining() != 0 {
        return Err("Trailing bytes in witness v4 suite target block".into());
    }
    Ok((targets, approx_bytes))
}

fn assemble_v4_hot_records(
    intern: InternTable,
    sources_raw: &[u8],
    all_suites: Vec<SuiteRecordV3>,
    all_targets: Vec<SuiteTargetRecordV3>,
) -> Result<(InternTable, Vec<HotSourceRecord>, Vec<PluginLangBucket>), String> {
    if all_suites.len() != all_targets.len() {
        return Err("Witness v4 suite and target count mismatch".into());
    }
    let intern_len = intern.sorted_len() as u32;
    let mut r = Reader::new(sources_raw);
    let src_ids = read_front_coded_strings_witness(&mut r, true)?;
    let paths = read_front_coded_strings_witness(&mut r, false)?;
    if src_ids.len() != paths.len() {
        return Err("Witness v4 sources_meta id/path count mismatch".into());
    }
    let mut pair_iter = all_suites.into_iter().zip(all_targets);
    let mut builtin_sources = Vec::with_capacity(src_ids.len());
    for (source_node_id, path) in src_ids.into_iter().zip(paths) {
        let meta_byte = r.read_u8()?;
        if (meta_byte & !0x07) != 0 {
            return Err(format!("Invalid witness v4 source meta byte {meta_byte}"));
        }
        let language = WitnessLang::from_u8(meta_byte & 0x03)?;
        let is_rust_statement = (meta_byte & 0x04) != 0;
        let case_count = read_varint_u32_slice(&mut r)? as usize;
        let mut cases = Vec::with_capacity(case_count.min(1024));
        for _ in 0..case_count {
            let (suite, target) = pair_iter
                .next()
                .ok_or_else(|| "Witness v4 truncated builtin suite stream".to_string())?;
            if target.unbound_ident_ids.iter().any(|&id| id >= intern_len) {
                return Err("Witness v4 unbound ident id exceeds intern table".into());
            }
            cases.push(HotCaseRecord {
                id: suite.id,
                description: suite.description,
                self_if_targets_empty: target.self_if_empty_source.is_some(),
                resolved_direct_targets: target.direct_targets,
                unbound_idents: target.unbound_ident_ids,
            });
        }
        builtin_sources.push(HotSourceRecord {
            source_node_id,
            language,
            path,
            is_rust_statement,
            cases,
        });
    }
    let plugin_count = read_varint_u32_slice(&mut r)? as usize;
    let mut plugin_buckets = Vec::with_capacity(plugin_count.min(256));
    for _ in 0..plugin_count {
        let lang_id = r.read_str()?;
        let w_count = read_varint_u32_slice(&mut r)? as usize;
        let mut witnesses = Vec::with_capacity(w_count.min(4096));
        for _ in 0..w_count {
            let (suite, target) = pair_iter
                .next()
                .ok_or_else(|| "Witness v4 truncated plugin suite stream".to_string())?;
            witnesses.push(PluginWitnessRecord {
                id: suite.id,
                description: suite.description,
                target_nodes: target.direct_targets,
            });
        }
        plugin_buckets.push(PluginLangBucket { lang_id, witnesses });
    }
    if !plugin_buckets.windows(2).all(|w| w[0].lang_id < w[1].lang_id) {
        return Err("Unsorted or duplicate plugin witness buckets in v4".into());
    }
    if r.remaining() != 0 || pair_iter.next().is_some() {
        return Err("Trailing data in witness v4 sources_meta or suite stream".into());
    }
    Ok((intern, builtin_sources, plugin_buckets))
}

fn read_sorted_u32_deltas_unbounded(r: &mut Reader<'_>) -> Result<Vec<u32>, String> {
    let len = read_varint_u32_slice(r)? as usize;
    let mut out = Vec::with_capacity(len.min(r.remaining()));
    let mut prev = 0u32;
    for i in 0..len {
        let delta = read_varint_u32_slice(r)?;
        let val = if i == 0 {
            delta
        } else {
            prev.checked_add(1)
                .and_then(|v| v.checked_add(delta))
                .ok_or_else(|| "Witness v4 delta overflow".to_string())?
        };
        out.push(val);
        prev = val;
    }
    Ok(out)
}

fn write_block_desc(
    out: &mut Vec<u8>,
    idx: usize,
    rel_offsets: &[u64],
    comp_blocks: &[(Vec<u8>, u32, [u8; 64])],
) -> Result<(), String> {
    let (comp, uncomp_len, sha) = &comp_blocks[idx];
    let comp_len = u32::try_from(comp.len())
        .map_err(|_| "Witness v3 compressed block exceeds u32".to_string())?;
    out.extend_from_slice(&rel_offsets[idx].to_le_bytes());
    out.extend_from_slice(&comp_len.to_le_bytes());
    out.extend_from_slice(&uncomp_len.to_le_bytes());
    out.extend_from_slice(sha);
    Ok(())
}

fn read_block_desc(
    r: &mut Reader<'_>,
    data_start: u64,
    data_end: u64,
    max_uncomp: usize,
) -> Result<BlockDesc, String> {
    let rel_bytes = r.read_bytes(8)?;
    let rel_offset = u64::from_le_bytes(rel_bytes.try_into().unwrap());
    let comp_len = r.read_u32()?;
    let uncomp_len = r.read_u32()?;
    let sha_bytes = r.read_bytes(64)?;
    let sha512: [u8; 64] = sha_bytes.try_into().unwrap();
    let file_offset = data_start
        .checked_add(rel_offset)
        .ok_or_else(|| "Witness block offset overflow".to_string())?;
    let end = file_offset
        .checked_add(u64::from(comp_len))
        .ok_or_else(|| "Witness block end overflow".to_string())?;
    if end > data_end || (uncomp_len as usize) > max_uncomp {
        return Err("Witness block descriptor out of bounds".into());
    }
    Ok(BlockDesc {
        file_offset,
        comp_len,
        uncomp_len,
        sha512,
    })
}

fn read_sorted_u32_deltas_bounded(r: &mut Reader<'_>, bound: u32) -> Result<Vec<u32>, String> {
    let len = read_varint_u32_slice(r)? as usize;
    let mut out = Vec::with_capacity(len.min(r.remaining()));
    let mut prev = 0u32;
    for i in 0..len {
        let delta = read_varint_u32_slice(r)?;
        let val = if i == 0 {
            delta
        } else {
            prev.checked_add(1)
                .and_then(|v| v.checked_add(delta))
                .ok_or_else(|| "Witness suite delta overflow".to_string())?
        };
        if val >= bound {
            return Err("Witness suite index out of bounds".into());
        }
        out.push(val);
        prev = val;
    }
    Ok(out)
}
