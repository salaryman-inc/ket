//! Pluggable [`StorageCodec`] architecture with deterministic `FastCDC` chunking,
//! causal-parent Zstd delta compression, raw fallback, and mandatory fail-closed
//! bit-exact `SHA-512` round-trip verification.

use ket_core::BlobRef;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

/// Minimum `FastCDC` chunk size (64 KiB).
pub const FASTCDC_MIN_SIZE: usize = 64 * 1024;
/// Target average `FastCDC` chunk size (256 KiB).
pub const FASTCDC_AVG_SIZE: usize = 256 * 1024;
/// Maximum `FastCDC` chunk size (1 MiB).
pub const FASTCDC_MAX_SIZE: usize = 1024 * 1024;
/// Minimum file size considered for causal-parent Zstd delta when below `FASTCDC_MIN_SIZE`.
pub const ZSTD_SMALL_DELTA_MIN_BYTES: usize = 4 * 1024;
/// `FastCDC` chunk reuse fraction below which causal-parent Zstd delta is attempted.
pub const ZSTD_DELTA_LOW_REUSE_NUMERATOR: u64 = 40;
/// Denominator for [`ZSTD_DELTA_LOW_REUSE_NUMERATOR`] (40 / 100 = 40%).
pub const ZSTD_DELTA_LOW_REUSE_DENOMINATOR: u64 = 100;
/// Default maximum causal-parent Zstd delta chain depth before forcing a keyframe.
pub const DEFAULT_MAX_DELTA_CHAIN_DEPTH: u32 = 8;
/// Default Zstd compression level for causal-parent deltas.
pub const DEFAULT_ZSTD_DELTA_LEVEL: i32 = 3;
/// Maximum Zstd window log supported for causal-parent patch-from deltas (128 MiB).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 27;
/// Current serialized [`ChunkManifest`] format version.
pub const CHUNK_MANIFEST_VERSION: u32 = 1;

/// Built-in codec ID for raw single-chunk content-addressed blobs.
pub const CODEC_ID_RAW: &str = "raw-sha512-v1";
/// Built-in codec ID for deterministic `FastCDC` variable-size chunk trees.
pub const CODEC_ID_FASTCDC: &str = "fastcdc-sha512-v1";
/// Built-in codec ID for causal-parent Zstd dictionary/patch-from deltas.
pub const CODEC_ID_ZSTD_DELTA: &str = "zstd-causal-delta-v1";

const FASTCDC_MASK_S: u64 = 0x0000_d903_0353_0000;
const FASTCDC_MASK_L: u64 = 0x0000_d900_0353_0000;
const ZSTD_RAW_DICT_DOMAIN_PREFIX: &[u8; 4] = b"KETD";

static FASTCDC_GEAR_TABLE: OnceLock<[u64; 256]> = OnceLock::new();

fn gear_table() -> &'static [u64; 256] {
    FASTCDC_GEAR_TABLE.get_or_init(|| {
        let mut table = [0u64; 256];
        for (idx, slot) in table.iter_mut().enumerate() {
            let mut h = Sha512::new();
            h.update(b"ket-fastcdc-gear-v1:");
            h.update([idx as u8]);
            let digest = h.finalize();
            let mut word = [0u8; 8];
            word.copy_from_slice(&digest[..8]);
            *slot = u64::from_le_bytes(word);
        }
        table
    })
}

/// Compute lowercase hex `SHA-512` of `bytes`.
pub fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

/// Validate that `digest` is a canonical 128-char lowercase hex `SHA-512` string.
pub fn validate_sha512_hex(digest: &str) -> Result<(), String> {
    if digest.len() != 128 || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "Invalid SHA-512 digest '{digest}': expected 128 lowercase hex characters"
        ));
    }
    Ok(())
}

/// Deterministic `FastCDC` cut-point finder returning the byte length of the next chunk in `buf`.
pub fn fastcdc_next_cut(buf: &[u8], min_size: usize, avg_size: usize, max_size: usize) -> usize {
    let remaining = buf.len();
    if remaining <= min_size {
        return remaining;
    }
    let limit = remaining.min(max_size);
    let normal = remaining.min(avg_size).max(min_size);
    let gear = gear_table();
    let mut fp = 0u64;
    let mut i = min_size;
    while i < normal {
        fp = (fp << 1).wrapping_add(gear[usize::from(buf[i])]);
        if (fp & FASTCDC_MASK_S) == 0 {
            return i + 1;
        }
        i += 1;
    }
    while i < limit {
        fp = (fp << 1).wrapping_add(gear[usize::from(buf[i])]);
        if (fp & FASTCDC_MASK_L) == 0 {
            return i + 1;
        }
        i += 1;
    }
    limit
}

/// Deterministically split `bytes` into `FastCDC` variable-size chunk ranges (`64 KiB ..= 1 MiB`).
pub fn fastcdc_boundaries(bytes: &[u8]) -> Vec<Range<usize>> {
    fastcdc_boundaries_with_params(bytes, FASTCDC_MIN_SIZE, FASTCDC_AVG_SIZE, FASTCDC_MAX_SIZE)
}

/// Deterministically split `bytes` into `FastCDC` variable-size chunk ranges with explicit bounds.
pub fn fastcdc_boundaries_with_params(
    bytes: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Vec<Range<usize>> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let len = fastcdc_next_cut(&bytes[offset..], min_size, avg_size, max_size);
        ranges.push(offset..offset + len);
        offset += len;
    }
    ranges
}

/// Leaf entry inside a `SHA-512` Merkle [`ChunkTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkLeaf {
    pub sha512: String,
    pub byte_len: u64,
}

/// Content-addressed `SHA-512` Merkle tree over ordered chunk leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkTree {
    pub leaves: Vec<ChunkLeaf>,
    pub tree_root: String,
    pub total_bytes: u64,
}

fn leaf_merkle_hash(leaf: &ChunkLeaf) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"ket-chunk-leaf-v1:");
    h.update(leaf.byte_len.to_be_bytes());
    h.update(leaf.sha512.as_bytes());
    h.finalize().into()
}

fn compute_merkle_root_from_leaves(leaves: &[ChunkLeaf]) -> String {
    if leaves.is_empty() {
        return hex::encode(Sha512::digest(b"ket-chunk-empty-v1:"));
    }
    let mut level: Vec<[u8; 64]> = leaves.iter().map(leaf_merkle_hash).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0usize;
        while idx < level.len() {
            if idx + 1 < level.len() {
                let mut h = Sha512::new();
                h.update(b"ket-chunk-node-v1:");
                h.update(level[idx]);
                h.update(level[idx + 1]);
                next.push(h.finalize().into());
            } else {
                next.push(level[idx]);
            }
            idx += 2;
        }
        level = next;
    }
    hex::encode(level[0])
}

/// Construct a deterministic `SHA-512` Merkle [`ChunkTree`] from ordered `leaves`.
pub fn build_chunk_tree(leaves: Vec<ChunkLeaf>) -> ChunkTree {
    let total_bytes = leaves.iter().map(|l| l.byte_len).sum();
    let tree_root = compute_merkle_root_from_leaves(&leaves);
    ChunkTree {
        leaves,
        tree_root,
        total_bytes,
    }
}

/// Verify that a [`ChunkTree`]'s leaf digests, total byte length, and `tree_root` are valid.
pub fn verify_chunk_tree(tree: &ChunkTree) -> Result<(), String> {
    let mut sum = 0u64;
    for leaf in &tree.leaves {
        validate_sha512_hex(&leaf.sha512)?;
        sum = sum
            .checked_add(leaf.byte_len)
            .ok_or_else(|| "ChunkTree total byte length overflow".to_string())?;
    }
    if sum != tree.total_bytes {
        return Err(format!(
            "ChunkTree total_bytes mismatch: header {}, sum {}",
            tree.total_bytes, sum
        ));
    }
    let expected = compute_merkle_root_from_leaves(&tree.leaves);
    if expected != tree.tree_root {
        return Err(format!(
            "ChunkTree root mismatch: expected {expected}, got {}",
            tree.tree_root
        ));
    }
    Ok(())
}

/// Recipe describing how to reconstruct exact original bytes from stored content-addressed chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageRecipe {
    /// Raw single content-addressed blob chunk.
    Raw {
        #[serde(rename = "chunkSha512")]
        chunk_sha512: String,
        #[serde(rename = "byteLen")]
        byte_len: u64,
    },
    /// Ordered concatenation of deterministic `FastCDC` chunks.
    FastCdc {
        chunks: Vec<ChunkLeaf>,
        #[serde(rename = "minSize")]
        min_size: usize,
        #[serde(rename = "avgSize")]
        avg_size: usize,
        #[serde(rename = "maxSize")]
        max_size: usize,
    },
    /// Causal-parent Zstd raw-dictionary (`patch-from`) delta with bounded chain depth.
    ZstdCausalDelta {
        #[serde(rename = "parentSha512")]
        parent_sha512: String,
        #[serde(rename = "parentManifest")]
        parent_manifest: String,
        #[serde(rename = "deltaChunkSha512")]
        delta_chunk_sha512: String,
        #[serde(rename = "deltaByteLen")]
        delta_byte_len: u64,
        #[serde(rename = "targetByteLen")]
        target_byte_len: u64,
        #[serde(rename = "chainDepth")]
        chain_depth: u32,
    },
    /// Extensible recipe produced by a pluggable format-specific [`StorageCodec`].
    Custom {
        #[serde(rename = "codecId")]
        codec_id: String,
        chunks: Vec<ChunkLeaf>,
        #[serde(default)]
        metadata: serde_json::Value,
    },
}

impl StorageRecipe {
    /// Return the delta chain depth (`0` for keyframes, `>= 1` for causal deltas).
    pub const fn delta_chain_depth(&self) -> u32 {
        match self {
            Self::ZstdCausalDelta { chain_depth, .. } => *chain_depth,
            Self::Raw { .. } | Self::FastCdc { .. } | Self::Custom { .. } => 0,
        }
    }

    /// Return the direct parent manifest address when this recipe is a causal delta.
    pub const fn parent_manifest(&self) -> Option<&str> {
        match self {
            Self::ZstdCausalDelta {
                parent_manifest, ..
            } => Some(parent_manifest.as_str()),
            _ => None,
        }
    }

    /// Collect all chunk `SHA-512` addresses directly referenced by this recipe.
    pub fn chunk_hashes(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |hash: &str| {
            if seen.insert(hash.to_owned()) {
                out.push(hash.to_owned());
            }
        };
        match self {
            Self::Raw { chunk_sha512, .. } => push(chunk_sha512),
            Self::FastCdc { chunks, .. } | Self::Custom { chunks, .. } => {
                for c in chunks {
                    push(&c.sha512);
                }
            }
            Self::ZstdCausalDelta {
                delta_chunk_sha512, ..
            } => push(delta_chunk_sha512),
        }
        out
    }
}

/// Persisted content-addressed chunk manifest binding a [`BlobRef`] to its [`ChunkTree`]
/// and [`StorageRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkManifest {
    pub version: u32,
    pub sha512: String,
    pub byte_len: u64,
    pub media_type: String,
    pub codec_id: String,
    pub tree: ChunkTree,
    pub recipe: StorageRecipe,
}

impl ChunkManifest {
    /// Serialize canonically and return `(json_bytes, manifest_sha512)`.
    pub fn encode_canonical(&self) -> Result<(Vec<u8>, String), String> {
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let digest = sha512_hex(&bytes);
        Ok((bytes, digest))
    }

    /// Construct the pointer-only [`BlobRef`] corresponding to this manifest.
    pub fn to_blob_ref(&self, manifest_sha512: String) -> BlobRef {
        BlobRef {
            sha512: self.sha512.clone(),
            byte_len: self.byte_len,
            media_type: self.media_type.clone(),
            tree_root: self.tree.tree_root.clone(),
            codec_id: self.codec_id.clone(),
            chunk_manifest: Some(manifest_sha512),
        }
    }

    /// Validate structural invariants of this manifest (without fetching chunk payloads).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != CHUNK_MANIFEST_VERSION {
            return Err(format!(
                "Unsupported ChunkManifest version {}",
                self.version
            ));
        }
        validate_sha512_hex(&self.sha512)?;
        verify_chunk_tree(&self.tree)?;
        if self.media_type.trim().is_empty() || self.codec_id.trim().is_empty() {
            return Err("ChunkManifest has empty media_type or codec_id".into());
        }
        match &self.recipe {
            StorageRecipe::Raw {
                chunk_sha512,
                byte_len,
            } => {
                validate_sha512_hex(chunk_sha512)?;
                if *byte_len != self.byte_len || *chunk_sha512 != self.sha512 {
                    return Err("Raw ChunkManifest recipe disagrees with top-level sha512/byte_len".into());
                }
            }
            StorageRecipe::FastCdc { chunks, .. } => {
                let mut sum = 0u64;
                for c in chunks {
                    validate_sha512_hex(&c.sha512)?;
                    sum = sum
                        .checked_add(c.byte_len)
                        .ok_or_else(|| "FastCDC chunk byte length overflow".to_string())?;
                }
                if sum != self.byte_len {
                    return Err(format!(
                        "FastCDC recipe byte sum {sum} disagrees with byte_len {}",
                        self.byte_len
                    ));
                }
            }
            StorageRecipe::ZstdCausalDelta {
                parent_sha512,
                parent_manifest,
                delta_chunk_sha512,
                target_byte_len,
                chain_depth,
                ..
            } => {
                validate_sha512_hex(parent_sha512)?;
                validate_sha512_hex(parent_manifest)?;
                validate_sha512_hex(delta_chunk_sha512)?;
                if *target_byte_len != self.byte_len {
                    return Err("ZstdCausalDelta target_byte_len disagrees with manifest byte_len".into());
                }
                if *chain_depth == 0 {
                    return Err("ZstdCausalDelta chain_depth must be >= 1".into());
                }
            }
            StorageRecipe::Custom { codec_id, chunks, .. } => {
                if codec_id != &self.codec_id {
                    return Err("Custom recipe codec_id disagrees with manifest codec_id".into());
                }
                for c in chunks {
                    validate_sha512_hex(&c.sha512)?;
                }
            }
        }
        Ok(())
    }

    /// Return every unique chunk `SHA-512` directly referenced by this manifest's tree or recipe.
    pub fn referenced_chunks(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for leaf in &self.tree.leaves {
            if seen.insert(leaf.sha512.clone()) {
                out.push(leaf.sha512.clone());
            }
        }
        for h in self.recipe.chunk_hashes() {
            if seen.insert(h.clone()) {
                out.push(h);
            }
        }
        out
    }

    /// Verify that `blob_ref` matches this manifest's cryptographic fields and address.
    pub fn verify_matches_blob_ref(
        &self,
        manifest_sha512: &str,
        blob_ref: &BlobRef,
    ) -> Result<(), String> {
        if blob_ref.chunk_manifest.as_deref() != Some(manifest_sha512) {
            return Err(format!(
                "BlobRef chunk_manifest {:?} disagrees with manifest address {manifest_sha512}",
                blob_ref.chunk_manifest
            ));
        }
        if self.sha512 != blob_ref.sha512
            || self.byte_len != blob_ref.byte_len
            || self.tree.tree_root != blob_ref.tree_root
            || self.codec_id != blob_ref.codec_id
            || self.media_type != blob_ref.media_type
        {
            return Err(format!(
                "ChunkManifest {manifest_sha512} metadata disagrees with BlobRef {}",
                blob_ref.sha512
            ));
        }
        Ok(())
    }
}

/// Output of [`StorageCodec::decompose`]: chunk tree, reconstruction recipe, and chunk payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecomposedBlob {
    pub codec_id: String,
    pub tree: ChunkTree,
    pub recipe: StorageRecipe,
    pub chunks: Vec<(String, Vec<u8>)>,
}

/// Read-only resolver allowing [`StorageCodec`] implementations to fetch chunks,
/// manifests, and causal-parent blobs during decomposition or reconstruction.
pub trait ChunkResolver {
    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>, String>;
    fn get_manifest(&self, manifest_sha512: &str) -> Result<ChunkManifest, String>;
    fn has_chunk(&self, sha512: &str) -> bool;
    fn reconstruct_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, String>;
}

/// Overlay resolver combining freshly decomposed in-memory chunks with an optional backing store.
struct OverlayChunkResolver<'a> {
    staged: BTreeMap<&'a str, &'a [u8]>,
    backing: Option<&'a dyn ChunkResolver>,
    registry: &'a StorageCodecRegistry,
}

impl ChunkResolver for OverlayChunkResolver<'_> {
    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>, String> {
        if let Some(bytes) = self.staged.get(sha512) {
            if sha512_hex(bytes) != sha512 {
                return Err(format!("Staged chunk {sha512} failed SHA-512 verification"));
            }
            return Ok((*bytes).to_vec());
        }
        self.backing
            .ok_or_else(|| format!("Missing chunk {sha512} during verification"))?
            .get_chunk(sha512)
    }

    fn get_manifest(&self, manifest_sha512: &str) -> Result<ChunkManifest, String> {
        self.backing
            .ok_or_else(|| format!("Missing manifest {manifest_sha512} during verification"))?
            .get_manifest(manifest_sha512)
    }

    fn has_chunk(&self, sha512: &str) -> bool {
        self.staged.contains_key(sha512) || self.backing.is_some_and(|b| b.has_chunk(sha512))
    }

    fn reconstruct_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, String> {
        let Some(manifest_hash) = blob_ref.chunk_manifest.as_deref() else {
            return Err("Parent BlobRef missing chunk_manifest".into());
        };
        let manifest = self.get_manifest(manifest_hash)?;
        manifest.verify_matches_blob_ref(manifest_hash, blob_ref)?;
        self.registry.reconstruct_from_manifest(&manifest, self)
    }
}

/// Pluggable binary storage codec trait (extensible for domain-specific codecs).
pub trait StorageCodec: Send + Sync + fmt::Debug {
    /// Stable identifier persisted in `BlobRef.codec_id` and `ChunkManifest.codec_id`.
    fn codec_id(&self) -> &str;

    /// Returns `true` when this codec should be attempted for `(media_type, relative_path)`.
    fn matches(&self, media_type: &str, relative_path: Option<&str>) -> bool;

    /// Permit a binary-only handler to offload even an ASCII-only container.
    fn requires_blob(&self) -> bool {
        false
    }

    /// Decompose `bytes` into content-addressed chunks, a Merkle [`ChunkTree`], and a [`StorageRecipe`].
    fn decompose(
        &self,
        bytes: &[u8],
        media_type: &str,
        parent_blob_ref: Option<&BlobRef>,
        resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String>;

    /// Reconstruct original bytes from `recipe` and `resolver`.
    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String>;
}

/// Tier-4 built-in raw content-addressed blob codec.
#[derive(Debug, Default, Clone, Copy)]
pub struct RawBlobCodec;

impl StorageCodec for RawBlobCodec {
    fn codec_id(&self) -> &'static str {
        CODEC_ID_RAW
    }

    fn matches(&self, _media_type: &str, _relative_path: Option<&str>) -> bool {
        true
    }

    fn decompose(
        &self,
        bytes: &[u8],
        _media_type: &str,
        _parent_blob_ref: Option<&BlobRef>,
        _resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        let hash = sha512_hex(bytes);
        let byte_len = bytes.len() as u64;
        let leaf = ChunkLeaf {
            sha512: hash.clone(),
            byte_len,
        };
        let tree = build_chunk_tree(vec![leaf]);
        let recipe = StorageRecipe::Raw {
            chunk_sha512: hash.clone(),
            byte_len,
        };
        Ok(DecomposedBlob {
            codec_id: CODEC_ID_RAW.to_string(),
            tree,
            recipe,
            chunks: vec![(hash, bytes.to_vec())],
        })
    }

    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        let StorageRecipe::Raw {
            chunk_sha512,
            byte_len,
        } = recipe
        else {
            return Err("RawBlobCodec received non-Raw recipe".into());
        };
        let bytes = resolver.get_chunk(chunk_sha512)?;
        if bytes.len() as u64 != *byte_len {
            return Err(format!(
                "Raw chunk {chunk_sha512} byte length mismatch: expected {byte_len}, got {}",
                bytes.len()
            ));
        }
        Ok(bytes)
    }
}

/// Tier-2 built-in deterministic `FastCDC` variable-size chunk codec (`64 KiB ..= 1 MiB`).
#[derive(Debug, Clone, Copy)]
pub struct FastCdcCodec {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
}

impl Default for FastCdcCodec {
    fn default() -> Self {
        Self {
            min_size: FASTCDC_MIN_SIZE,
            avg_size: FASTCDC_AVG_SIZE,
            max_size: FASTCDC_MAX_SIZE,
        }
    }
}

impl StorageCodec for FastCdcCodec {
    fn codec_id(&self) -> &'static str {
        CODEC_ID_FASTCDC
    }

    fn matches(&self, _media_type: &str, _relative_path: Option<&str>) -> bool {
        true
    }

    fn decompose(
        &self,
        bytes: &[u8],
        _media_type: &str,
        _parent_blob_ref: Option<&BlobRef>,
        _resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        let ranges = fastcdc_boundaries_with_params(bytes, self.min_size, self.avg_size, self.max_size);
        let mut leaves = Vec::with_capacity(ranges.len());
        let mut unique_chunks: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for range in ranges {
            let slice = &bytes[range];
            let hash = sha512_hex(slice);
            leaves.push(ChunkLeaf {
                sha512: hash.clone(),
                byte_len: slice.len() as u64,
            });
            unique_chunks.entry(hash).or_insert_with(|| slice.to_vec());
        }
        let tree = build_chunk_tree(leaves.clone());
        let recipe = StorageRecipe::FastCdc {
            chunks: leaves,
            min_size: self.min_size,
            avg_size: self.avg_size,
            max_size: self.max_size,
        };
        Ok(DecomposedBlob {
            codec_id: CODEC_ID_FASTCDC.to_string(),
            tree,
            recipe,
            chunks: unique_chunks.into_iter().collect(),
        })
    }

    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        let StorageRecipe::FastCdc { chunks, .. } = recipe else {
            return Err("FastCdcCodec received non-FastCdc recipe".into());
        };
        let total: usize = chunks
            .iter()
            .map(|c| usize::try_from(c.byte_len).unwrap_or(0))
            .sum();
        let mut out = Vec::with_capacity(total);
        for leaf in chunks {
            let chunk = resolver.get_chunk(&leaf.sha512)?;
            if chunk.len() as u64 != leaf.byte_len {
                return Err(format!(
                    "FastCDC chunk {} byte length mismatch: expected {}, got {}",
                    leaf.sha512,
                    leaf.byte_len,
                    chunk.len()
                ));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

fn build_prefixed_raw_dict(parent_bytes: &[u8]) -> Vec<u8> {
    let mut dict = Vec::with_capacity(ZSTD_RAW_DICT_DOMAIN_PREFIX.len() + parent_bytes.len());
    dict.extend_from_slice(ZSTD_RAW_DICT_DOMAIN_PREFIX);
    dict.extend_from_slice(parent_bytes);
    dict
}

fn zstd_window_log_for_sizes(dict_len: usize, target_len: usize) -> u32 {
    let combined = dict_len.saturating_add(target_len).max(1 << 18);
    let log = combined.next_power_of_two().trailing_zeros();
    log.clamp(18, MAX_ZSTD_WINDOW_LOG)
}

/// Compress `target_bytes` as a Zstd raw-content dictionary delta against `parent_bytes`.
pub fn zstd_compress_delta(
    parent_bytes: &[u8],
    target_bytes: &[u8],
    level: i32,
) -> Result<Vec<u8>, String> {
    let dict = build_prefixed_raw_dict(parent_bytes);
    let wlog = zstd_window_log_for_sizes(dict.len(), target_bytes.len());
    let mut encoder = zstd::stream::Encoder::with_dictionary(Vec::new(), level, &dict)
        .map_err(|e| format!("Failed to initialize Zstd delta encoder: {e}"))?;
    encoder
        .window_log(wlog)
        .map_err(|e| format!("Failed to configure Zstd delta window_log({wlog}): {e}"))?;
    if wlog >= 22 {
        let _ = encoder.long_distance_matching(true);
    }
    encoder
        .include_checksum(true)
        .map_err(|e| format!("Failed to enable Zstd delta checksum: {e}"))?;
    encoder
        .write_all(target_bytes)
        .map_err(|e| format!("Failed to write Zstd delta payload: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("Failed to finish Zstd delta stream: {e}"))
}

/// Decompress a Zstd raw-content dictionary delta `delta_bytes` against `parent_bytes`.
pub fn zstd_decompress_delta(
    parent_bytes: &[u8],
    delta_bytes: &[u8],
    expected_len: u64,
) -> Result<Vec<u8>, String> {
    if let Some(frame) = delta_bytes.strip_prefix(b"KETX1") {
        let (&width, data) = frame.split_first().ok_or("Missing XOR lane width")?;
        let width = usize::from(width);
        let len = parent_bytes.len();
        if !matches!(width, 1 | 2 | 4 | 8)
            || !len.is_multiple_of(width)
            || expected_len != len as u64
        {
            return Err("Invalid XOR delta geometry".into());
        }
        let shuffled = zstd::bulk::decompress(data, len).map_err(|e| e.to_string())?;
        if shuffled.len() != len {
            return Err("Truncated XOR delta".into());
        }
        let mut out = parent_bytes.to_vec();
        for (i, byte) in out.iter_mut().enumerate() {
            *byte ^= shuffled[(i % width) * (len / width) + i / width];
        }
        return Ok(out);
    }
    let dict = build_prefixed_raw_dict(parent_bytes);
    let mut decoder = zstd::stream::Decoder::with_dictionary(delta_bytes, &dict)
        .map_err(|e| format!("Failed to initialize Zstd delta decoder: {e}"))?;
    decoder
        .window_log_max(MAX_ZSTD_WINDOW_LOG)
        .map_err(|e| format!("Failed to set Zstd delta window_log_max: {e}"))?;
    let mut out = Vec::with_capacity(usize::try_from(expected_len).unwrap_or(0));
    decoder
        .take(expected_len.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("Failed to decompress Zstd causal delta: {e}"))?;
    if out.len() as u64 != expected_len {
        return Err(format!(
            "Zstd causal delta reconstructed {} bytes, expected {expected_len}",
            out.len()
        ));
    }
    Ok(out)
}

/// Tier-3 built-in causal-parent Zstd delta codec with bounded chain depth and periodic keyframes.
#[derive(Debug, Clone, Copy)]
pub struct ZstdCausalDeltaCodec {
    pub level: i32,
    pub max_chain_depth: u32,
}

impl Default for ZstdCausalDeltaCodec {
    fn default() -> Self {
        Self {
            level: DEFAULT_ZSTD_DELTA_LEVEL,
            max_chain_depth: DEFAULT_MAX_DELTA_CHAIN_DEPTH,
        }
    }
}

impl StorageCodec for ZstdCausalDeltaCodec {
    fn codec_id(&self) -> &'static str {
        CODEC_ID_ZSTD_DELTA
    }

    fn matches(&self, _media_type: &str, _relative_path: Option<&str>) -> bool {
        true
    }

    fn decompose(
        &self,
        bytes: &[u8],
        _media_type: &str,
        parent_blob_ref: Option<&BlobRef>,
        resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        self.encode_delta(bytes, parent_blob_ref, resolver, 0)
    }

    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        let StorageRecipe::ZstdCausalDelta {
            parent_sha512,
            parent_manifest,
            delta_chunk_sha512,
            delta_byte_len,
            target_byte_len,
            chain_depth,
        } = recipe
        else {
            return Err("ZstdCausalDeltaCodec received non-ZstdCausalDelta recipe".into());
        };
        if *chain_depth == 0 || *chain_depth > self.max_chain_depth.max(DEFAULT_MAX_DELTA_CHAIN_DEPTH * 4) {
            return Err(format!("Invalid Zstd causal delta chain_depth {chain_depth}"));
        }
        let parent_mf = resolver.get_manifest(parent_manifest)?;
        let parent_ref = parent_mf.to_blob_ref(parent_manifest.clone());
        if parent_ref.sha512 != *parent_sha512 {
            return Err(format!(
                "Delta parent manifest {parent_manifest} sha512 mismatch: expected {parent_sha512}, got {}",
                parent_ref.sha512
            ));
        }
        let parent_bytes = resolver.reconstruct_blob(&parent_ref)?;
        if sha512_hex(&parent_bytes) != *parent_sha512 {
            return Err(format!("Reconstructed delta parent {parent_sha512} failed SHA-512 verification"));
        }
        let delta_bytes = resolver.get_chunk(delta_chunk_sha512)?;
        if delta_bytes.len() as u64 != *delta_byte_len {
            return Err(format!(
                "Delta chunk {delta_chunk_sha512} byte length mismatch: expected {delta_byte_len}, got {}",
                delta_bytes.len()
            ));
        }
        zstd_decompress_delta(&parent_bytes, &delta_bytes, *target_byte_len)
    }
}

/// Encoded binary artifact returned by [`StorageCodecRegistry::encode_blob`].
pub type EncodedBlob = (BlobRef, ChunkManifest, Vec<(String, Vec<u8>)>);

/// Extensible registry orchestrating the 4-tier fail-closed binary storage pipeline:
/// 1. Pluggable format-specific [`StorageCodec`] hooks,
/// 2. Deterministic `FastCDC` (`64 KiB ..= 1 MiB` into a `SHA-512` Merkle chunk tree),
/// 3. Causal-parent Zstd delta when `FastCDC` reuse is `< 40%` (bounded depth + periodic keyframes),
/// 4. Raw content-addressed blob fallback.
#[derive(Debug, Clone)]
pub struct StorageCodecRegistry {
    custom_codecs: Vec<Arc<dyn StorageCodec>>,
    pub fastcdc: FastCdcCodec,
    pub zstd_delta: ZstdCausalDeltaCodec,
}

impl Default for StorageCodecRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageCodecRegistry {
    /// Create a default registry with built-in `FastCDC`, Zstd causal delta, and Raw codecs.
    pub fn new() -> Self {
        Self {
            custom_codecs: Vec::new(),
            fastcdc: FastCdcCodec::default(),
            zstd_delta: ZstdCausalDeltaCodec::default(),
        }
    }

    /// Override the maximum causal-parent Zstd delta chain depth before forcing a keyframe.
    #[must_use]
    pub const fn with_max_delta_chain_depth(mut self, max_depth: u32) -> Self {
        self.zstd_delta.max_chain_depth = max_depth;
        self
    }

    /// Register a pluggable format-specific [`StorageCodec`] hook.
    pub fn register_codec(&mut self, codec: Arc<dyn StorageCodec>) {
        self.custom_codecs.push(codec);
    }

    /// Returns `true` if any custom pluggable codec matches `(media_type, relative_path)`.
    pub fn has_matching_custom_codec(
        &self,
        media_type: &str,
        relative_path: Option<&str>,
    ) -> bool {
        self.custom_codecs
            .iter()
            .any(|c| c.matches(media_type, relative_path))
    }

    pub(crate) fn requires_blob(&self, path: &str, bytes: &[u8]) -> bool {
        self.custom_codecs
            .iter()
            .any(|c| c.requires_blob() && c.matches(&infer_media_type(path, bytes), Some(path)))
    }

    /// Look up a codec by `codec_id` (checking custom hooks and built-ins).
    fn find_custom_codec(&self, codec_id: &str) -> Option<&Arc<dyn StorageCodec>> {
        self.custom_codecs
            .iter()
            .find(|c| c.codec_id() == codec_id)
    }

    fn verify_decomposed_roundtrip(
        &self,
        original_bytes: &[u8],
        original_sha512: &str,
        decomposed: &DecomposedBlob,
        backing: Option<&dyn ChunkResolver>,
    ) -> Result<(), String> {
        verify_chunk_tree(&decomposed.tree)?;
        let mut staged: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for (hash, payload) in &decomposed.chunks {
            validate_sha512_hex(hash)?;
            if sha512_hex(payload) != *hash {
                return Err(format!("Decomposed chunk {hash} digest mismatch"));
            }
            staged.insert(hash.as_str(), payload.as_slice());
        }
        let overlay = OverlayChunkResolver {
            staged,
            backing,
            registry: self,
        };
        let reconstructed = self.reconstruct_recipe(&decomposed.codec_id, &decomposed.recipe, &overlay)?;
        if reconstructed.len() != original_bytes.len() || sha512_hex(&reconstructed) != original_sha512 {
            return Err(format!(
                "Fail-closed round-trip verification failed for codec '{}': expected SHA-512 {original_sha512}",
                decomposed.codec_id
            ));
        }
        Ok(())
    }

    fn finalize_encoded(
        original_bytes: &[u8],
        original_sha512: String,
        media_type: &str,
        decomposed: DecomposedBlob,
    ) -> Result<EncodedBlob, String> {
        let manifest = ChunkManifest {
            version: CHUNK_MANIFEST_VERSION,
            sha512: original_sha512,
            byte_len: original_bytes.len() as u64,
            media_type: media_type.to_string(),
            codec_id: decomposed.codec_id,
            tree: decomposed.tree,
            recipe: decomposed.recipe,
        };
        manifest.validate_structure()?;
        let (_, manifest_sha512) = manifest.encode_canonical()?;
        let blob_ref = manifest.to_blob_ref(manifest_sha512);
        Ok((blob_ref, manifest, decomposed.chunks))
    }

    /// Encode `bytes` through the 4-tier fallback pipeline with mandatory fail-closed
    /// bit-exact `SHA-512` round-trip verification before returning.
    pub fn encode_blob(
        &self,
        bytes: &[u8],
        media_type: &str,
        relative_path: Option<&str>,
        parent_blob_ref: Option<&BlobRef>,
        resolver: Option<&dyn ChunkResolver>,
    ) -> Result<EncodedBlob, String> {
        let original_sha512 = sha512_hex(bytes);

        for codec in &self.custom_codecs {
            if !codec.matches(media_type, relative_path) {
                continue;
            }
            match codec.decompose(bytes, media_type, parent_blob_ref, resolver) {
                Ok(decomposed) => {
                    if self
                        .verify_decomposed_roundtrip(bytes, &original_sha512, &decomposed, resolver)
                        .is_ok()
                    {
                        return Self::finalize_encoded(bytes, original_sha512, media_type, decomposed);
                    }
                    tracing::warn!(
                        codec_id = codec.codec_id(),
                        "Custom StorageCodec failed bit-exact SHA-512 round-trip check; falling back"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        codec_id = codec.codec_id(),
                        error = %err,
                        "Custom StorageCodec decompose failed; falling back"
                    );
                }
            }
        }

        let parent_info = parent_blob_ref.and_then(|parent| {
            let res = resolver?;
            let mf_hash = parent.chunk_manifest.as_deref()?;
            let mf = res.get_manifest(mf_hash).ok()?;
            let chunk_set: BTreeSet<String> = mf.referenced_chunks().into_iter().collect();
            Some((parent, mf.recipe.delta_chain_depth(), chunk_set))
        });

        if bytes.len() > self.fastcdc.min_size {
            if let Ok(fastcdc_decomposed) =
                self.fastcdc.decompose(bytes, media_type, parent_blob_ref, resolver)
            {
                let mut reused_bytes = 0u64;
                let mut new_bytes = 0u64;
                let mut seen_new = BTreeSet::new();
                for leaf in &fastcdc_decomposed.tree.leaves {
                    let already_present = parent_info
                        .as_ref()
                        .is_some_and(|(_, _, parent_chunks)| parent_chunks.contains(&leaf.sha512))
                        || resolver.is_some_and(|r| r.has_chunk(&leaf.sha512));
                    if already_present {
                        reused_bytes += leaf.byte_len;
                    } else if seen_new.insert(leaf.sha512.as_str()) {
                        new_bytes += leaf.byte_len;
                    }
                }
                let total_bytes = bytes.len() as u64;
                let low_reuse = reused_bytes.saturating_mul(ZSTD_DELTA_LOW_REUSE_DENOMINATOR)
                    < total_bytes.saturating_mul(ZSTD_DELTA_LOW_REUSE_NUMERATOR);

                if low_reuse {
                    if let Some((parent, parent_depth, _)) = &parent_info {
                        if *parent_depth < self.zstd_delta.max_chain_depth {
                            if let Ok(delta_decomposed) = self.zstd_delta.decompose(
                                bytes,
                                media_type,
                                Some(parent),
                                resolver,
                            ) {
                                let delta_size = delta_decomposed
                                    .chunks
                                    .iter()
                                    .map(|(_, c)| c.len() as u64)
                                    .sum::<u64>();
                                if delta_size < new_bytes
                                    && delta_size < total_bytes
                                    && self
                                        .verify_decomposed_roundtrip(
                                            bytes,
                                            &original_sha512,
                                            &delta_decomposed,
                                            resolver,
                                        )
                                        .is_ok()
                                {
                                    return Self::finalize_encoded(
                                        bytes,
                                        original_sha512,
                                        media_type,
                                        delta_decomposed,
                                    );
                                }
                            }
                        }
                    }
                }

                if self
                    .verify_decomposed_roundtrip(bytes, &original_sha512, &fastcdc_decomposed, resolver)
                    .is_ok()
                {
                    return Self::finalize_encoded(
                        bytes,
                        original_sha512,
                        media_type,
                        fastcdc_decomposed,
                    );
                }
            }
        } else if bytes.len() >= ZSTD_SMALL_DELTA_MIN_BYTES {
            if let Some((parent, parent_depth, _)) = &parent_info {
                if *parent_depth < self.zstd_delta.max_chain_depth
                    && parent.sha512 != original_sha512
                {
                    if let Ok(delta_decomposed) =
                        self.zstd_delta
                            .decompose(bytes, media_type, Some(parent), resolver)
                    {
                        let delta_size = delta_decomposed
                            .chunks
                            .iter()
                            .map(|(_, c)| c.len() as u64)
                            .sum::<u64>();
                        if delta_size.saturating_mul(10) < (bytes.len() as u64).saturating_mul(8)
                            && self
                                .verify_decomposed_roundtrip(
                                    bytes,
                                    &original_sha512,
                                    &delta_decomposed,
                                    resolver,
                                )
                                .is_ok()
                        {
                            return Self::finalize_encoded(
                                bytes,
                                original_sha512,
                                media_type,
                                delta_decomposed,
                            );
                        }
                    }
                }
            }
        }

        let raw_decomposed = RawBlobCodec.decompose(bytes, media_type, parent_blob_ref, resolver)?;
        self.verify_decomposed_roundtrip(bytes, &original_sha512, &raw_decomposed, resolver)?;
        Self::finalize_encoded(bytes, original_sha512, media_type, raw_decomposed)
    }

    /// Reconstruct bytes for a recipe without verifying top-level manifest digest.
    pub fn reconstruct_recipe(
        &self,
        codec_id: &str,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        match recipe {
            StorageRecipe::Raw { .. } => RawBlobCodec.reconstruct(recipe, resolver),
            StorageRecipe::FastCdc { .. } => self.fastcdc.reconstruct(recipe, resolver),
            StorageRecipe::ZstdCausalDelta { .. } => self.zstd_delta.reconstruct(recipe, resolver),
            StorageRecipe::Custom { .. } if codec_id == crate::plugin::resource::raster::ID => {
                crate::plugin::resource::raster::reconstruct(recipe, resolver)
            }
            StorageRecipe::Custom {
                chunks, metadata, ..
            } if codec_id == crate::plugin::resource::deflate::ID => {
                crate::plugin::resource::deflate::decode(chunks, metadata, resolver)
            }
            StorageRecipe::Custom { .. } => {
                let codec = self
                    .find_custom_codec(codec_id)
                    .ok_or_else(|| format!("No StorageCodec registered for '{codec_id}'"))?;
                codec.reconstruct(recipe, resolver)
            }
        }
    }

    /// Reconstruct and fail-closed verify exact `SHA-512` and byte length for `manifest`.
    pub fn reconstruct_from_manifest(
        &self,
        manifest: &ChunkManifest,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        manifest.validate_structure()?;
        let bytes = self.reconstruct_recipe(&manifest.codec_id, &manifest.recipe, resolver)?;
        if bytes.len() as u64 != manifest.byte_len || sha512_hex(&bytes) != manifest.sha512 {
            return Err(format!(
                "Reconstructed blob {} failed SHA-512 verification",
                manifest.sha512
            ));
        }
        Ok(bytes)
    }
}

/// Infer an RFC 6838 media type from `relative_path` extension and leading magic bytes.
pub fn infer_media_type(relative_path: &str, bytes: &[u8]) -> String {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png".to_string();
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return "image/jpeg".to_string();
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif".to_string();
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp".to_string();
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf".to_string();
    }
    if bytes.starts_with(b"\x00asm") {
        return "application/wasm".to_string();
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return "application/zip".to_string();
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return "application/gzip".to_string();
    }
    if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return "application/zstd".to_string();
    }

    let ext = std::path::Path::new(relative_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        Some("zst") => "application/zstd",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("json") => "application/json",
        Some("yaml" | "yml") => "application/yaml",
        Some("toml") => "application/toml",
        Some("csv") => "text/csv",
        Some("md") => "text/markdown",
        Some("mdx") => "text/mdx",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
    .to_string()
}

impl ZstdCausalDeltaCodec {
    pub(crate) fn shuffled(
        self,
        bytes: &[u8],
        parent: &BlobRef,
        resolver: &dyn ChunkResolver,
        width: usize,
    ) -> Result<DecomposedBlob, String> {
        self.encode_delta(bytes, Some(parent), Some(resolver), width)
    }

    fn encode_delta(
        self,
        bytes: &[u8],
        parent_blob_ref: Option<&BlobRef>,
        resolver: Option<&dyn ChunkResolver>,
        width: usize,
    ) -> Result<DecomposedBlob, String> {
        let parent = parent_blob_ref
            .ok_or_else(|| "ZstdCausalDeltaCodec requires a causal parent BlobRef".to_string())?;
        let parent_manifest_hash = parent
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| "Causal parent BlobRef missing chunk_manifest".to_string())?;
        let resolver =
            resolver.ok_or_else(|| "ZstdCausalDeltaCodec requires a ChunkResolver".to_string())?;
        let parent_manifest = resolver.get_manifest(parent_manifest_hash)?;
        parent_manifest.verify_matches_blob_ref(parent_manifest_hash, parent)?;
        let parent_depth = parent_manifest.recipe.delta_chain_depth();
        if parent_depth >= self.max_chain_depth {
            return Err(format!(
                "Delta chain depth limit ({}) reached; keyframe required",
                self.max_chain_depth
            ));
        }
        let parent_bytes = resolver.reconstruct_blob(parent)?;
        let delta_bytes = if width == 0 {
            zstd_compress_delta(&parent_bytes, bytes, self.level)?
        } else {
            let mut shuffled = Vec::with_capacity(bytes.len());
            for lane in 0..width {
                shuffled.extend(
                    (lane..bytes.len())
                        .step_by(width)
                        .map(|i| bytes[i] ^ parent_bytes[i]),
                );
            }
            let mut encoded = b"KETX1".to_vec();
            encoded.push(width as u8);
            encoded.extend(zstd::bulk::compress(&shuffled, self.level).map_err(|e| e.to_string())?);
            encoded
        };
        let delta_sha512 = sha512_hex(&delta_bytes);
        let delta_len = delta_bytes.len() as u64;
        let tree = build_chunk_tree(vec![ChunkLeaf {
            sha512: delta_sha512.clone(),
            byte_len: delta_len,
        }]);
        let recipe = StorageRecipe::ZstdCausalDelta {
            parent_sha512: parent.sha512.clone(),
            parent_manifest: parent_manifest_hash.to_string(),
            delta_chunk_sha512: delta_sha512.clone(),
            delta_byte_len: delta_len,
            target_byte_len: bytes.len() as u64,
            chain_depth: parent_depth + 1,
        };
        Ok(DecomposedBlob {
            codec_id: CODEC_ID_ZSTD_DELTA.to_string(),
            tree,
            recipe,
            chunks: vec![(delta_sha512, delta_bytes)],
        })
    }
}
