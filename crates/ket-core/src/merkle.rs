//! Persistent 16-way content-addressed Merkle trie (`MerkleNodeMap`) and fast non-hashed
//! structural-sharing index trie (`PersistentMap`).
//!
//! Both provide `O(1)` structural-sharing clones and `O(log_16 N)` point updates with in-place
//! `Arc::make_mut` mutation when uniquely owned. `MerkleNodeMap` additionally maintains `O(1)`
//! cryptographic SHA-512 root hashes (CNSA 2.0), `O(k log N)` subtree-skipping diffs, and
//! single-pass bottom-up bulk construction (`from_entries`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

const PARALLEL_MERKLE_THRESHOLD: usize = 4_096;
/// Byte length of CNSA 2.0 SHA-512 Merkle digests.
pub const MERKLE_DIGEST_LEN: usize = 64;

static FAST_KEY_HASHER: OnceLock<RandomState> = OnceLock::new();

/// Deterministic 64-byte SHA-512 digest for values stored in a [`MerkleNodeMap`].
pub trait MerkleValue {
    /// Compute a stable SHA-512 content digest for this value.
    fn merkle_digest(&self) -> [u8; 64];
}

/// Function pointer computing a FIPS 180-4 SHA-512 digest.
pub type Sha512Fn = fn(&[u8]) -> [u8; 64];

/// Default SHA-512 implementation backed by `sha2::Sha512`.
pub fn default_sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// Pre-hashed entry for lock-free 16-way parallel [`MerkleNodeMap`] bulk construction.
#[derive(Debug)]
pub struct PrehashedMerkleEntry<V> {
    pub key_hash: [u8; 64],
    pub key: Arc<str>,
    pub value: Arc<V>,
    pub leaf_hash: [u8; 64],
}

/// Cryptographic `O(log_16 N)` Merkle inclusion proof for a single entry in [`MerkleNodeMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleInclusionProof {
    /// Bottom-up branch steps from the leaf's parent up to the trie root.
    /// Each step lists `(nibble, hex_sha512_hash)` for every non-empty sibling child.
    pub steps: Vec<Vec<(u8, String)>>,
}

impl MerkleInclusionProof {
    /// Verify that `(key, value)` hashes along `self.steps` to `expected_root_hex`.
    pub fn verify<V: MerkleValue>(&self, key: &str, value: &V, expected_root_hex: &str) -> bool {
        if expected_root_hex.len() != 128
            || !expected_root_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || self.steps.len() > 128
        {
            return false;
        }
        let key_hash = hash_key_merkle(key);
        let value_digest = value.merkle_digest();
        let mut current =
            compute_single_leaf_hash_with(&key_hash, key, &value_digest, default_sha512);
        let total_depth = self.steps.len();
        for (step_idx, siblings) in self.steps.iter().enumerate() {
            if siblings.len() >= 16 {
                return false;
            }
            let depth = total_depth - 1 - step_idx;
            let path_nibble = nibble_at_bytes(&key_hash, depth);
            let mut children: [Option<[u8; 64]>; 16] = [None; 16];
            children[path_nibble] = Some(current);
            for (nibble, hex_hash) in siblings {
                let idx = usize::from(*nibble);
                if idx >= 16 || idx == path_nibble || children[idx].is_some() {
                    return false;
                }
                let Ok(decoded) = hex::decode(hex_hash) else {
                    return false;
                };
                let Ok(arr) = <[u8; 64]>::try_from(decoded.as_slice()) else {
                    return false;
                };
                children[idx] = Some(arr);
            }
            current = compute_branch_hash_from_child_hashes(&children, default_sha512);
        }
        hex::encode(current).eq_ignore_ascii_case(expected_root_hex)
    }
}

/// Summary of one of the 256 top-byte (`key_hash[0]`) Merkle subtrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleShardSummary {
    pub count: u32,
    pub is_single_leaf: bool,
    pub content_hash: [u8; 64],
}

impl Default for MerkleShardSummary {
    fn default() -> Self {
        Self {
            count: 0,
            is_single_leaf: false,
            content_hash: [0u8; 64],
        }
    }
}

/// Leaf digest record inside one of the 256 top-byte Merkle shards (without full value payloads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleShardLeaf {
    pub key_hash: [u8; 64],
    pub key: Arc<str>,
    pub value_digest: [u8; 64],
    pub leaf_hash: [u8; 64],
}

/// Snapshot of cumulative node metadata and body materialization counters for a graph backing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphReadTelemetry {
    pub meta_lookups: u64,
    pub meta_cache_hits: u64,
    pub meta_disk_loads: u64,
    pub meta_decoded_bytes: u64,
    pub body_lookups: u64,
    pub body_cache_hits: u64,
    pub body_disk_loads: u64,
    pub body_decoded_bytes: u64,
    pub body_payload_bytes: u64,
    pub kpack_block_reads: u64,
    pub kpack_block_decompressed_bytes: u64,
    pub full_materializations: u64,
}

impl GraphReadTelemetry {
    /// Compute the per-operation delta between `before` and `self`.
    pub const fn delta_since(&self, before: &Self) -> Self {
        Self {
            meta_lookups: self.meta_lookups.saturating_sub(before.meta_lookups),
            meta_cache_hits: self.meta_cache_hits.saturating_sub(before.meta_cache_hits),
            meta_disk_loads: self.meta_disk_loads.saturating_sub(before.meta_disk_loads),
            meta_decoded_bytes: self
                .meta_decoded_bytes
                .saturating_sub(before.meta_decoded_bytes),
            body_lookups: self.body_lookups.saturating_sub(before.body_lookups),
            body_cache_hits: self.body_cache_hits.saturating_sub(before.body_cache_hits),
            body_disk_loads: self.body_disk_loads.saturating_sub(before.body_disk_loads),
            body_decoded_bytes: self
                .body_decoded_bytes
                .saturating_sub(before.body_decoded_bytes),
            body_payload_bytes: self
                .body_payload_bytes
                .saturating_sub(before.body_payload_bytes),
            kpack_block_reads: self
                .kpack_block_reads
                .saturating_sub(before.kpack_block_reads),
            kpack_block_decompressed_bytes: self
                .kpack_block_decompressed_bytes
                .saturating_sub(before.kpack_block_decompressed_bytes),
            full_materializations: self
                .full_materializations
                .saturating_sub(before.full_materializations),
        }
    }

    /// Returns `true` when every telemetry counter is zero.
    pub const fn is_empty(&self) -> bool {
        self.meta_lookups == 0
            && self.meta_cache_hits == 0
            && self.meta_disk_loads == 0
            && self.meta_decoded_bytes == 0
            && self.body_lookups == 0
            && self.body_cache_hits == 0
            && self.body_disk_loads == 0
            && self.body_decoded_bytes == 0
            && self.body_payload_bytes == 0
            && self.kpack_block_reads == 0
            && self.kpack_block_decompressed_bytes == 0
            && self.full_materializations == 0
    }

    /// Accumulate another telemetry sample into this aggregate.
    pub const fn add_assign(&mut self, other: &Self) {
        self.meta_lookups = self.meta_lookups.saturating_add(other.meta_lookups);
        self.meta_cache_hits = self.meta_cache_hits.saturating_add(other.meta_cache_hits);
        self.meta_disk_loads = self.meta_disk_loads.saturating_add(other.meta_disk_loads);
        self.meta_decoded_bytes = self
            .meta_decoded_bytes
            .saturating_add(other.meta_decoded_bytes);
        self.body_lookups = self.body_lookups.saturating_add(other.body_lookups);
        self.body_cache_hits = self.body_cache_hits.saturating_add(other.body_cache_hits);
        self.body_disk_loads = self.body_disk_loads.saturating_add(other.body_disk_loads);
        self.body_decoded_bytes = self
            .body_decoded_bytes
            .saturating_add(other.body_decoded_bytes);
        self.body_payload_bytes = self
            .body_payload_bytes
            .saturating_add(other.body_payload_bytes);
        self.kpack_block_reads = self
            .kpack_block_reads
            .saturating_add(other.kpack_block_reads);
        self.kpack_block_decompressed_bytes = self
            .kpack_block_decompressed_bytes
            .saturating_add(other.kpack_block_decompressed_bytes);
        self.full_materializations = self
            .full_materializations
            .saturating_add(other.full_materializations);
    }
}

/// Verified read-only backing provider for a file-backed [`MerkleNodeMap`].
pub trait MerkleBacking<V>: fmt::Debug + Send + Sync {
    /// Content-addressed identifier of the immutable backing store (e.g., `.kpack` SHA-384).
    fn backing_id(&self) -> [u8; 48];
    /// Total number of entries in the immutable base graph.
    fn len(&self) -> usize;
    /// Returns `true` if the immutable base graph has no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Verified 64-byte SHA-512 Merkle root of the immutable base graph.
    fn merkle_root_bytes(&self) -> [u8; 64];
    /// Verified summaries for all 256 top-byte (`key_hash[0]`) Merkle subtrees.
    fn shard_summaries(&self) -> &[MerkleShardSummary; 256];
    /// Lookup a single entry by key via bounded block reads and integrity verification.
    fn get_arc(&self, key: &str) -> Result<Option<Arc<V>>, String>;
    /// Check membership of `key` without decoding the full value payload.
    fn contains_key(&self, key: &str) -> Result<bool, String>;
    /// Load hash-only leaf entries for one top-byte (`key_hash[0]`) Merkle shard.
    fn load_merkle_shard(&self, byte_idx: u8) -> Result<Vec<MerkleShardLeaf>, String>;
    /// Load all pre-hashed entries from the verified backing store for full materialization.
    fn load_all_prehashed(&self) -> Result<Vec<PrehashedMerkleEntry<V>>, String>;
    /// Return cumulative body/metadata load telemetry for this backing store.
    fn telemetry_snapshot(&self) -> GraphReadTelemetry {
        GraphReadTelemetry::default()
    }
    /// Return per-cache usage, hit/miss, eviction, and pressure metrics for this backing store.
    fn cache_metrics(&self, _shared_holders: usize) -> Vec<crate::cache::CacheMetricsSnapshot> {
        Vec::new()
    }
    /// Return non-evictable structural directory baseline bytes owned by this backing store.
    fn baseline_directory_bytes(&self) -> u64 {
        0
    }
    /// Dynamically update cache byte budgets on this backing store.
    fn apply_cache_budgets(&self, _budgets: &crate::cache::WorkspaceCacheBudgets) {}
    /// Attach a shared workspace cache pool to this backing store.
    fn attach_cache_pool(&self, _pool: &Arc<crate::cache_pool::WorkspaceCachePool>) {}
    /// Invalidate all evictable caches owned by this backing store.
    fn invalidate_caches(&self) {}
}

fn compute_branch_hash_from_child_hashes(
    children: &[Option<[u8; 64]>; 16],
    sha512: Sha512Fn,
) -> [u8; 64] {
    let mut buf = [0u8; 21 + 16 * 65];
    buf[..21].copy_from_slice(b"ket-merkle-branch-v2:");
    let mut pos = 21usize;
    for (idx, child) in children.iter().enumerate() {
        if let Some(hash) = child {
            buf[pos] = idx as u8;
            pos += 1;
            buf[pos..pos + 64].copy_from_slice(hash);
            pos += 64;
        }
    }
    sha512(&buf[..pos])
}

/// Roll up 256 top-byte (`key_hash[0]`) Merkle shard summaries into the exact root hash,
/// reproducing the single-leaf collapse rules of [`MerkleNodeMap::from_prehashed_byte_shards`].
pub fn compute_root_from_shard_summaries(
    shards: &[MerkleShardSummary; 256],
    sha512: Sha512Fn,
) -> [u8; 64] {
    let mut top_hashes: [Option<[u8; 64]>; 16] = [None; 16];
    let mut top_is_leaf = [false; 16];
    for hi in 0..16 {
        let mut sub_hashes: [Option<[u8; 64]>; 16] = [None; 16];
        let mut non_empty = 0usize;
        let mut only_lo = 0usize;
        for lo in 0..16 {
            let s = shards[hi * 16 + lo];
            if s.count > 0 {
                sub_hashes[lo] = Some(s.content_hash);
                non_empty += 1;
                only_lo = lo;
            }
        }
        if non_empty == 0 {
            continue;
        }
        let only = shards[hi * 16 + only_lo];
        if non_empty == 1 && only.is_single_leaf {
            top_hashes[hi] = Some(only.content_hash);
            top_is_leaf[hi] = true;
        } else {
            top_hashes[hi] = Some(compute_branch_hash_from_child_hashes(&sub_hashes, sha512));
        }
    }
    let mut non_empty = 0usize;
    let mut only_hi = 0usize;
    for (hi, h) in top_hashes.iter().enumerate() {
        if h.is_some() {
            non_empty += 1;
            only_hi = hi;
        }
    }
    if non_empty == 0 {
        return [0u8; 64];
    }
    if non_empty == 1 && top_is_leaf[only_hi] {
        return top_hashes[only_hi].unwrap_or([0u8; 64]);
    }
    compute_branch_hash_from_child_hashes(&top_hashes, sha512)
}

type HashOnlyOverflow = Vec<(Arc<str>, [u8; 64])>;

#[derive(Debug, Clone)]
struct HashOnlyLeaf {
    key_hash: [u8; 64],
    key: Arc<str>,
    value_digest: [u8; 64],
    overflow: Option<Box<HashOnlyOverflow>>,
    content_hash: [u8; 64],
    dirty: bool,
}

impl HashOnlyLeaf {
    fn len(&self) -> usize {
        1 + self.overflow.as_ref().map_or(0, |ov| ov.len())
    }

    fn contains(&self, key: &str) -> bool {
        if &*self.key == key {
            return true;
        }
        self.overflow
            .as_ref()
            .is_some_and(|ov| ov.iter().any(|(k, _)| &**k == key))
    }

    fn compute_hash(&self, sha512: Sha512Fn) -> [u8; 64] {
        if self.overflow.is_none() {
            return compute_single_leaf_hash_with(
                &self.key_hash,
                &self.key,
                &self.value_digest,
                sha512,
            );
        }
        let mut h = Sha512::new();
        h.update(b"ket-merkle-leaf-v2:");
        h.update(self.key_hash);
        h.update((self.key.len() as u64).to_be_bytes());
        h.update(self.key.as_bytes());
        h.update(self.value_digest);
        if let Some(ov) = &self.overflow {
            for (k, vd) in ov.iter() {
                h.update((k.len() as u64).to_be_bytes());
                h.update(k.as_bytes());
                h.update(vd);
            }
        }
        h.finalize().into()
    }

    fn upsert(&mut self, key: &str, value_digest: [u8; 64]) -> bool {
        if &*self.key == key {
            self.value_digest = value_digest;
            return false;
        }
        if key < &*self.key {
            let old_key = std::mem::replace(&mut self.key, Arc::from(key));
            let old_vd = std::mem::replace(&mut self.value_digest, value_digest);
            let ov = self.overflow.get_or_insert_with(|| Box::new(Vec::new()));
            ov.insert(0, (old_key, old_vd));
            return true;
        }
        let ov = self.overflow.get_or_insert_with(|| Box::new(Vec::new()));
        if let Some(entry) = ov.iter_mut().find(|(k, _)| &**k == key) {
            entry.1 = value_digest;
            false
        } else {
            let pos = ov.partition_point(|(k, _)| &**k < key);
            ov.insert(pos, (Arc::from(key), value_digest));
            true
        }
    }

    fn without_key(&self, key: &str, sha512: Sha512Fn) -> Option<Arc<Self>> {
        if &*self.key == key {
            let ov = self.overflow.as_ref()?;
            let (first, rest) = ov.split_first()?;
            let next_overflow = if rest.is_empty() {
                None
            } else {
                Some(Box::new(
                    rest.iter().map(|(k, vd)| (Arc::clone(k), *vd)).collect(),
                ))
            };
            let mut next = Self {
                key_hash: self.key_hash,
                key: Arc::clone(&first.0),
                value_digest: first.1,
                overflow: next_overflow,
                content_hash: [0u8; 64],
                dirty: false,
            };
            next.content_hash = next.compute_hash(sha512);
            return Some(Arc::new(next));
        }
        let ov = self.overflow.as_ref()?;
        let pos = ov.iter().position(|(k, _)| &**k == key)?;
        let mut next_vec = Vec::with_capacity(ov.len() - 1);
        for (i, (k, vd)) in ov.iter().enumerate() {
            if i != pos {
                next_vec.push((Arc::clone(k), *vd));
            }
        }
        let mut next = Self {
            key_hash: self.key_hash,
            key: Arc::clone(&self.key),
            value_digest: self.value_digest,
            overflow: if next_vec.is_empty() {
                None
            } else {
                Some(Box::new(next_vec))
            },
            content_hash: [0u8; 64],
            dirty: false,
        };
        next.content_hash = next.compute_hash(sha512);
        Some(Arc::new(next))
    }
}

#[derive(Debug, Clone)]
struct HashOnlyBranch {
    children: [Option<HashOnlyNode>; 16],
    len: usize,
    content_hash: [u8; 64],
    dirty: bool,
}

#[derive(Debug, Clone)]
enum HashOnlyNode {
    Leaf(Arc<HashOnlyLeaf>),
    Branch(Arc<HashOnlyBranch>),
}

impl HashOnlyNode {
    fn len(&self) -> usize {
        match self {
            Self::Leaf(l) => l.len(),
            Self::Branch(b) => b.len,
        }
    }

    fn content_hash(&self) -> &[u8; 64] {
        match self {
            Self::Leaf(l) => &l.content_hash,
            Self::Branch(b) => &b.content_hash,
        }
    }

    fn is_dirty(&self) -> bool {
        match self {
            Self::Leaf(l) => l.dirty,
            Self::Branch(b) => b.dirty,
        }
    }

    fn summary(&self) -> MerkleShardSummary {
        MerkleShardSummary {
            count: self.len() as u32,
            is_single_leaf: matches!(self, Self::Leaf(_)),
            content_hash: *self.content_hash(),
        }
    }

    fn compute_branch_hash(children: &[Option<Self>; 16], sha512: Sha512Fn) -> [u8; 64] {
        let mut hashes: [Option<[u8; 64]>; 16] = [None; 16];
        for (i, c) in children.iter().enumerate() {
            if let Some(child) = c {
                hashes[i] = Some(*child.content_hash());
            }
        }
        compute_branch_hash_from_child_hashes(&hashes, sha512)
    }

    fn from_shard_leaves(leaves: &[MerkleShardLeaf], sha512: Sha512Fn) -> Option<Self> {
        let mut slot = None;
        for entry in leaves {
            Self::insert_prehashed(&mut slot, entry, 2);
        }
        if let Some(ref mut node) = slot {
            node.finalize_dirty(sha512);
        }
        slot
    }

    fn insert_prehashed(slot: &mut Option<Self>, entry: &MerkleShardLeaf, depth: usize) {
        let Some(existing) = slot else {
            *slot = Some(Self::Leaf(Arc::new(HashOnlyLeaf {
                key_hash: entry.key_hash,
                key: Arc::clone(&entry.key),
                value_digest: entry.value_digest,
                overflow: None,
                content_hash: entry.leaf_hash,
                dirty: false,
            })));
            return;
        };
        match existing {
            Self::Leaf(leaf_arc) => {
                if leaf_arc.key_hash == entry.key_hash || depth >= 128 {
                    let leaf = Arc::make_mut(leaf_arc);
                    if leaf.overflow.is_none() && *leaf.key == *entry.key {
                        leaf.value_digest = entry.value_digest;
                        leaf.content_hash = entry.leaf_hash;
                        leaf.dirty = false;
                    } else {
                        leaf.upsert(&entry.key, entry.value_digest);
                        leaf.dirty = true;
                    }
                    return;
                }
                let old_kh = leaf_arc.key_hash;
                let old_leaf = Self::Leaf(Arc::clone(leaf_arc));
                let mut children: [Option<Self>; 16] = std::array::from_fn(|_| None);
                children[nibble_at_bytes(&old_kh, depth)] = Some(old_leaf);
                Self::insert_prehashed(
                    &mut children[nibble_at_bytes(&entry.key_hash, depth)],
                    entry,
                    depth + 1,
                );
                let len = children.iter().flatten().map(Self::len).sum();
                *existing = Self::Branch(Arc::new(HashOnlyBranch {
                    children,
                    len,
                    content_hash: [0u8; 64],
                    dirty: true,
                }));
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let idx = nibble_at_bytes(&entry.key_hash, depth);
                let prev = branch.children[idx].as_ref().map_or(0, Self::len);
                Self::insert_prehashed(&mut branch.children[idx], entry, depth + 1);
                let next = branch.children[idx].as_ref().map_or(0, Self::len);
                branch.len = branch.len - prev + next;
                branch.dirty = true;
            }
        }
    }

    fn insert_in_place(
        slot: &mut Option<Self>,
        key: &str,
        kh: [u8; 64],
        value_digest: [u8; 64],
        depth: usize,
        eager: bool,
        sha512: Sha512Fn,
    ) {
        let Some(existing) = slot else {
            let content_hash = if eager {
                compute_single_leaf_hash_with(&kh, key, &value_digest, sha512)
            } else {
                [0u8; 64]
            };
            *slot = Some(Self::Leaf(Arc::new(HashOnlyLeaf {
                key_hash: kh,
                key: Arc::from(key),
                value_digest,
                overflow: None,
                content_hash,
                dirty: !eager,
            })));
            return;
        };
        match existing {
            Self::Leaf(leaf_arc) => {
                if leaf_arc.key_hash == kh || depth >= 128 {
                    let leaf = Arc::make_mut(leaf_arc);
                    leaf.upsert(key, value_digest);
                    if eager {
                        leaf.content_hash = leaf.compute_hash(sha512);
                        leaf.dirty = false;
                    } else {
                        leaf.dirty = true;
                    }
                    return;
                }
                let old_kh = leaf_arc.key_hash;
                let old_leaf = Self::Leaf(Arc::clone(leaf_arc));
                let mut children: [Option<Self>; 16] = std::array::from_fn(|_| None);
                children[nibble_at_bytes(&old_kh, depth)] = Some(old_leaf);
                Self::insert_in_place(
                    &mut children[nibble_at_bytes(&kh, depth)],
                    key,
                    kh,
                    value_digest,
                    depth + 1,
                    eager,
                    sha512,
                );
                let len = children.iter().flatten().map(Self::len).sum();
                let (content_hash, dirty) = if eager {
                    (Self::compute_branch_hash(&children, sha512), false)
                } else {
                    ([0u8; 64], true)
                };
                *existing = Self::Branch(Arc::new(HashOnlyBranch {
                    children,
                    len,
                    content_hash,
                    dirty,
                }));
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let idx = nibble_at_bytes(&kh, depth);
                let prev = branch.children[idx].as_ref().map_or(0, Self::len);
                Self::insert_in_place(
                    &mut branch.children[idx],
                    key,
                    kh,
                    value_digest,
                    depth + 1,
                    eager,
                    sha512,
                );
                let next = branch.children[idx].as_ref().map_or(0, Self::len);
                branch.len = branch.len - prev + next;
                if eager {
                    branch.content_hash = Self::compute_branch_hash(&branch.children, sha512);
                    branch.dirty = false;
                } else {
                    branch.dirty = true;
                }
            }
        }
    }

    fn finalize_dirty(&mut self, sha512: Sha512Fn) {
        if !self.is_dirty() {
            return;
        }
        match self {
            Self::Leaf(leaf_arc) => {
                let leaf = Arc::make_mut(leaf_arc);
                leaf.content_hash = leaf.compute_hash(sha512);
                leaf.dirty = false;
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let mut total = 0usize;
                for child in branch.children.iter_mut().flatten() {
                    if child.is_dirty() {
                        child.finalize_dirty(sha512);
                    }
                    total += child.len();
                }
                branch.len = total;
                branch.content_hash = Self::compute_branch_hash(&branch.children, sha512);
                branch.dirty = false;
            }
        }
    }

    fn remove(&self, key: &str, kh: &[u8; 64], depth: usize, sha512: Sha512Fn) -> Option<Self> {
        match self {
            Self::Leaf(leaf) => {
                if &leaf.key_hash != kh || !leaf.contains(key) {
                    return Some(Self::Leaf(Arc::clone(leaf)));
                }
                leaf.without_key(key, sha512).map(Self::Leaf)
            }
            Self::Branch(branch) => {
                let idx = nibble_at_bytes(kh, depth);
                let child = branch.children[idx].as_ref()?;
                let updated_child = child.remove(key, kh, depth + 1, sha512);
                let mut next_children = branch.children.clone();
                next_children[idx] = updated_child;
                let mut non_empty = 0usize;
                let mut only_child = None;
                for c in next_children.iter().flatten() {
                    non_empty += 1;
                    only_child = Some(c.clone());
                }
                if non_empty == 0 {
                    None
                } else if non_empty == 1 && matches!(only_child, Some(Self::Leaf(_))) {
                    only_child
                } else {
                    let len = next_children.iter().flatten().map(Self::len).sum();
                    let content_hash = Self::compute_branch_hash(&next_children, sha512);
                    Some(Self::Branch(Arc::new(HashOnlyBranch {
                        children: next_children,
                        len,
                        content_hash,
                        dirty: false,
                    })))
                }
            }
        }
    }
}

/// Compute the exact [`MerkleShardSummary`] for one top-byte (`key_hash[0]`) shard from its leaf records.
pub fn compute_shard_summary_from_leaves(
    leaves: &[MerkleShardLeaf],
    sha512: Sha512Fn,
) -> MerkleShardSummary {
    HashOnlyNode::from_shard_leaves(leaves, sha512)
        .map_or_else(MerkleShardSummary::default, |node| node.summary())
}

/// Compute the versioned Merkle trie key hash for `key` using `sha512`.
pub fn hash_key_merkle_with(key: &str, sha512: Sha512Fn) -> [u8; 64] {
    const PREFIX: &[u8] = b"ket-key-v2:";
    let total = PREFIX.len() + key.len();
    if total <= 256 {
        let mut buf = [0u8; 256];
        buf[..PREFIX.len()].copy_from_slice(PREFIX);
        buf[PREFIX.len()..total].copy_from_slice(key.as_bytes());
        return sha512(&buf[..total]);
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(PREFIX);
    buf.extend_from_slice(key.as_bytes());
    sha512(&buf)
}

/// Compute the versioned single-entry Merkle leaf digest using `sha512`.
pub fn compute_single_leaf_hash_with(
    key_hash: &[u8; 64],
    key: &str,
    value_digest: &[u8; 64],
    sha512: Sha512Fn,
) -> [u8; 64] {
    const PREFIX: &[u8] = b"ket-merkle-leaf-v2:";
    let total = PREFIX.len() + 64 + 8 + key.len() + 64;
    if total <= 512 {
        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        buf[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
        pos += PREFIX.len();
        buf[pos..pos + 64].copy_from_slice(key_hash);
        pos += 64;
        buf[pos..pos + 8].copy_from_slice(&(key.len() as u64).to_be_bytes());
        pos += 8;
        buf[pos..pos + key.len()].copy_from_slice(key.as_bytes());
        pos += key.len();
        buf[pos..pos + 64].copy_from_slice(value_digest);
        pos += 64;
        return sha512(&buf[..pos]);
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(PREFIX);
    buf.extend_from_slice(key_hash);
    buf.extend_from_slice(&(key.len() as u64).to_be_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(value_digest);
    sha512(&buf)
}

fn hash_key_merkle(key: &str) -> [u8; 64] {
    hash_key_merkle_with(key, default_sha512)
}

pub(crate) fn hash_key_fast(key: &str) -> u64 {
    FAST_KEY_HASHER
        .get_or_init(RandomState::new)
        .hash_one(key)
}

pub(crate) const fn nibble_at_bytes(hash: &[u8; 64], depth: usize) -> usize {
    let byte = hash[depth / 2];
    if depth.is_multiple_of(2) {
        (byte >> 4) as usize
    } else {
        (byte & 0x0f) as usize
    }
}

pub(crate) const fn nibble_at_u64(hash: u64, depth: usize) -> usize {
    ((hash >> (depth * 4)) & 0x0f) as usize
}

fn compute_branch_hash_with<V>(children: &[Option<TrieNode<V>>; 16], sha512: Sha512Fn) -> [u8; 64] {
    let mut buf = [0u8; 21 + 16 * 65];
    buf[..21].copy_from_slice(b"ket-merkle-branch-v2:");
    let mut pos = 21usize;
    for (idx, child) in children.iter().enumerate() {
        if let Some(c) = child {
            buf[pos] = idx as u8;
            pos += 1;
            buf[pos..pos + 64].copy_from_slice(c.content_hash());
            pos += 64;
        }
    }
    sha512(&buf[..pos])
}

fn compute_branch_hash<V>(children: &[Option<TrieNode<V>>; 16]) -> [u8; 64] {
    compute_branch_hash_with(children, default_sha512)
}

#[derive(Clone, Copy)]
enum InsertMode {
    EagerHash,
    DeferredBulk,
    DeferredDirty,
}

type LeafOverflow<V> = Vec<(Arc<str>, Arc<V>)>;

#[derive(Debug)]
struct LeafNode<V> {
    key_hash: [u8; 64],
    key: Arc<str>,
    value: Arc<V>,
    overflow: Option<Box<LeafOverflow<V>>>,
    content_hash: [u8; 64],
    dirty: bool,
}

impl<V> Clone for LeafNode<V> {
    fn clone(&self) -> Self {
        Self {
            key_hash: self.key_hash,
            key: Arc::clone(&self.key),
            value: Arc::clone(&self.value),
            overflow: self.overflow.as_ref().map(|ov| {
                Box::new(
                    ov.iter()
                        .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                        .collect(),
                )
            }),
            content_hash: self.content_hash,
            dirty: self.dirty,
        }
    }
}

impl<V> LeafNode<V> {
    fn len(&self) -> usize {
        1 + self.overflow.as_ref().map_or(0, |ov| ov.len())
    }

    fn get(&self, key: &str) -> Option<&Arc<V>> {
        if &*self.key == key {
            return Some(&self.value);
        }
        self.overflow
            .as_ref()
            .and_then(|ov| ov.iter().find(|(k, _)| &**k == key).map(|(_, v)| v))
    }

    fn upsert(&mut self, key: &str, value: Arc<V>) {
        if &*self.key == key {
            self.value = value;
            return;
        }
        if key < &*self.key {
            let old_key = std::mem::replace(&mut self.key, Arc::from(key));
            let old_val = std::mem::replace(&mut self.value, value);
            let ov = self.overflow.get_or_insert_with(|| Box::new(Vec::new()));
            ov.insert(0, (old_key, old_val));
            return;
        }
        let ov = self.overflow.get_or_insert_with(|| Box::new(Vec::new()));
        if let Some(entry) = ov.iter_mut().find(|(k, _)| &**k == key) {
            entry.1 = value;
        } else {
            let pos = ov.partition_point(|(k, _)| &**k < key);
            ov.insert(pos, (Arc::from(key), value));
        }
    }

    fn collect_all<'a>(&'a self, out: &mut Vec<(&'a str, &'a V)>) {
        out.push((&self.key, self.value.as_ref()));
        if let Some(ov) = &self.overflow {
            for (k, v) in ov.iter() {
                out.push((k, v.as_ref()));
            }
        }
    }

    fn collect_values<'a>(&'a self, out: &mut Vec<&'a V>) {
        out.push(self.value.as_ref());
        if let Some(ov) = &self.overflow {
            for (_, v) in ov.iter() {
                out.push(v.as_ref());
            }
        }
    }

    fn collect_all_arcs(&self, out: &mut Vec<Arc<V>>) {
        out.push(Arc::clone(&self.value));
        if let Some(ov) = &self.overflow {
            for (_, v) in ov.iter() {
                out.push(Arc::clone(v));
            }
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>) {
        out.insert(self.key.to_string());
        if let Some(ov) = &self.overflow {
            for (k, _) in ov.iter() {
                out.insert(k.to_string());
            }
        }
    }
}

impl<V: MerkleValue> LeafNode<V> {
    fn compute_hash(&self) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(b"ket-merkle-leaf-v2:");
        h.update(self.key_hash);
        h.update((self.key.len() as u64).to_be_bytes());
        h.update(self.key.as_bytes());
        h.update(self.value.merkle_digest());
        if let Some(ov) = &self.overflow {
            for (k, v) in ov.iter() {
                h.update((k.len() as u64).to_be_bytes());
                h.update(k.as_bytes());
                h.update(v.merkle_digest());
            }
        }
        h.finalize().into()
    }

    fn without_key(&self, key: &str) -> Option<Arc<Self>> {
        if &*self.key == key {
            let ov = self.overflow.as_ref()?;
            let (first, rest) = ov.split_first()?;
            let next_overflow = if rest.is_empty() {
                None
            } else {
                Some(Box::new(
                    rest.iter()
                        .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                        .collect(),
                ))
            };
            let mut next = Self {
                key_hash: self.key_hash,
                key: Arc::clone(&first.0),
                value: Arc::clone(&first.1),
                overflow: next_overflow,
                content_hash: [0u8; 64],
                dirty: false,
            };
            next.content_hash = next.compute_hash();
            return Some(Arc::new(next));
        }
        let ov = self.overflow.as_ref()?;
        let pos = ov.iter().position(|(k, _)| &**k == key)?;
        let mut next_vec: Vec<(Arc<str>, Arc<V>)> = Vec::with_capacity(ov.len() - 1);
        for (i, (k, v)) in ov.iter().enumerate() {
            if i != pos {
                next_vec.push((Arc::clone(k), Arc::clone(v)));
            }
        }
        let mut next = Self {
            key_hash: self.key_hash,
            key: Arc::clone(&self.key),
            value: Arc::clone(&self.value),
            overflow: if next_vec.is_empty() {
                None
            } else {
                Some(Box::new(next_vec))
            },
            content_hash: [0u8; 64],
            dirty: false,
        };
        next.content_hash = next.compute_hash();
        Some(Arc::new(next))
    }

    fn diff_entries(&self, other: &Self, out: &mut BTreeSet<String>) {
        if self.overflow.is_none() && other.overflow.is_none() {
            if self.key == other.key {
                if !Arc::ptr_eq(&self.value, &other.value)
                    && self.value.merkle_digest() != other.value.merkle_digest()
                {
                    out.insert(self.key.to_string());
                }
            } else {
                out.insert(self.key.to_string());
                out.insert(other.key.to_string());
            }
            return;
        }
        let mut ea: Vec<(&str, &Arc<V>)> = Vec::with_capacity(self.len());
        ea.push((&self.key, &self.value));
        if let Some(ov) = &self.overflow {
            for (k, v) in ov.iter() {
                ea.push((k, v));
            }
        }
        let mut eb: Vec<(&str, &Arc<V>)> = Vec::with_capacity(other.len());
        eb.push((&other.key, &other.value));
        if let Some(ov) = &other.overflow {
            for (k, v) in ov.iter() {
                eb.push((k, v));
            }
        }
        for (ka, va) in &ea {
            match eb.iter().find(|(kb, _)| kb == ka) {
                Some((_, vb))
                    if Arc::ptr_eq(va, vb) || va.merkle_digest() == vb.merkle_digest() => {}
                _ => {
                    out.insert((*ka).to_string());
                }
            }
        }
        for (kb, _) in &eb {
            if !ea.iter().any(|(ka, _)| ka == kb) {
                out.insert((*kb).to_string());
            }
        }
    }
}

#[derive(Debug)]
struct BranchNode<V> {
    children: [Option<TrieNode<V>>; 16],
    len: usize,
    content_hash: [u8; 64],
    dirty: bool,
}

impl<V> Clone for BranchNode<V> {
    fn clone(&self) -> Self {
        Self {
            children: self.children.clone(),
            len: self.len,
            content_hash: self.content_hash,
            dirty: self.dirty,
        }
    }
}

#[derive(Debug)]
enum TrieNode<V> {
    Leaf(Arc<LeafNode<V>>),
    Branch(Arc<BranchNode<V>>),
}

impl<V> Clone for TrieNode<V> {
    fn clone(&self) -> Self {
        match self {
            Self::Leaf(leaf) => Self::Leaf(Arc::clone(leaf)),
            Self::Branch(branch) => Self::Branch(Arc::clone(branch)),
        }
    }
}

impl<V> TrieNode<V> {
    fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Leaf(a), Self::Leaf(b)) => Arc::ptr_eq(a, b),
            (Self::Branch(a), Self::Branch(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Leaf(leaf) => leaf.len(),
            Self::Branch(branch) => branch.len,
        }
    }

    fn content_hash(&self) -> &[u8; 64] {
        match self {
            Self::Leaf(leaf) => &leaf.content_hash,
            Self::Branch(branch) => &branch.content_hash,
        }
    }

    fn is_dirty(&self) -> bool {
        match self {
            Self::Leaf(leaf) => leaf.dirty,
            Self::Branch(branch) => branch.dirty,
        }
    }

    fn prove_key(
        &self,
        key: &str,
        kh: &[u8; 64],
        depth: usize,
        out_steps: &mut Vec<Vec<(u8, String)>>,
    ) -> bool {
        match self {
            Self::Leaf(leaf) => {
                &leaf.key_hash == kh && &*leaf.key == key && leaf.overflow.is_none()
            }
            Self::Branch(branch) => {
                let nib = nibble_at_bytes(kh, depth);
                let Some(child) = branch.children[nib].as_ref() else {
                    return false;
                };
                if !child.prove_key(key, kh, depth + 1, out_steps) {
                    return false;
                }
                let mut siblings = Vec::new();
                for (idx, maybe) in branch.children.iter().enumerate() {
                    if idx != nib {
                        if let Some(sib) = maybe {
                            siblings.push((idx as u8, hex::encode(sib.content_hash())));
                        }
                    }
                }
                out_steps.push(siblings);
                true
            }
        }
    }

    fn get(&self, key: &str, kh: &[u8; 64], depth: usize) -> Option<&Arc<V>> {
        match self {
            Self::Leaf(leaf) => {
                if &leaf.key_hash != kh {
                    return None;
                }
                leaf.get(key)
            }
            Self::Branch(branch) => {
                let idx = nibble_at_bytes(kh, depth);
                branch.children[idx]
                    .as_ref()
                    .and_then(|c| c.get(key, kh, depth + 1))
            }
        }
    }

    fn collect_all<'a>(&'a self, out: &mut Vec<(&'a str, &'a V)>) {
        match self {
            Self::Leaf(leaf) => leaf.collect_all(out),
            Self::Branch(branch) => {
                for child in branch.children.iter().flatten() {
                    child.collect_all(out);
                }
            }
        }
    }

    fn collect_values<'a>(&'a self, out: &mut Vec<&'a V>) {
        match self {
            Self::Leaf(leaf) => leaf.collect_values(out),
            Self::Branch(branch) => {
                for child in branch.children.iter().flatten() {
                    child.collect_values(out);
                }
            }
        }
    }

    fn collect_all_arcs(&self, out: &mut Vec<Arc<V>>) {
        match self {
            Self::Leaf(leaf) => leaf.collect_all_arcs(out),
            Self::Branch(branch) => {
                for child in branch.children.iter().flatten() {
                    child.collect_all_arcs(out);
                }
            }
        }
    }

    fn visit_arcs<'a>(&'a self, f: &mut impl FnMut(&'a Arc<str>, &'a Arc<V>)) {
        match self {
            Self::Leaf(leaf) => {
                f(&leaf.key, &leaf.value);
                if let Some(ov) = &leaf.overflow {
                    for (k, v) in ov.iter() {
                        f(k, v);
                    }
                }
            }
            Self::Branch(branch) => {
                for child in branch.children.iter().flatten() {
                    child.visit_arcs(f);
                }
            }
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>, visit: &mut impl FnMut()) {
        visit();
        match self {
            Self::Leaf(leaf) => leaf.collect_keys(out),
            Self::Branch(branch) => {
                for child in branch.children.iter().flatten() {
                    child.collect_keys(out, visit);
                }
            }
        }
    }
}

enum KeyArg<'a> {
    Borrowed(&'a str),
    Shared(Arc<str>),
}

impl KeyArg<'_> {
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Shared(arc) => arc,
        }
    }

    fn into_arc(self) -> Arc<str> {
        match self {
            Self::Borrowed(s) => Arc::from(s),
            Self::Shared(arc) => arc,
        }
    }
}

impl<V: MerkleValue> TrieNode<V> {
    fn insert_in_place(
        slot: &mut Option<Self>,
        key: KeyArg<'_>,
        kh: [u8; 64],
        value: Arc<V>,
        depth: usize,
        mode: InsertMode,
    ) {
        let Some(existing) = slot else {
            let mut leaf = LeafNode {
                key_hash: kh,
                key: key.into_arc(),
                value,
                overflow: None,
                content_hash: [0u8; 64],
                dirty: matches!(mode, InsertMode::DeferredDirty),
            };
            if matches!(mode, InsertMode::EagerHash) {
                leaf.content_hash = leaf.compute_hash();
            }
            *slot = Some(Self::Leaf(Arc::new(leaf)));
            return;
        };

        match existing {
            Self::Leaf(leaf_arc) => {
                if leaf_arc.key_hash == kh || depth >= 128 {
                    let leaf = Arc::make_mut(leaf_arc);
                    leaf.upsert(key.as_str(), value);
                    match mode {
                        InsertMode::EagerHash => {
                            leaf.content_hash = leaf.compute_hash();
                            leaf.dirty = false;
                        }
                        InsertMode::DeferredBulk => {
                            leaf.dirty = false;
                        }
                        InsertMode::DeferredDirty => {
                            leaf.dirty = true;
                        }
                    }
                    return;
                }

                let old_kh = leaf_arc.key_hash;
                let old_leaf = Self::Leaf(Arc::clone(leaf_arc));
                let mut children: [Option<Self>; 16] = std::array::from_fn(|_| None);
                let old_idx = nibble_at_bytes(&old_kh, depth);
                children[old_idx] = Some(old_leaf);
                let new_idx = nibble_at_bytes(&kh, depth);
                Self::insert_in_place(&mut children[new_idx], key, kh, value, depth + 1, mode);
                let len = children.iter().flatten().map(Self::len).sum();
                let (content_hash, dirty) = match mode {
                    InsertMode::EagerHash => (compute_branch_hash(&children), false),
                    InsertMode::DeferredBulk => ([0u8; 64], false),
                    InsertMode::DeferredDirty => ([0u8; 64], true),
                };
                *existing = Self::Branch(Arc::new(BranchNode {
                    children,
                    len,
                    content_hash,
                    dirty,
                }));
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let idx = nibble_at_bytes(&kh, depth);
                let prev_child_len = branch.children[idx].as_ref().map_or(0, Self::len);
                Self::insert_in_place(
                    &mut branch.children[idx],
                    key,
                    kh,
                    value,
                    depth + 1,
                    mode,
                );
                let next_child_len = branch.children[idx].as_ref().map_or(0, Self::len);
                branch.len = branch.len - prev_child_len + next_child_len;
                match mode {
                    InsertMode::EagerHash => {
                        branch.content_hash = compute_branch_hash(&branch.children);
                        branch.dirty = false;
                    }
                    InsertMode::DeferredBulk => {
                        branch.dirty = false;
                    }
                    InsertMode::DeferredDirty => {
                        branch.dirty = true;
                    }
                }
            }
        }
    }

    fn finalize_hashes(&mut self) {
        match self {
            Self::Leaf(leaf_arc) => {
                let leaf = Arc::make_mut(leaf_arc);
                leaf.content_hash = leaf.compute_hash();
                leaf.dirty = false;
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let mut total = 0usize;
                for child in branch.children.iter_mut().flatten() {
                    child.finalize_hashes();
                    total += child.len();
                }
                branch.len = total;
                branch.content_hash = compute_branch_hash(&branch.children);
                branch.dirty = false;
            }
        }
    }

    fn rehash_dirty(&mut self) {
        if !self.is_dirty() {
            return;
        }
        match self {
            Self::Leaf(leaf_arc) => {
                let leaf = Arc::make_mut(leaf_arc);
                leaf.content_hash = leaf.compute_hash();
                leaf.dirty = false;
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                for child in branch.children.iter_mut().flatten() {
                    if child.is_dirty() {
                        child.rehash_dirty();
                    }
                }
                branch.content_hash = compute_branch_hash(&branch.children);
                branch.dirty = false;
            }
        }
    }

    fn insert_prehashed_in_place(
        slot: &mut Option<Self>,
        entry: PrehashedMerkleEntry<V>,
        depth: usize,
    ) {
        let Some(existing) = slot else {
            *slot = Some(Self::Leaf(Arc::new(LeafNode {
                key_hash: entry.key_hash,
                key: entry.key,
                value: entry.value,
                overflow: None,
                content_hash: entry.leaf_hash,
                dirty: false,
            })));
            return;
        };

        match existing {
            Self::Leaf(leaf_arc) => {
                if leaf_arc.key_hash == entry.key_hash || depth >= 128 {
                    let leaf = Arc::make_mut(leaf_arc);
                    if leaf.overflow.is_none() && *leaf.key == *entry.key {
                        leaf.value = entry.value;
                        leaf.content_hash = entry.leaf_hash;
                        leaf.dirty = false;
                    } else {
                        leaf.upsert(&entry.key, entry.value);
                        leaf.dirty = true;
                    }
                    return;
                }

                let old_kh = leaf_arc.key_hash;
                let old_leaf = Self::Leaf(Arc::clone(leaf_arc));
                let mut children: [Option<Self>; 16] = std::array::from_fn(|_| None);
                let old_idx = nibble_at_bytes(&old_kh, depth);
                children[old_idx] = Some(old_leaf);
                let new_idx = nibble_at_bytes(&entry.key_hash, depth);
                Self::insert_prehashed_in_place(&mut children[new_idx], entry, depth + 1);
                let len = children.iter().flatten().map(Self::len).sum();
                *existing = Self::Branch(Arc::new(BranchNode {
                    children,
                    len,
                    content_hash: [0u8; 64],
                    dirty: true,
                }));
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let idx = nibble_at_bytes(&entry.key_hash, depth);
                let prev_child_len = branch.children[idx].as_ref().map_or(0, Self::len);
                Self::insert_prehashed_in_place(&mut branch.children[idx], entry, depth + 1);
                let next_child_len = branch.children[idx].as_ref().map_or(0, Self::len);
                branch.len = branch.len - prev_child_len + next_child_len;
                branch.dirty = true;
            }
        }
    }

    fn finalize_prehashed_branches(&mut self, sha512: Sha512Fn) {
        if !self.is_dirty() {
            return;
        }
        match self {
            Self::Leaf(leaf_arc) => {
                let leaf = Arc::make_mut(leaf_arc);
                leaf.content_hash = leaf.compute_hash();
                leaf.dirty = false;
            }
            Self::Branch(branch_arc) => {
                let branch = Arc::make_mut(branch_arc);
                let mut total = 0usize;
                for child in branch.children.iter_mut().flatten() {
                    if child.is_dirty() {
                        child.finalize_prehashed_branches(sha512);
                    }
                    total += child.len();
                }
                branch.len = total;
                branch.content_hash = compute_branch_hash_with(&branch.children, sha512);
                branch.dirty = false;
            }
        }
    }

    fn remove(&self, key: &str, kh: &[u8; 64], depth: usize) -> Option<Self> {
        match self {
            Self::Leaf(leaf) => {
                if &leaf.key_hash != kh {
                    return Some(Self::Leaf(Arc::clone(leaf)));
                }
                if leaf.get(key).is_none() {
                    return Some(Self::Leaf(Arc::clone(leaf)));
                }
                leaf.without_key(key).map(Self::Leaf)
            }
            Self::Branch(branch) => {
                let idx = nibble_at_bytes(kh, depth);
                let child = branch.children[idx].as_ref()?;
                let updated_child = child.remove(key, kh, depth + 1);
                let mut next_children = branch.children.clone();
                next_children[idx] = updated_child;

                let mut non_empty_count = 0usize;
                let mut only_child: Option<Self> = None;
                for c in next_children.iter().flatten() {
                    non_empty_count += 1;
                    only_child = Some(c.clone());
                }
                if non_empty_count == 0 {
                    None
                } else if non_empty_count == 1 {
                    if let Some(ref only) = only_child {
                        if matches!(only, Self::Leaf(_)) {
                            return only_child;
                        }
                    }
                    let len = next_children.iter().flatten().map(Self::len).sum();
                    let content_hash = compute_branch_hash(&next_children);
                    Some(Self::Branch(Arc::new(BranchNode {
                        children: next_children,
                        len,
                        content_hash,
                        dirty: false,
                    })))
                } else {
                    let len = next_children.iter().flatten().map(Self::len).sum();
                    let content_hash = compute_branch_hash(&next_children);
                    Some(Self::Branch(Arc::new(BranchNode {
                        children: next_children,
                        len,
                        content_hash,
                        dirty: false,
                    })))
                }
            }
        }
    }

    fn diff_nodes(
        a: Option<&Self>,
        b: Option<&Self>,
        depth: usize,
        out: &mut BTreeSet<String>,
        visit: &mut impl FnMut(),
    ) {
        match (a, b) {
            (None, None) => {}
            (Some(na), None) => na.collect_keys(out, visit),
            (None, Some(nb)) => nb.collect_keys(out, visit),
            (Some(na), Some(nb)) => {
                visit();
                if na.ptr_eq(nb) || na.content_hash() == nb.content_hash() {
                    return;
                }
                match (na, nb) {
                    (Self::Branch(ba), Self::Branch(bb)) => {
                        for idx in 0..16 {
                            Self::diff_nodes(
                                ba.children[idx].as_ref(),
                                bb.children[idx].as_ref(),
                                depth + 1,
                                out,
                                visit,
                            );
                        }
                    }
                    (Self::Leaf(la), Self::Branch(bb)) => {
                        let slot = nibble_at_bytes(&la.key_hash, depth);
                        for (idx, child) in bb.children.iter().enumerate() {
                            if idx == slot {
                                Self::diff_nodes(Some(na), child.as_ref(), depth + 1, out, visit);
                            } else if let Some(c) = child.as_ref() {
                                c.collect_keys(out, visit);
                            }
                        }
                    }
                    (Self::Branch(ba), Self::Leaf(lb)) => {
                        let slot = nibble_at_bytes(&lb.key_hash, depth);
                        for (idx, child) in ba.children.iter().enumerate() {
                            if idx == slot {
                                Self::diff_nodes(child.as_ref(), Some(nb), depth + 1, out, visit);
                            } else if let Some(c) = child.as_ref() {
                                c.collect_keys(out, visit);
                            }
                        }
                    }
                    (Self::Leaf(la), Self::Leaf(lb)) => {
                        if la.key_hash == lb.key_hash {
                            la.diff_entries(lb, out);
                        } else {
                            na.collect_keys(out, visit);
                            nb.collect_keys(out, visit);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
enum OverlayEntry<V> {
    Upsert {
        value: Arc<V>,
        value_digest: [u8; 64],
    },
    Removed,
}

impl<V> Clone for OverlayEntry<V> {
    fn clone(&self) -> Self {
        match self {
            Self::Upsert {
                value,
                value_digest,
            } => Self::Upsert {
                value: Arc::clone(value),
                value_digest: *value_digest,
            },
            Self::Removed => Self::Removed,
        }
    }
}

struct BackedMerkleState<V> {
    backing: Arc<dyn MerkleBacking<V>>,
    sha512: Sha512Fn,
    overlay: PersistentMap<OverlayEntry<V>>,
    len: usize,
    root_hash: [u8; 64],
    shard_summaries: Arc<[MerkleShardSummary; 256]>,
    dirty_shards: BTreeMap<u8, Option<HashOnlyNode>>,
    needs_rehash: bool,
    base_materialized: Arc<OnceLock<Option<TrieNode<V>>>>,
    materialized: Arc<OnceLock<Option<TrieNode<V>>>>,
    materialize_fn: fn(&Self) -> Option<TrieNode<V>>,
}

impl<V> Clone for BackedMerkleState<V> {
    fn clone(&self) -> Self {
        Self {
            backing: Arc::clone(&self.backing),
            sha512: self.sha512,
            overlay: self.overlay.clone(),
            len: self.len,
            root_hash: self.root_hash,
            shard_summaries: Arc::clone(&self.shard_summaries),
            dirty_shards: self.dirty_shards.clone(),
            needs_rehash: self.needs_rehash,
            base_materialized: Arc::clone(&self.base_materialized),
            materialized: Arc::clone(&self.materialized),
            materialize_fn: self.materialize_fn,
        }
    }
}

impl<V> BackedMerkleState<V> {
    fn ensure_materialized(&self) -> Option<&TrieNode<V>> {
        if self.overlay.is_empty() {
            return self
                .base_materialized
                .get_or_init(|| (self.materialize_fn)(self))
                .as_ref();
        }
        self.materialized
            .get_or_init(|| (self.materialize_fn)(self))
            .as_ref()
    }

    fn detach_materialized(&mut self) {
        if self.materialized.get().is_some() || Arc::strong_count(&self.materialized) > 1 {
            self.materialized = Arc::new(OnceLock::new());
        }
    }

    fn ensure_shard_loaded(&mut self, byte_idx: u8) -> Result<&mut Option<HashOnlyNode>, String> {
        if !self.dirty_shards.contains_key(&byte_idx) {
            let leaves = self.backing.load_merkle_shard(byte_idx)?;
            let tree = HashOnlyNode::from_shard_leaves(&leaves, self.sha512);
            self.dirty_shards.insert(byte_idx, tree);
        }
        Ok(self.dirty_shards.get_mut(&byte_idx).expect("shard present"))
    }
}

fn build_base_trie<V: MerkleValue + Send + Sync>(
    state: &BackedMerkleState<V>,
) -> Option<TrieNode<V>> {
    let Ok(entries) = state.backing.load_all_prehashed() else {
        return None;
    };
    if entries.is_empty() {
        return None;
    }
    let mut by_byte: Vec<Vec<PrehashedMerkleEntry<V>>> = (0..256).map(|_| Vec::new()).collect();
    for entry in entries {
        let b = entry.key_hash[0] as usize;
        by_byte[b].push(entry);
    }
    let map = MerkleNodeMap::from_prehashed_byte_shards(vec![by_byte], state.sha512);
    map.root
}

fn materialize_backed_state<V: MerkleValue + Send + Sync>(
    state: &BackedMerkleState<V>,
) -> Option<TrieNode<V>> {
    if state.overlay.is_empty() {
        return build_base_trie(state);
    }

    let base_root = state
        .base_materialized
        .get_or_init(|| build_base_trie(state));

    let mut root = base_root.clone();
    for key in state.overlay.keys_sorted() {
        let Some(entry) = state.overlay.get(&key) else {
            continue;
        };
        let kh = hash_key_merkle_with(&key, state.sha512);
        match entry {
            OverlayEntry::Upsert { value, .. } => {
                TrieNode::insert_in_place(
                    &mut root,
                    KeyArg::Borrowed(&key),
                    kh,
                    Arc::clone(value),
                    0,
                    InsertMode::DeferredDirty,
                );
            }
            OverlayEntry::Removed => {
                if let Some(ref cur) = root {
                    root = cur.remove(&key, &kh, 0);
                }
            }
        }
    }
    if let Some(ref mut r) = root {
        r.rehash_dirty();
    }
    root
}

/// Persistent structural-sharing Merkle map keyed by `String`.
///
/// Cloning is `O(1)` (a single `Arc` refcount bump), insertions/removals are `O(log_16 N)`,
/// `merkle_root_hex()` is `O(1)`, and `diff_keys()` skips all identical subtrees in `O(1)`.
pub struct MerkleNodeMap<V> {
    root: Option<TrieNode<V>>,
    backed: Option<BackedMerkleState<V>>,
}

impl<V> Clone for MerkleNodeMap<V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            backed: self.backed.clone(),
        }
    }
}

impl<V> Default for MerkleNodeMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: fmt::Debug> fmt::Debug for MerkleNodeMap<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MerkleNodeMap")
            .field("len", &self.len())
            .field("root_hex", &self.merkle_root_hex())
            .field("backed", &self.backed.is_some())
            .finish_non_exhaustive()
    }
}

impl<V: PartialEq> PartialEq for MerkleNodeMap<V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() || self.merkle_root_bytes() != other.merkle_root_bytes() {
            return false;
        }
        if self.is_empty() {
            return true;
        }
        if let (Some(a), Some(b)) = (&self.backed, &other.backed) {
            if a.backing.backing_id() == b.backing.backing_id()
                && a.overlay.is_empty()
                && b.overlay.is_empty()
            {
                return true;
            }
        }
        match (self.root_ref(), other.root_ref()) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                let mut va = self.entries();
                let mut vb = other.entries();
                va.sort_by(|x, y| x.0.cmp(y.0));
                vb.sort_by(|x, y| x.0.cmp(y.0));
                va == vb
            }
            _ => false,
        }
    }
}

impl<V: Eq> Eq for MerkleNodeMap<V> {}

impl<'a, V> IntoIterator for &'a MerkleNodeMap<V> {
    type Item = (&'a str, &'a V);
    type IntoIter = std::vec::IntoIter<(&'a str, &'a V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<V> MerkleNodeMap<V> {
    /// Create an empty `MerkleNodeMap`.
    pub const fn new() -> Self {
        Self {
            root: None,
            backed: None,
        }
    }

    /// Construct a file-backed `MerkleNodeMap` over a verified [`MerkleBacking`].
    pub fn from_backing(backing: Arc<dyn MerkleBacking<V>>, sha512: Sha512Fn) -> Self
    where
        V: MerkleValue + Send + Sync + 'static,
    {
        let len = backing.len();
        let root_hash = backing.merkle_root_bytes();
        let shard_summaries = Arc::new(*backing.shard_summaries());
        Self {
            root: None,
            backed: Some(BackedMerkleState {
                backing,
                sha512,
                overlay: PersistentMap::new(),
                len,
                root_hash,
                shard_summaries,
                dirty_shards: BTreeMap::new(),
                needs_rehash: false,
                base_materialized: Arc::new(OnceLock::new()),
                materialized: Arc::new(OnceLock::new()),
                materialize_fn: materialize_backed_state::<V>,
            }),
        }
    }

    /// Returns `true` if this map is backed by an immutable file store.
    pub const fn is_backed(&self) -> bool {
        self.backed.is_some()
    }

    /// Returns `true` if all entries are currently materialized in memory.
    pub fn is_materialized(&self) -> bool {
        match &self.backed {
            None => true,
            Some(state) => {
                if state.overlay.is_empty() {
                    state.base_materialized.get().is_some()
                } else {
                    state.materialized.get().is_some()
                }
            }
        }
    }

    fn root_ref(&self) -> Option<&TrieNode<V>> {
        if let Some(ref state) = self.backed {
            state.ensure_materialized()
        } else {
            self.root.as_ref()
        }
    }

    pub(crate) fn key_hash(key: &str) -> [u8; 64] {
        hash_key_merkle(key)
    }

    /// Number of stored entries in `O(1)`.
    pub fn len(&self) -> usize {
        if let Some(ref state) = self.backed {
            state.len
        } else {
            self.root.as_ref().map_or(0, TrieNode::len)
        }
    }

    /// Returns `true` if the map contains no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the 64-byte SHA-512 Merkle root hash in `O(1)`.
    pub fn merkle_root_bytes(&self) -> [u8; 64] {
        if let Some(ref state) = self.backed {
            state.root_hash
        } else {
            self.root
                .as_ref()
                .map_or([0u8; 64], |r| *r.content_hash())
        }
    }

    /// Returns the hex-encoded SHA-512 Merkle root hash in `O(1)`.
    pub fn merkle_root_hex(&self) -> String {
        hex::encode(self.merkle_root_bytes())
    }

    /// Build an `O(log_16 N)` cryptographic [`MerkleInclusionProof`] for `key`.
    pub fn prove_key(&self, key: &str) -> Option<MerkleInclusionProof>
    where
        V: MerkleValue + Send + Sync,
    {
        let kh = hash_key_merkle(key);
        let mut steps = Vec::new();
        if let Some(ref root) = self.root {
            if root.prove_key(key, &kh, 0, &mut steps) {
                return Some(MerkleInclusionProof { steps });
            }
            return None;
        }
        let state = self.backed.as_ref()?;
        let materialized = materialize_backed_state(state)?;
        if materialized.prove_key(key, &kh, 0, &mut steps) {
            Some(MerkleInclusionProof { steps })
        } else {
            None
        }
    }

    /// Lookup a value by key in `O(log_16 N)`.
    pub fn get(&self, key: &str) -> Option<&V> {
        let kh = hash_key_merkle(key);
        self.get_with_hash(key, &kh)
    }

    pub(crate) fn get_with_hash(&self, key: &str, kh: &[u8; 64]) -> Option<&V> {
        self.root_ref()
            .and_then(|r| r.get(key, kh, 0))
            .map(Arc::as_ref)
    }

    /// Check only the in-memory `CoW` overlay for a file-backed map without touching the backing
    /// store or triggering materialization.
    ///
    /// Returns `Some(Some(val))` if upserted in the overlay, `Some(None)` if deleted in the
    /// overlay, or `None` if unmodified relative to the immutable backing store (or unbacked).
    pub fn get_overlay_entry(&self, key: &str) -> Option<Option<Arc<V>>> {
        let state = self.backed.as_ref()?;
        let entry = state.overlay.get(key)?;
        Some(match entry {
            OverlayEntry::Upsert { value, .. } => Some(Arc::clone(value)),
            OverlayEntry::Removed => None,
        })
    }

    /// Return cumulative read telemetry from the backing store, if file-backed.
    pub fn backing_telemetry(&self) -> GraphReadTelemetry {
        self.backed
            .as_ref()
            .map_or_else(GraphReadTelemetry::default, |state| {
                state.backing.telemetry_snapshot()
            })
    }

    /// Return cache metrics from the backing store, if file-backed.
    pub fn backing_cache_metrics(&self) -> Vec<crate::cache::CacheMetricsSnapshot> {
        self.backed.as_ref().map_or_else(Vec::new, |state| {
            state
                .backing
                .cache_metrics(Arc::strong_count(&state.backing))
        })
    }

    /// Return non-evictable structural directory bytes from the backing store, if file-backed.
    pub fn backing_directory_bytes(&self) -> u64 {
        self.backed
            .as_ref()
            .map_or(0, |state| state.backing.baseline_directory_bytes())
    }

    /// Return `(identity, strong_count)` of the shared backing store for cross-handle deduplication.
    pub fn backing_identity(&self) -> Option<(usize, usize)> {
        self.backed.as_ref().map(|state| {
            (
                Arc::as_ptr(&state.backing).cast::<()>() as usize,
                Arc::strong_count(&state.backing),
            )
        })
    }

    /// Apply updated cache byte budgets to the backing store, if file-backed.
    pub fn apply_cache_budgets(&self, budgets: &crate::cache::WorkspaceCacheBudgets) {
        if let Some(ref state) = self.backed {
            state.backing.apply_cache_budgets(budgets);
        }
    }

    /// Attach a shared workspace cache pool to the backing store, if file-backed.
    pub fn attach_cache_pool(&self, pool: &Arc<crate::cache_pool::WorkspaceCachePool>) {
        if let Some(ref state) = self.backed {
            state.backing.attach_cache_pool(pool);
        }
    }

    /// Invalidate evictable caches on the backing store, if file-backed.
    pub fn invalidate_backing_caches(&self) {
        if let Some(ref state) = self.backed {
            state.backing.invalidate_caches();
        }
    }

    /// Visit all upserted entries in the in-memory `CoW` overlay without touching the backing store.
    pub fn visit_overlay_upserts(&self, mut f: impl FnMut(&str, &Arc<V>)) {
        if let Some(ref state) = self.backed {
            state.overlay.visit_keys(|k| {
                if let Some(OverlayEntry::Upsert { value, .. }) = state.overlay.get(k) {
                    f(k, value);
                }
            });
        }
    }

    /// Return the number of `CoW` overlay entries when file-backed (0 when in-memory).
    pub fn overlay_len(&self) -> usize {
        self.backed
            .as_ref()
            .map_or(0, |state| state.overlay.len())
    }

    /// Fallible lookup returning an `Arc<V>` handle without materializing a file-backed map.
    pub fn try_get_arc(&self, key: &str) -> Result<Option<Arc<V>>, String> {
        if let Some(ref state) = self.backed {
            if let Some(entry) = state.overlay.get(key) {
                return Ok(match entry {
                    OverlayEntry::Upsert { value, .. } => Some(Arc::clone(value)),
                    OverlayEntry::Removed => None,
                });
            }
            if let Some(Some(base)) = state.base_materialized.get() {
                let kh = hash_key_merkle_with(key, state.sha512);
                return Ok(base.get(key, &kh, 0).cloned());
            }
            return state.backing.get_arc(key);
        }
        let kh = hash_key_merkle(key);
        Ok(self.root.as_ref().and_then(|r| r.get(key, &kh, 0)).cloned())
    }

    /// Lookup an `Arc<V>` handle by key in `O(log_16 N)` without materializing a file-backed map.
    pub fn get_arc(&self, key: &str) -> Option<Arc<V>> {
        if self.backed.is_some() {
            return self.try_get_arc(key).ok().flatten();
        }
        let kh = hash_key_merkle(key);
        self.get_arc_with_hash(key, &kh)
    }

    pub(crate) fn get_arc_with_hash(&self, key: &str, kh: &[u8; 64]) -> Option<Arc<V>> {
        if let Some(ref state) = self.backed {
            if let Some(entry) = state.overlay.get(key) {
                return match entry {
                    OverlayEntry::Upsert { value, .. } => Some(Arc::clone(value)),
                    OverlayEntry::Removed => None,
                };
            }
            if let Some(Some(base)) = state.base_materialized.get() {
                return base.get(key, kh, 0).cloned();
            }
            return state.backing.get_arc(key).ok().flatten();
        }
        self.root
            .as_ref()
            .and_then(|r| r.get(key, kh, 0))
            .cloned()
    }

    /// Check whether `key` exists without materializing a file-backed map.
    pub fn contains_key(&self, key: &str) -> bool {
        if let Some(ref state) = self.backed {
            if let Some(entry) = state.overlay.get(key) {
                return matches!(entry, OverlayEntry::Upsert { .. });
            }
            if let Some(Some(base)) = state.base_materialized.get() {
                let kh = hash_key_merkle_with(key, state.sha512);
                return base.get(key, &kh, 0).is_some();
            }
            return state.backing.contains_key(key).unwrap_or(false);
        }
        self.get(key).is_some()
    }

    /// Collect all `(key, &value)` pairs.
    pub fn entries(&self) -> Vec<(&str, &V)> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(r) = self.root_ref() {
            r.collect_all(&mut out);
        }
        out
    }

    /// Iterate over all `(key, &value)` pairs.
    pub fn iter(&self) -> std::vec::IntoIter<(&str, &V)> {
        self.entries().into_iter()
    }

    /// Iterate over all `&value` references.
    pub fn values(&self) -> std::vec::IntoIter<&V> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(r) = self.root_ref() {
            r.collect_values(&mut out);
        }
        out.into_iter()
    }

    /// Collect shared `Arc<V>` handles to all values in a single traversal without hashing keys.
    pub fn values_arc(&self) -> Vec<Arc<V>> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(r) = self.root_ref() {
            r.collect_all_arcs(&mut out);
        }
        out
    }

    /// Collect all keys in deterministic sorted order.
    pub fn keys_sorted(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(r) = self.root_ref() {
            r.collect_keys(&mut out, &mut || {});
        }
        out
    }

    pub(crate) fn partitions(&self) -> Vec<SubtreeView<'_, V>> {
        match self.root_ref() {
            None => Vec::new(),
            Some(node @ TrieNode::Leaf(_)) => vec![SubtreeView(node)],
            Some(TrieNode::Branch(branch)) => branch
                .children
                .iter()
                .flatten()
                .map(SubtreeView)
                .collect(),
        }
    }
}

pub(crate) struct SubtreeView<'a, V>(&'a TrieNode<V>);

impl<'a, V> SubtreeView<'a, V> {
    pub(crate) fn visit(&self, mut f: impl FnMut(&'a Arc<str>, &'a Arc<V>)) {
        self.0.visit_arcs(&mut f);
    }
}

impl<V: MerkleValue> MerkleNodeMap<V> {
    fn ensure_owned_root_if_backed_failed(&mut self) {
        if let Some(state) = self.backed.take() {
            self.root = state.ensure_materialized().cloned();
        }
    }

    /// Insert or replace `key` in `O(log_16 N)` with `Arc::make_mut` structural sharing.
    #[allow(clippy::needless_pass_by_value)]
    pub fn insert(&mut self, key: String, value: V) {
        let kh = hash_key_merkle(&key);
        self.insert_with_hash(&key, kh, value);
    }

    pub(crate) fn insert_with_hash(&mut self, key: &str, kh: [u8; 64], value: V) {
        if self.backed.is_some() {
            self.insert_backed(key, kh, value, true);
            return;
        }
        TrieNode::insert_in_place(
            &mut self.root,
            KeyArg::Borrowed(key),
            kh,
            Arc::new(value),
            0,
            InsertMode::EagerHash,
        );
    }

    pub(crate) fn insert_dirty_with_hash(&mut self, key: &str, kh: [u8; 64], value: V) {
        if self.backed.is_some() {
            self.insert_backed(key, kh, value, false);
            return;
        }
        TrieNode::insert_in_place(
            &mut self.root,
            KeyArg::Borrowed(key),
            kh,
            Arc::new(value),
            0,
            InsertMode::DeferredDirty,
        );
    }

    fn insert_backed(&mut self, key: &str, kh: [u8; 64], value: V, eager: bool) {
        let existed = self.contains_key(key);
        let value_digest = value.merkle_digest();
        let byte_idx = kh[0];
        let arc_val = Arc::new(value);
        let shard_ok = {
            let state = self.backed.as_mut().expect("backed state");
            let sha512 = state.sha512;
            state.detach_materialized();
            if let Ok(shard_slot) = state.ensure_shard_loaded(byte_idx) {
                HashOnlyNode::insert_in_place(
                    shard_slot,
                    key,
                    kh,
                    value_digest,
                    2,
                    eager,
                    sha512,
                );
                if eager {
                    let summary = shard_slot
                        .as_ref()
                        .map_or_else(MerkleShardSummary::default, HashOnlyNode::summary);
                    let summaries = Arc::make_mut(&mut state.shard_summaries);
                    summaries[byte_idx as usize] = summary;
                    state.root_hash = compute_root_from_shard_summaries(summaries, sha512);
                } else {
                    state.needs_rehash = true;
                }
                state.overlay.mutate_entry(key, |slot| {
                    *slot = Some(Arc::new(OverlayEntry::Upsert {
                        value: Arc::clone(&arc_val),
                        value_digest,
                    }));
                });
                if !existed {
                    state.len = state.len.saturating_add(1);
                }
                true
            } else {
                false
            }
        };
        if !shard_ok {
            self.ensure_owned_root_if_backed_failed();
            TrieNode::insert_in_place(
                &mut self.root,
                KeyArg::Borrowed(key),
                kh,
                arc_val,
                0,
                if eager {
                    InsertMode::EagerHash
                } else {
                    InsertMode::DeferredDirty
                },
            );
        }
    }

    pub(crate) fn rehash_dirty(&mut self) {
        if let Some(ref mut state) = self.backed {
            if !state.needs_rehash {
                return;
            }
            let sha512 = state.sha512;
            let summaries = Arc::make_mut(&mut state.shard_summaries);
            for (&byte_idx, shard_slot) in &mut state.dirty_shards {
                if let Some(ref mut node) = shard_slot {
                    if node.is_dirty() {
                        node.finalize_dirty(sha512);
                    }
                    summaries[byte_idx as usize] = node.summary();
                } else {
                    summaries[byte_idx as usize] = MerkleShardSummary::default();
                }
            }
            state.root_hash = compute_root_from_shard_summaries(summaries, sha512);
            state.needs_rehash = false;
            return;
        }
        if let Some(ref mut root) = self.root {
            root.rehash_dirty();
        }
    }

    /// Insert without recomputing Merkle hashes yet (pair with [`Self::finalize_hashes`] for bulk builds).
    #[allow(clippy::needless_pass_by_value)]
    pub fn insert_deferred(&mut self, key: String, value: V) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(
            &mut self.root,
            KeyArg::Borrowed(&key),
            kh,
            Arc::new(value),
            0,
            InsertMode::DeferredBulk,
        );
    }

    /// Insert an `Arc<V>` without recomputing Merkle hashes yet.
    #[allow(clippy::needless_pass_by_value)]
    pub fn insert_deferred_arc(&mut self, key: String, value: Arc<V>) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(
            &mut self.root,
            KeyArg::Borrowed(&key),
            kh,
            value,
            0,
            InsertMode::DeferredBulk,
        );
    }

    pub(crate) fn insert_deferred_arc_key(&mut self, key: Arc<str>, value: Arc<V>) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(
            &mut self.root,
            KeyArg::Shared(key),
            kh,
            value,
            0,
            InsertMode::DeferredBulk,
        );
    }

    /// Compute every leaf and branch SHA-512 Merkle hash in a single bottom-up pass.
    /// Above `PARALLEL_MERKLE_THRESHOLD`, hashes the 16 disjoint top-level subtrees in parallel
    /// with `std::thread::scope` (zero locks, deterministic output).
    pub fn finalize_hashes(&mut self)
    where
        V: Send + Sync,
    {
        let Some(ref mut root) = self.root else {
            return;
        };
        if root.len() < PARALLEL_MERKLE_THRESHOLD {
            root.finalize_hashes();
            return;
        }
        if let TrieNode::Branch(branch_arc) = root {
            let branch = Arc::make_mut(branch_arc);
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(16);
            if workers <= 1 {
                for child in branch.children.iter_mut().flatten() {
                    child.finalize_hashes();
                }
            } else {
                let chunk_size = 16usize.div_ceil(workers);
                thread::scope(|scope| {
                    for chunk in branch.children.chunks_mut(chunk_size) {
                        scope.spawn(move || {
                            for child in chunk.iter_mut().flatten() {
                                child.finalize_hashes();
                            }
                        });
                    }
                });
            }
            branch.len = branch.children.iter().flatten().map(TrieNode::len).sum();
            branch.content_hash = compute_branch_hash(&branch.children);
            branch.dirty = false;
        } else {
            root.finalize_hashes();
        }
    }

    /// Bulk-construct a `MerkleNodeMap` from 256 top-byte (`key_hash[0]`) shards using dynamic
    /// work-stealing across heterogeneous CPU cores, collapsing single-leaf subtrees identically
    /// to incremental insertion.
    pub fn from_prehashed_byte_shards(
        worker_shards: Vec<Vec<Vec<PrehashedMerkleEntry<V>>>>,
        sha512: Sha512Fn,
    ) -> Self
    where
        V: Send + Sync,
    {
        let mut by_byte: Vec<Vec<Vec<PrehashedMerkleEntry<V>>>> =
            (0..256).map(|_| Vec::new()).collect();
        let mut total = 0usize;
        for worker in worker_shards {
            for (byte_idx, entries) in worker.into_iter().enumerate() {
                if !entries.is_empty() {
                    total += entries.len();
                    by_byte[byte_idx].push(entries);
                }
            }
        }
        if total == 0 {
            return Self::new();
        }
        let build_byte = |vecs: Vec<Vec<PrehashedMerkleEntry<V>>>| -> Option<TrieNode<V>> {
            if vecs.is_empty() {
                return None;
            }
            let mut slot = None;
            for entries in vecs {
                for entry in entries {
                    TrieNode::insert_prehashed_in_place(&mut slot, entry, 2);
                }
            }
            if let Some(ref mut node) = slot {
                node.finalize_prehashed_branches(sha512);
            }
            slot
        };

        let mut byte_nodes: Vec<Option<TrieNode<V>>> = if total < 512 {
            by_byte.into_iter().map(build_byte).collect()
        } else {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(32);
            if workers <= 1 {
                by_byte.into_iter().map(build_byte).collect()
            } else {
                type ShardVecs<T> = Vec<Vec<PrehashedMerkleEntry<T>>>;
                let slots: Vec<Mutex<Option<ShardVecs<V>>>> =
                    by_byte.into_iter().map(|v| Mutex::new(Some(v))).collect();
                let results: Vec<Mutex<Option<TrieNode<V>>>> =
                    (0..256).map(|_| Mutex::new(None)).collect();
                let next_idx = AtomicUsize::new(0);
                thread::scope(|scope| {
                    let slots_ref = slots.as_slice();
                    let results_ref = results.as_slice();
                    let next_ref = &next_idx;
                    for _ in 0..workers {
                        scope.spawn(move || loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= 256 {
                                break;
                            }
                            let vecs = slots_ref[idx]
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(vecs) = vecs {
                                let built = build_byte(vecs);
                                *results_ref[idx]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = built;
                            }
                        });
                    }
                });
                results
                    .into_iter()
                    .map(|m| m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
                    .collect()
            }
        };

        let mut top_children: [Option<TrieNode<V>>; 16] = std::array::from_fn(|_| None);
        for (hi, top_slot) in top_children.iter_mut().enumerate() {
            let mut sub: [Option<TrieNode<V>>; 16] = std::array::from_fn(|_| None);
            let mut non_empty = 0usize;
            let mut only_lo = 0usize;
            for lo in 0..16 {
                if let Some(node) = byte_nodes[hi * 16 + lo].take() {
                    sub[lo] = Some(node);
                    non_empty += 1;
                    only_lo = lo;
                }
            }
            if non_empty == 0 {
                continue;
            }
            if non_empty == 1 && matches!(sub[only_lo], Some(TrieNode::Leaf(_))) {
                *top_slot = sub[only_lo].take();
            } else {
                let len = sub.iter().flatten().map(TrieNode::len).sum();
                let content_hash = compute_branch_hash_with(&sub, sha512);
                *top_slot = Some(TrieNode::Branch(Arc::new(BranchNode {
                    children: sub,
                    len,
                    content_hash,
                    dirty: false,
                })));
            }
        }

        let mut non_empty = 0usize;
        let mut only_hi = 0usize;
        for (hi, child) in top_children.iter().enumerate() {
            if child.is_some() {
                non_empty += 1;
                only_hi = hi;
            }
        }
        if non_empty == 0 {
            return Self::new();
        }
        if non_empty == 1 && matches!(top_children[only_hi], Some(TrieNode::Leaf(_))) {
            return Self {
                root: top_children[only_hi].take(),
                backed: None,
            };
        }
        let len = top_children.iter().flatten().map(TrieNode::len).sum();
        let content_hash = compute_branch_hash_with(&top_children, sha512);
        Self {
            root: Some(TrieNode::Branch(Arc::new(BranchNode {
                children: top_children,
                len,
                content_hash,
                dirty: false,
            }))),
            backed: None,
        }
    }

    /// Bulk-construct a `MerkleNodeMap` from 16 top-level nibble shards (each a list of worker
    /// vectors of pre-hashed entries) with zero single-threaded merge copy and dynamic
    /// work-stealing across the 16 subtrees.
    pub fn from_prehashed_bucket_shards(
        shards: [Vec<Vec<PrehashedMerkleEntry<V>>>; 16],
        sha512: Sha512Fn,
    ) -> Self
    where
        V: Send + Sync,
    {
        let total: usize = shards
            .iter()
            .map(|vecs| vecs.iter().map(Vec::len).sum::<usize>())
            .sum();
        if total == 0 {
            return Self::new();
        }
        let build_shard = |vecs: Vec<Vec<PrehashedMerkleEntry<V>>>| -> Option<TrieNode<V>> {
            let mut slot = None;
            for entries in vecs {
                for entry in entries {
                    TrieNode::insert_prehashed_in_place(&mut slot, entry, 1);
                }
            }
            if let Some(ref mut node) = slot {
                node.finalize_prehashed_branches(sha512);
            }
            slot
        };

        let mut children: [Option<TrieNode<V>>; 16] = if total < 512 {
            shards.map(build_shard)
        } else {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(16);
            if workers <= 1 {
                shards.map(build_shard)
            } else {
                type ShardVecs<T> = Vec<Vec<PrehashedMerkleEntry<T>>>;
                let slots: [Mutex<Option<ShardVecs<V>>>; 16] =
                    shards.map(|v| Mutex::new(Some(v)));
                let results: [Mutex<Option<TrieNode<V>>>; 16] =
                    std::array::from_fn(|_| Mutex::new(None));
                let next_idx = AtomicUsize::new(0);
                thread::scope(|scope| {
                    let slots_ref = &slots;
                    let results_ref = &results;
                    let next_ref = &next_idx;
                    for _ in 0..workers {
                        scope.spawn(move || loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= 16 {
                                break;
                            }
                            let vecs = slots_ref[idx]
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(vecs) = vecs {
                                let built = build_shard(vecs);
                                *results_ref[idx]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = built;
                            }
                        });
                    }
                });
                results.map(|m| m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
            }
        };

        let mut non_empty = 0usize;
        let mut only_idx = 0usize;
        for (idx, child) in children.iter().enumerate() {
            if child.is_some() {
                non_empty += 1;
                only_idx = idx;
            }
        }
        if non_empty == 0 {
            return Self::new();
        }
        if non_empty == 1 && matches!(children[only_idx], Some(TrieNode::Leaf(_))) {
            return Self {
                root: children[only_idx].take(),
                backed: None,
            };
        }
        let len = children.iter().flatten().map(TrieNode::len).sum();
        let content_hash = compute_branch_hash_with(&children, sha512);
        Self {
            root: Some(TrieNode::Branch(Arc::new(BranchNode {
                children,
                len,
                content_hash,
                dirty: false,
            }))),
            backed: None,
        }
    }

    /// Bulk-construct a `MerkleNodeMap` from 16 top-level nibble buckets whose entries already
    /// carry precomputed `key_hash` and `leaf_hash` digests, building all 16 subtrees and
    /// branch hashes in parallel.
    pub fn from_prehashed_buckets(
        buckets: [Vec<PrehashedMerkleEntry<V>>; 16],
        sha512: Sha512Fn,
    ) -> Self
    where
        V: Send + Sync,
    {
        Self::from_prehashed_bucket_shards(buckets.map(|b| vec![b]), sha512)
    }

    /// Bulk-construct a `MerkleNodeMap` in a single bottom-up hash pass.
    pub fn from_entries(entries: impl IntoIterator<Item = (String, V)>) -> Self
    where
        V: Send + Sync,
    {
        let mut map = Self::new();
        for (k, v) in entries {
            map.insert_deferred(k, v);
        }
        map.finalize_hashes();
        map
    }

    /// Remove `key` in `O(log_16 N)` with structural sharing.
    pub fn remove(&mut self, key: &str) -> bool {
        let kh = hash_key_merkle(key);
        self.remove_with_hash(key, &kh)
    }

    pub(crate) fn remove_with_hash(&mut self, key: &str, kh: &[u8; 64]) -> bool {
        if self.backed.is_some() {
            if !self.contains_key(key) {
                return false;
            }
            let byte_idx = kh[0];
            let shard_ok = {
                let state = self.backed.as_mut().expect("backed state");
                let sha512 = state.sha512;
                state.detach_materialized();
                if let Ok(shard_slot) = state.ensure_shard_loaded(byte_idx) {
                    if let Some(ref cur) = shard_slot {
                        *shard_slot = cur.remove(key, kh, 2, sha512);
                    }
                    let summary = shard_slot
                        .as_ref()
                        .map_or_else(MerkleShardSummary::default, HashOnlyNode::summary);
                    let summaries = Arc::make_mut(&mut state.shard_summaries);
                    summaries[byte_idx as usize] = summary;
                    state.root_hash = compute_root_from_shard_summaries(summaries, sha512);
                    state.overlay.mutate_entry(key, |slot| {
                        *slot = Some(Arc::new(OverlayEntry::Removed));
                    });
                    state.len = state.len.saturating_sub(1);
                    true
                } else {
                    false
                }
            };
            if shard_ok {
                return true;
            }
            self.ensure_owned_root_if_backed_failed();
        }
        let Some(ref root) = self.root else {
            return false;
        };
        if root.get(key, kh, 0).is_none() {
            return false;
        }
        self.root = root.remove(key, kh, 0);
        true
    }

    /// Compute the exact set of keys added, removed, or modified between `self` and `other`
    /// in `O(k log N)`, skipping every unchanged subtree in `O(1)` via `Arc::ptr_eq` and Merkle hashes.
    pub fn diff_keys(&self, other: &Self) -> BTreeSet<String> {
        self.diff_keys_with_visitor(other, || {})
    }

    /// Calls `visit` once per nonempty trie comparison or subtree node enumerated,
    /// including shared roots pruned before descending into their children.
    pub fn diff_keys_with_visitor(&self, other: &Self, mut visit: impl FnMut()) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let (Some(a), Some(b)) = (&self.backed, &other.backed) {
            visit();
            if a.root_hash == b.root_hash && a.len == b.len {
                return out;
            }
            if a.backing.backing_id() == b.backing.backing_id() {
                let mut candidates = a.overlay.keys_sorted();
                candidates.extend(b.overlay.keys_sorted());
                for key in candidates {
                    let va = self.get_arc(&key);
                    let vb = other.get_arc(&key);
                    let same = match (va, vb) {
                        (None, None) => true,
                        (Some(xa), Some(xb)) => {
                            Arc::ptr_eq(&xa, &xb) || xa.merkle_digest() == xb.merkle_digest()
                        }
                        _ => false,
                    };
                    if !same {
                        out.insert(key);
                    }
                }
                return out;
            }
        }
        if self.merkle_root_bytes() == other.merkle_root_bytes() && self.len() == other.len() {
            if !self.is_empty() {
                visit();
            }
            return out;
        }
        TrieNode::diff_nodes(
            self.root_ref(),
            other.root_ref(),
            0,
            &mut out,
            &mut visit,
        );
        out
    }
}

const SMALL_SET_MAX: usize = 32;
const SMALL_SET_DEMOTE: usize = 16;

#[inline]
const fn bitmap_slot(bitmap: u16, nibble: usize) -> usize {
    let bit = 1u16 << nibble;
    (bitmap & (bit - 1)).count_ones() as usize
}

#[derive(Debug, Clone)]
enum SetTrieNode {
    Single {
        key_hash: u64,
        key: Arc<str>,
    },
    Collision {
        key_hash: u64,
        keys: Vec<Arc<str>>,
    },
    Branch {
        bitmap: u16,
        len: u32,
        children: Box<[Arc<Self>]>,
    },
}

impl SetTrieNode {
    const fn len(&self) -> usize {
        match self {
            Self::Single { .. } => 1,
            Self::Collision { keys, .. } => keys.len(),
            Self::Branch { len, .. } => *len as usize,
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Single { key, .. } => {
                out.insert(key.to_string());
            }
            Self::Collision { keys, .. } => {
                for k in keys {
                    out.insert(k.to_string());
                }
            }
            Self::Branch { children, .. } => {
                for child in children {
                    child.collect_keys(out);
                }
            }
        }
    }

    fn collect_arcs(&self, out: &mut Vec<Arc<str>>) {
        match self {
            Self::Single { key, .. } => out.push(Arc::clone(key)),
            Self::Collision { keys, .. } => {
                for k in keys {
                    out.push(Arc::clone(k));
                }
            }
            Self::Branch { children, .. } => {
                for child in children {
                    child.collect_arcs(out);
                }
            }
        }
    }

    fn visit_keys<'a>(&'a self, f: &mut impl FnMut(&'a str)) {
        match self {
            Self::Single { key, .. } => f(key),
            Self::Collision { keys, .. } => {
                for k in keys {
                    f(k);
                }
            }
            Self::Branch { children, .. } => {
                for child in children {
                    child.visit_keys(f);
                }
            }
        }
    }

    fn insert(slot: &mut Option<Arc<Self>>, key: KeyArg<'_>, kh: u64, depth: usize) -> bool {
        let Some(existing_arc) = slot else {
            *slot = Some(Arc::new(Self::Single {
                key_hash: kh,
                key: key.into_arc(),
            }));
            return true;
        };

        let existing_mut = Arc::make_mut(existing_arc);
        match existing_mut {
            Self::Single {
                key_hash,
                key: existing_key,
            } => {
                if *key_hash == kh && &**existing_key == key.as_str() {
                    return false;
                }
                if *key_hash == kh || depth >= 16 {
                    let old_key = Arc::clone(existing_key);
                    *existing_mut = Self::Collision {
                        key_hash: *key_hash,
                        keys: vec![old_key, key.into_arc()],
                    };
                    return true;
                }
                let old_kh = *key_hash;
                let old_node = Arc::new(Self::Single {
                    key_hash: old_kh,
                    key: Arc::clone(existing_key),
                });
                let old_nibble = nibble_at_u64(old_kh, depth);
                let new_nibble = nibble_at_u64(kh, depth);
                if old_nibble == new_nibble {
                    let mut child_slot = Some(old_node);
                    Self::insert(&mut child_slot, key, kh, depth + 1);
                    let child = child_slot.expect("non-empty child");
                    let len = child.len() as u32;
                    *existing_mut = Self::Branch {
                        bitmap: 1u16 << old_nibble,
                        len,
                        children: vec![child].into_boxed_slice(),
                    };
                } else {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                    });
                    let bitmap = (1u16 << old_nibble) | (1u16 << new_nibble);
                    let children = if old_nibble < new_nibble {
                        vec![old_node, new_node].into_boxed_slice()
                    } else {
                        vec![new_node, old_node].into_boxed_slice()
                    };
                    *existing_mut = Self::Branch {
                        bitmap,
                        len: 2,
                        children,
                    };
                }
                true
            }
            Self::Collision { key_hash, keys } => {
                if *key_hash == kh || depth >= 16 {
                    if keys.iter().any(|k| &**k == key.as_str()) {
                        return false;
                    }
                    keys.push(key.into_arc());
                    return true;
                }
                let old_kh = *key_hash;
                let old_keys = std::mem::take(keys);
                let old_len = old_keys.len();
                let old_node = Arc::new(Self::Collision {
                    key_hash: old_kh,
                    keys: old_keys,
                });
                let old_nibble = nibble_at_u64(old_kh, depth);
                let new_nibble = nibble_at_u64(kh, depth);
                if old_nibble == new_nibble {
                    let mut child_slot = Some(old_node);
                    Self::insert(&mut child_slot, key, kh, depth + 1);
                    let child = child_slot.expect("non-empty child");
                    let len = child.len() as u32;
                    *existing_mut = Self::Branch {
                        bitmap: 1u16 << old_nibble,
                        len,
                        children: vec![child].into_boxed_slice(),
                    };
                } else {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                    });
                    let bitmap = (1u16 << old_nibble) | (1u16 << new_nibble);
                    let children = if old_nibble < new_nibble {
                        vec![old_node, new_node].into_boxed_slice()
                    } else {
                        vec![new_node, old_node].into_boxed_slice()
                    };
                    *existing_mut = Self::Branch {
                        bitmap,
                        len: (old_len + 1) as u32,
                        children,
                    };
                }
                true
            }
            Self::Branch {
                bitmap,
                len,
                children,
            } => {
                let nibble = nibble_at_u64(kh, depth);
                let bit = 1u16 << nibble;
                let pos = bitmap_slot(*bitmap, nibble);
                if (*bitmap & bit) != 0 {
                    let mut child_slot = Some(Arc::clone(&children[pos]));
                    let inserted = Self::insert(&mut child_slot, key, kh, depth + 1);
                    if inserted {
                        children[pos] = child_slot.expect("non-empty child after insert");
                        *len += 1;
                    }
                    inserted
                } else {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                    });
                    let mut next = Vec::with_capacity(children.len() + 1);
                    next.extend(children[..pos].iter().cloned());
                    next.push(new_node);
                    next.extend(children[pos..].iter().cloned());
                    *children = next.into_boxed_slice();
                    *bitmap |= bit;
                    *len += 1;
                    true
                }
            }
        }
    }

    fn remove(slot: &mut Option<Arc<Self>>, key: &str, kh: u64, depth: usize) -> bool {
        let Some(existing_arc) = slot else {
            return false;
        };
        let existing_mut = Arc::make_mut(existing_arc);
        match existing_mut {
            Self::Single {
                key_hash,
                key: existing_key,
            } => {
                if *key_hash == kh && &**existing_key == key {
                    *slot = None;
                    true
                } else {
                    false
                }
            }
            Self::Collision { key_hash, keys } => {
                if *key_hash != kh {
                    return false;
                }
                let Some(pos) = keys.iter().position(|k| &**k == key) else {
                    return false;
                };
                keys.remove(pos);
                if keys.is_empty() {
                    *slot = None;
                } else if keys.len() == 1 {
                    let remaining = keys.pop().expect("single remaining key");
                    *existing_mut = Self::Single {
                        key_hash: *key_hash,
                        key: remaining,
                    };
                }
                true
            }
            Self::Branch {
                bitmap,
                len,
                children,
            } => {
                let nibble = nibble_at_u64(kh, depth);
                let bit = 1u16 << nibble;
                if (*bitmap & bit) == 0 {
                    return false;
                }
                let pos = bitmap_slot(*bitmap, nibble);
                let mut child_slot = Some(Arc::clone(&children[pos]));
                let removed = Self::remove(&mut child_slot, key, kh, depth + 1);
                if !removed {
                    return false;
                }
                *len -= 1;
                if let Some(updated_child) = child_slot {
                    children[pos] = updated_child;
                } else if children.len() == 1 {
                    *slot = None;
                    return true;
                } else {
                    let mut next = Vec::with_capacity(children.len() - 1);
                    next.extend(children[..pos].iter().cloned());
                    next.extend(children[pos + 1..].iter().cloned());
                    *children = next.into_boxed_slice();
                    *bitmap &= !bit;
                    if children.len() == 1
                        && matches!(children[0].as_ref(), Self::Single { .. } | Self::Collision { .. })
                    {
                        let only = Arc::clone(&children[0]);
                        *slot = Some(only);
                    }
                }
                true
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
enum PersistentSetInner {
    #[default]
    Empty,
    One(Arc<str>),
    Small(Arc<[Arc<str>]>),
    Large(Arc<SetTrieNode>),
}

/// Compact persistent string set with `O(1)` structural-sharing `Clone` and shared `Arc<str>` keys.
///
/// Single-element sets incur zero extra heap allocation, small sets (`<= 32`) use a single sorted
/// contiguous `Arc<[Arc<str>]>` slice, and larger sets promote to a bitmap-indexed HAMT.
#[derive(Debug, Clone, Default)]
pub(crate) struct PersistentSet {
    inner: PersistentSetInner,
}

impl PersistentSet {
    pub(crate) const fn new() -> Self {
        Self {
            inner: PersistentSetInner::Empty,
        }
    }

    pub(crate) const fn one(key: Arc<str>) -> Self {
        Self {
            inner: PersistentSetInner::One(key),
        }
    }

    pub(crate) fn from_sorted_unique(mut keys: Vec<Arc<str>>) -> Self {
        match keys.len() {
            0 => Self::new(),
            1 => Self::one(keys.pop().expect("single key")),
            n if n <= SMALL_SET_MAX => Self {
                inner: PersistentSetInner::Small(Arc::from(keys)),
            },
            _ => {
                let mut root = None;
                for key in keys {
                    let kh = hash_key_fast(&key);
                    SetTrieNode::insert(&mut root, KeyArg::Shared(key), kh, 0);
                }
                Self {
                    inner: root.map_or(PersistentSetInner::Empty, PersistentSetInner::Large),
                }
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        match &self.inner {
            PersistentSetInner::Empty => 0,
            PersistentSetInner::One(_) => 1,
            PersistentSetInner::Small(s) => s.len(),
            PersistentSetInner::Large(root) => root.len(),
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        matches!(self.inner, PersistentSetInner::Empty)
    }

    pub(crate) fn insert_arc(&mut self, key: Arc<str>) -> bool {
        self.insert_arg(KeyArg::Shared(key))
    }

    pub(crate) fn insert(&mut self, key: &str) -> bool {
        self.insert_arg(KeyArg::Borrowed(key))
    }

    fn insert_arg(&mut self, key: KeyArg<'_>) -> bool {
        match &mut self.inner {
            PersistentSetInner::Empty => {
                self.inner = PersistentSetInner::One(key.into_arc());
                true
            }
            PersistentSetInner::One(existing) => {
                if &**existing == key.as_str() {
                    return false;
                }
                let a = Arc::clone(existing);
                let b = key.into_arc();
                let pair = if *a < *b { [a, b] } else { [b, a] };
                self.inner = PersistentSetInner::Small(Arc::from(pair));
                true
            }
            PersistentSetInner::Small(slice) => {
                let s = key.as_str();
                match slice.binary_search_by(|item| item.as_ref().cmp(s)) {
                    Ok(_) => false,
                    Err(pos) => {
                        if slice.len() < SMALL_SET_MAX {
                            let mut next = Vec::with_capacity(slice.len() + 1);
                            next.extend(slice[..pos].iter().cloned());
                            next.push(key.into_arc());
                            next.extend(slice[pos..].iter().cloned());
                            self.inner = PersistentSetInner::Small(Arc::from(next));
                        } else {
                            let mut root = None;
                            for existing in slice.iter() {
                                let kh = hash_key_fast(existing);
                                SetTrieNode::insert(
                                    &mut root,
                                    KeyArg::Shared(Arc::clone(existing)),
                                    kh,
                                    0,
                                );
                            }
                            let kh = hash_key_fast(key.as_str());
                            SetTrieNode::insert(&mut root, key, kh, 0);
                            self.inner = PersistentSetInner::Large(root.expect("non-empty root"));
                        }
                        true
                    }
                }
            }
            PersistentSetInner::Large(root) => {
                let kh = hash_key_fast(key.as_str());
                let mut slot = Some(Arc::clone(root));
                let inserted = SetTrieNode::insert(&mut slot, key, kh, 0);
                if inserted {
                    *root = slot.expect("non-empty root after insert");
                }
                inserted
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &str) -> bool {
        match &mut self.inner {
            PersistentSetInner::Empty => false,
            PersistentSetInner::One(existing) => {
                if &**existing == key {
                    self.inner = PersistentSetInner::Empty;
                    true
                } else {
                    false
                }
            }
            PersistentSetInner::Small(slice) => {
                let Ok(pos) = slice.binary_search_by(|item| item.as_ref().cmp(key)) else {
                    return false;
                };
                if slice.len() == 2 {
                    self.inner = PersistentSetInner::One(Arc::clone(&slice[1 - pos]));
                } else {
                    let mut next = Vec::with_capacity(slice.len() - 1);
                    next.extend(slice[..pos].iter().cloned());
                    next.extend(slice[pos + 1..].iter().cloned());
                    self.inner = PersistentSetInner::Small(Arc::from(next));
                }
                true
            }
            PersistentSetInner::Large(root) => {
                let kh = hash_key_fast(key);
                let mut slot = Some(Arc::clone(root));
                let removed = SetTrieNode::remove(&mut slot, key, kh, 0);
                if !removed {
                    return false;
                }
                match slot {
                    None => self.inner = PersistentSetInner::Empty,
                    Some(next_root) if next_root.len() <= SMALL_SET_DEMOTE => {
                        let mut arcs = Vec::with_capacity(next_root.len());
                        next_root.collect_arcs(&mut arcs);
                        arcs.sort_unstable();
                        self.inner = Self::from_sorted_unique(arcs).inner;
                    }
                    Some(next_root) => {
                        *root = next_root;
                    }
                }
                true
            }
        }
    }

    pub(crate) fn keys_sorted(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        match &self.inner {
            PersistentSetInner::Empty => {}
            PersistentSetInner::One(k) => {
                out.insert(k.to_string());
            }
            PersistentSetInner::Small(slice) => {
                for k in slice.iter() {
                    out.insert(k.to_string());
                }
            }
            PersistentSetInner::Large(root) => {
                root.collect_keys(&mut out);
            }
        }
        out
    }

    pub(crate) fn visit_keys<'a>(&'a self, mut f: impl FnMut(&'a str)) {
        match &self.inner {
            PersistentSetInner::Empty => {}
            PersistentSetInner::One(k) => f(k),
            PersistentSetInner::Small(slice) => {
                for k in slice.iter() {
                    f(k);
                }
            }
            PersistentSetInner::Large(root) => {
                root.visit_keys(&mut f);
            }
        }
    }

    pub(crate) fn visit_keys_sorted<'a>(&'a self, mut f: impl FnMut(&'a str)) {
        match &self.inner {
            PersistentSetInner::Empty => {}
            PersistentSetInner::One(k) => f(k),
            PersistentSetInner::Small(slice) => {
                for k in slice.iter() {
                    f(k);
                }
            }
            PersistentSetInner::Large(root) => {
                let mut refs: Vec<&'a str> = Vec::with_capacity(root.len());
                root.visit_keys(&mut |k| refs.push(k));
                refs.sort_unstable();
                for k in refs {
                    f(k);
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum FastTrieNode<V> {
    Single {
        key_hash: u64,
        key: Arc<str>,
        value: V,
    },
    Collision {
        key_hash: u64,
        entries: Vec<(Arc<str>, V)>,
    },
    Branch {
        bitmap: u16,
        len: u32,
        children: Box<[Arc<Self>]>,
    },
}

impl<V> FastTrieNode<V> {
    const fn len(&self) -> usize {
        match self {
            Self::Single { .. } => 1,
            Self::Collision { entries, .. } => entries.len(),
            Self::Branch { len, .. } => *len as usize,
        }
    }

    fn get(&self, key: &str, kh: u64, depth: usize) -> Option<&V> {
        match self {
            Self::Single {
                key_hash,
                key: existing,
                value,
            } => (*key_hash == kh && &**existing == key).then_some(value),
            Self::Collision { key_hash, entries } => {
                if *key_hash != kh {
                    return None;
                }
                entries.iter().find(|(k, _)| &**k == key).map(|(_, v)| v)
            }
            Self::Branch {
                bitmap, children, ..
            } => {
                let nibble = nibble_at_u64(kh, depth);
                let bit = 1u16 << nibble;
                if (*bitmap & bit) == 0 {
                    return None;
                }
                let slot = bitmap_slot(*bitmap, nibble);
                children[slot].get(key, kh, depth + 1)
            }
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Single { key, .. } => {
                out.insert(key.to_string());
            }
            Self::Collision { entries, .. } => {
                for (k, _) in entries {
                    out.insert(k.to_string());
                }
            }
            Self::Branch { children, .. } => {
                for child in children {
                    child.collect_keys(out);
                }
            }
        }
    }

    fn visit_keys<'a>(&'a self, f: &mut impl FnMut(&'a str)) {
        match self {
            Self::Single { key, .. } => f(key),
            Self::Collision { entries, .. } => {
                for (k, _) in entries {
                    f(k);
                }
            }
            Self::Branch { children, .. } => {
                for child in children {
                    child.visit_keys(f);
                }
            }
        }
    }
}

pub(crate) enum EntryAction<V> {
    Keep,
    Remove,
    Insert(V),
}

impl<V: Clone> FastTrieNode<V> {
    fn update_in_place(
        slot: &mut Option<Arc<Self>>,
        key: KeyArg<'_>,
        kh: u64,
        depth: usize,
        update_fn: &mut dyn FnMut(Option<&mut V>) -> EntryAction<V>,
    ) {
        let Some(existing_arc) = slot else {
            if let EntryAction::Insert(v) = update_fn(None) {
                *slot = Some(Arc::new(Self::Single {
                    key_hash: kh,
                    key: key.into_arc(),
                    value: v,
                }));
            }
            return;
        };

        let existing_mut = Arc::make_mut(existing_arc);
        match existing_mut {
            Self::Single {
                key_hash,
                key: existing_key,
                value,
            } => {
                if *key_hash == kh && &**existing_key == key.as_str() {
                    match update_fn(Some(value)) {
                        EntryAction::Keep => {}
                        EntryAction::Remove => {
                            *slot = None;
                        }
                        EntryAction::Insert(v) => {
                            *value = v;
                        }
                    }
                    return;
                }
                let EntryAction::Insert(new_v) = update_fn(None) else {
                    return;
                };
                if *key_hash == kh || depth >= 16 {
                    let old_key = Arc::clone(existing_key);
                    let old_val = value.clone();
                    *existing_mut = Self::Collision {
                        key_hash: *key_hash,
                        entries: vec![(old_key, old_val), (key.into_arc(), new_v)],
                    };
                    return;
                }
                let old_kh = *key_hash;
                let old_node = Arc::new(Self::Single {
                    key_hash: old_kh,
                    key: Arc::clone(existing_key),
                    value: value.clone(),
                });
                let old_nibble = nibble_at_u64(old_kh, depth);
                let new_nibble = nibble_at_u64(kh, depth);
                if old_nibble == new_nibble {
                    let mut child_slot = Some(old_node);
                    let mut inserted = Some(new_v);
                    Self::update_in_place(&mut child_slot, key, kh, depth + 1, &mut |_| {
                        inserted
                            .take()
                            .map_or(EntryAction::Keep, EntryAction::Insert)
                    });
                    let child = child_slot.expect("non-empty child");
                    let len = child.len() as u32;
                    *existing_mut = Self::Branch {
                        bitmap: 1u16 << old_nibble,
                        len,
                        children: vec![child].into_boxed_slice(),
                    };
                } else {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                        value: new_v,
                    });
                    let bitmap = (1u16 << old_nibble) | (1u16 << new_nibble);
                    let children = if old_nibble < new_nibble {
                        vec![old_node, new_node].into_boxed_slice()
                    } else {
                        vec![new_node, old_node].into_boxed_slice()
                    };
                    *existing_mut = Self::Branch {
                        bitmap,
                        len: 2,
                        children,
                    };
                }
            }
            Self::Collision { key_hash, entries } => {
                if *key_hash == kh || depth >= 16 {
                    if let Some(pos) = entries.iter().position(|(k, _)| &**k == key.as_str()) {
                        match update_fn(Some(&mut entries[pos].1)) {
                            EntryAction::Keep => {}
                            EntryAction::Insert(v) => {
                                entries[pos].1 = v;
                            }
                            EntryAction::Remove => {
                                entries.remove(pos);
                                if entries.is_empty() {
                                    *slot = None;
                                } else if entries.len() == 1 {
                                    let (k, v) = entries.pop().expect("single remaining entry");
                                    *existing_mut = Self::Single {
                                        key_hash: *key_hash,
                                        key: k,
                                        value: v,
                                    };
                                }
                            }
                        }
                    } else if let EntryAction::Insert(new_v) = update_fn(None) {
                        entries.push((key.into_arc(), new_v));
                    }
                    return;
                }
                let EntryAction::Insert(new_v) = update_fn(None) else {
                    return;
                };
                let old_kh = *key_hash;
                let old_entries = std::mem::take(entries);
                let old_len = old_entries.len();
                let old_node = Arc::new(Self::Collision {
                    key_hash: old_kh,
                    entries: old_entries,
                });
                let old_nibble = nibble_at_u64(old_kh, depth);
                let new_nibble = nibble_at_u64(kh, depth);
                if old_nibble == new_nibble {
                    let mut child_slot = Some(old_node);
                    let mut inserted = Some(new_v);
                    Self::update_in_place(&mut child_slot, key, kh, depth + 1, &mut |_| {
                        inserted
                            .take()
                            .map_or(EntryAction::Keep, EntryAction::Insert)
                    });
                    let child = child_slot.expect("non-empty child");
                    let len = child.len() as u32;
                    *existing_mut = Self::Branch {
                        bitmap: 1u16 << old_nibble,
                        len,
                        children: vec![child].into_boxed_slice(),
                    };
                } else {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                        value: new_v,
                    });
                    let bitmap = (1u16 << old_nibble) | (1u16 << new_nibble);
                    let children = if old_nibble < new_nibble {
                        vec![old_node, new_node].into_boxed_slice()
                    } else {
                        vec![new_node, old_node].into_boxed_slice()
                    };
                    *existing_mut = Self::Branch {
                        bitmap,
                        len: (old_len + 1) as u32,
                        children,
                    };
                }
            }
            Self::Branch {
                bitmap,
                len,
                children,
            } => {
                let nibble = nibble_at_u64(kh, depth);
                let bit = 1u16 << nibble;
                let pos = bitmap_slot(*bitmap, nibble);
                if (*bitmap & bit) != 0 {
                    let prev_len = children[pos].len();
                    let mut child_slot = Some(Arc::clone(&children[pos]));
                    Self::update_in_place(&mut child_slot, key, kh, depth + 1, update_fn);
                    let next_len = child_slot.as_ref().map_or(0, |c| c.len());
                    *len = (*len as usize - prev_len + next_len) as u32;
                    if let Some(updated) = child_slot {
                        children[pos] = updated;
                    } else if children.len() == 1 {
                        *slot = None;
                    } else {
                        let mut next = Vec::with_capacity(children.len() - 1);
                        next.extend(children[..pos].iter().cloned());
                        next.extend(children[pos + 1..].iter().cloned());
                        *children = next.into_boxed_slice();
                        *bitmap &= !bit;
                        if children.len() == 1
                            && matches!(
                                children[0].as_ref(),
                                Self::Single { .. } | Self::Collision { .. }
                            )
                        {
                            let only = Arc::clone(&children[0]);
                            *slot = Some(only);
                        }
                    }
                } else if let EntryAction::Insert(new_v) = update_fn(None) {
                    let new_node = Arc::new(Self::Single {
                        key_hash: kh,
                        key: key.into_arc(),
                        value: new_v,
                    });
                    let mut next = Vec::with_capacity(children.len() + 1);
                    next.extend(children[..pos].iter().cloned());
                    next.push(new_node);
                    next.extend(children[pos..].iter().cloned());
                    *children = next.into_boxed_slice();
                    *bitmap |= bit;
                    *len += 1;
                }
            }
        }
    }
}

/// Internal bitmap-indexed persistent HAMT storing `V` inline without an extra `Arc<V>` hop.
pub(crate) struct FastMap<V> {
    root: Option<Arc<FastTrieNode<V>>>,
}

impl<V> Clone for FastMap<V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
        }
    }
}

impl<V> Default for FastMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> fmt::Debug for FastMap<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FastMap").field("len", &self.len()).finish()
    }
}

impl<V> FastMap<V> {
    pub(crate) const fn new() -> Self {
        Self { root: None }
    }

    pub(crate) fn len(&self) -> usize {
        self.root.as_ref().map_or(0, |r| r.len())
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    pub(crate) fn get(&self, key: &str) -> Option<&V> {
        let kh = hash_key_fast(key);
        self.root.as_ref().and_then(|r| r.get(key, kh, 0))
    }

    pub(crate) fn keys_sorted(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(ref r) = self.root {
            r.collect_keys(&mut out);
        }
        out
    }

    pub(crate) fn visit_keys<'a>(&'a self, mut f: impl FnMut(&'a str)) {
        if let Some(ref r) = self.root {
            r.visit_keys(&mut f);
        }
    }

    pub(crate) fn same_root(&self, other: &Self) -> bool {
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl<V: Clone> FastMap<V> {
    pub(crate) fn insert_arc(&mut self, key: Arc<str>, value: V) {
        let kh = hash_key_fast(&key);
        let mut val_slot = Some(value);
        FastTrieNode::update_in_place(&mut self.root, KeyArg::Shared(key), kh, 0, &mut |_| {
            val_slot
                .take()
                .map_or(EntryAction::Keep, EntryAction::Insert)
        });
    }

    pub(crate) fn update_entry(
        &mut self,
        key: &str,
        mut update_fn: impl FnMut(Option<&mut V>) -> EntryAction<V>,
    ) {
        let kh = hash_key_fast(key);
        FastTrieNode::update_in_place(&mut self.root, KeyArg::Borrowed(key), kh, 0, &mut update_fn);
    }

    pub(crate) fn from_prehashed_buckets(buckets: [Vec<(u64, Arc<str>, V)>; 16]) -> Self
    where
        V: Send + Sync,
    {
        let total: usize = buckets.iter().map(Vec::len).sum();
        if total == 0 {
            return Self::new();
        }
        let build_bucket = |entries: Vec<(u64, Arc<str>, V)>| -> Option<Arc<FastTrieNode<V>>> {
            if entries.is_empty() {
                return None;
            }
            let mut slot = None;
            for (kh, key, value) in entries {
                let mut val_slot = Some(value);
                FastTrieNode::update_in_place(
                    &mut slot,
                    KeyArg::Shared(key),
                    kh,
                    1,
                    &mut |_| {
                        val_slot
                            .take()
                            .map_or(EntryAction::Keep, EntryAction::Insert)
                    },
                );
            }
            slot
        };

        let mut built: [Option<Arc<FastTrieNode<V>>>; 16] = if total < 512 {
            buckets.map(build_bucket)
        } else {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(16);
            if workers <= 1 {
                buckets.map(build_bucket)
            } else {
                type BucketSlot<T> = Mutex<Option<Vec<(u64, Arc<str>, T)>>>;
                let slots: [BucketSlot<V>; 16] = buckets.map(|v| Mutex::new(Some(v)));
                let results: [Mutex<Option<Arc<FastTrieNode<V>>>>; 16] =
                    std::array::from_fn(|_| Mutex::new(None));
                let next_idx = AtomicUsize::new(0);
                thread::scope(|scope| {
                    let slots_ref = &slots;
                    let results_ref = &results;
                    let next_ref = &next_idx;
                    for _ in 0..workers {
                        scope.spawn(move || loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= 16 {
                                break;
                            }
                            let entries = slots_ref[idx]
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(entries) = entries {
                                let node = build_bucket(entries);
                                *results_ref[idx]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = node;
                            }
                        });
                    }
                });
                results.map(|m| m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
            }
        };

        let mut bitmap = 0u16;
        let mut children = Vec::with_capacity(16);
        let mut total_len = 0u32;
        for (nibble, slot) in built.iter_mut().enumerate() {
            if let Some(child) = slot.take() {
                bitmap |= 1u16 << nibble;
                total_len += child.len() as u32;
                children.push(child);
            }
        }
        if children.is_empty() {
            return Self::new();
        }
        if children.len() == 1
            && matches!(
                children[0].as_ref(),
                FastTrieNode::Single { .. } | FastTrieNode::Collision { .. }
            )
        {
            return Self {
                root: Some(children.pop().expect("single child")),
            };
        }
        Self {
            root: Some(Arc::new(FastTrieNode::Branch {
                bitmap,
                len: total_len,
                children: children.into_boxed_slice(),
            })),
        }
    }
}

/// Fast non-hashed persistent `Arc`-shared map for derived secondary indexes
/// (`by_module`, `by_name`, `reverse_edges`).
///
/// Cloning is `O(1)` via structural sharing, updates use `Arc::make_mut` in-place mutation
/// when uniquely owned, and zero cryptographic hashing is spent on derived index buckets.
pub struct PersistentMap<V> {
    inner: FastMap<Arc<V>>,
}

impl<V> Clone for PersistentMap<V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<V> Default for PersistentMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> fmt::Debug for PersistentMap<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistentMap")
            .field("len", &self.len())
            .finish()
    }
}

impl<V> PersistentMap<V> {
    /// Create an empty `PersistentMap`.
    pub const fn new() -> Self {
        Self {
            inner: FastMap::new(),
        }
    }

    /// Number of stored keys in `O(1)`.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if empty.
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Lookup a value by key in `O(log_16 N)`.
    pub fn get(&self, key: &str) -> Option<&V> {
        self.inner.get(key).map(Arc::as_ref)
    }

    /// Collect all keys in sorted order.
    pub fn keys_sorted(&self) -> BTreeSet<String> {
        self.inner.keys_sorted()
    }

    /// Visit every stored key without allocating a temporary collection.
    pub fn visit_keys<'a>(&'a self, f: impl FnMut(&'a str)) {
        self.inner.visit_keys(f);
    }

    /// Returns `true` when both maps share the same root node (or are both empty) in `O(1)`.
    pub fn same_root(&self, other: &Self) -> bool {
        self.inner.same_root(&other.inner)
    }
}

impl PersistentMap<()> {
    /// Insert a key into a persistent set in `O(log_16 N)` with structural sharing.
    pub fn insert_key(&mut self, key: &str) {
        self.mutate_entry(key, |slot| {
            if slot.is_none() {
                *slot = Some(Arc::new(()));
            }
        });
    }

    /// Remove a key from a persistent set in `O(log_16 N)` with structural sharing.
    pub fn remove_key(&mut self, key: &str) {
        self.mutate_entry(key, |slot| {
            *slot = None;
        });
    }
}

impl<V: Clone> PersistentMap<V> {
    /// Mutate or insert the entry at `key` in place when uniquely owned, or copy-on-write when shared.
    pub fn mutate_entry<F>(&mut self, key: &str, mut f: F)
    where
        F: FnMut(&mut Option<Arc<V>>),
    {
        self.inner.update_entry(key, |slot| {
            if let Some(existing) = slot {
                let mut opt = Some(Arc::clone(existing));
                f(&mut opt);
                if let Some(next_v) = opt {
                    *existing = next_v;
                    EntryAction::Keep
                } else {
                    EntryAction::Remove
                }
            } else {
                let mut opt = None;
                f(&mut opt);
                opt.map_or(EntryAction::Keep, EntryAction::Insert)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BytesVal(Vec<u8>);

    impl MerkleValue for BytesVal {
        fn merkle_digest(&self) -> [u8; 64] {
            let mut h = Sha512::new();
            h.update(b"test-val-v1:");
            h.update(&self.0);
            h.finalize().into()
        }
    }

    #[test]
    fn merkle_root_uses_versioned_sha512_cnsa20_digests() {
        let mut map = MerkleNodeMap::new();
        assert_eq!(map.merkle_root_bytes(), [0u8; 64]);
        assert_eq!(map.merkle_root_hex().len(), 128);

        let val = BytesVal(b"alpha".to_vec());
        let expected_key_hash: [u8; 64] = {
            let mut h = Sha512::new();
            h.update(b"ket-key-v2:");
            h.update(b"k1");
            h.finalize().into()
        };
        let expected_leaf_hash: [u8; 64] = {
            let mut h = Sha512::new();
            h.update(b"ket-merkle-leaf-v2:");
            h.update(expected_key_hash);
            h.update((2u64).to_be_bytes());
            h.update(b"k1");
            h.update(val.merkle_digest());
            h.finalize().into()
        };

        map.insert("k1".to_string(), val);
        assert_eq!(map.merkle_root_bytes(), expected_leaf_hash);
        assert_eq!(map.merkle_root_hex(), hex::encode(expected_leaf_hash));
        assert_eq!(map.merkle_root_hex().len(), MERKLE_DIGEST_LEN * 2);

        map.insert("k2".to_string(), BytesVal(b"beta".to_vec()));
        assert_eq!(map.merkle_root_hex().len(), 128);
        assert_ne!(map.merkle_root_bytes(), expected_leaf_hash);
    }

    #[test]
    fn persistent_map_uses_keyed_per_process_hash_not_unkeyed_fnv() {
        let fnv1a_empty: u64 = 0xcbf2_9ce4_8422_2325;
        let mut fnv_hello = fnv1a_empty;
        for b in b"hello" {
            fnv_hello ^= u64::from(*b);
            fnv_hello = fnv_hello.wrapping_mul(0x0100_0000_01b3);
        }
        let h1 = hash_key_fast("hello");
        let h2 = hash_key_fast("hello");
        assert_eq!(h1, h2);
        assert_ne!(h1, fnv_hello);

        let mut map = PersistentMap::<u32>::new();
        for i in 0..128u32 {
            let k = format!("key_{i}");
            map.mutate_entry(&k, |slot| {
                *slot = Some(Arc::new(i));
            });
        }
        assert_eq!(map.len(), 128);
        for i in 0..128u32 {
            assert_eq!(map.get(&format!("key_{i}")), Some(&i));
        }
    }

    #[test]
    fn persistent_set_transitions_and_preserves_cow_snapshots() {
        let mut set = PersistentSet::new();
        let mut expected = BTreeSet::new();
        assert!(set.is_empty());

        assert!(set.insert("item_000"));
        assert!(!set.insert("item_000"));
        expected.insert("item_000".to_string());
        let snap_one = set.clone();
        assert_eq!(set.len(), 1);
        assert_eq!(set.keys_sorted(), expected);

        for i in 1..=SMALL_SET_MAX {
            let k = format!("item_{i:03}");
            assert!(set.insert(&k));
            expected.insert(k);
        }
        let snap_small = set.clone();
        assert_eq!(set.len(), SMALL_SET_MAX + 1);
        assert_eq!(set.keys_sorted(), expected);

        for i in (SMALL_SET_MAX + 1)..120 {
            let k = format!("item_{i:03}");
            assert!(set.insert_arc(Arc::from(k.as_str())));
            expected.insert(k);
        }
        let snap_large = set.clone();
        assert_eq!(set.len(), 120);
        assert_eq!(set.keys_sorted(), expected);

        let mut visited = Vec::new();
        set.visit_keys_sorted(|k| visited.push(k.to_string()));
        assert_eq!(visited, expected.iter().cloned().collect::<Vec<_>>());

        for i in 10..120 {
            let k = format!("item_{i:03}");
            assert!(set.remove(&k));
            assert!(!set.remove(&k));
            expected.remove(&k);
        }
        assert_eq!(set.len(), 10);
        assert_eq!(set.keys_sorted(), expected);

        for i in 1..10 {
            let k = format!("item_{i:03}");
            assert!(set.remove(&k));
            expected.remove(&k);
        }
        assert_eq!(set.len(), 1);
        assert_eq!(set.keys_sorted(), expected);

        assert!(set.remove("item_000"));
        assert!(set.is_empty());
        assert!(set.keys_sorted().is_empty());

        assert_eq!(snap_one.len(), 1);
        assert_eq!(snap_one.keys_sorted(), BTreeSet::from(["item_000".to_string()]));
        assert_eq!(snap_small.len(), SMALL_SET_MAX + 1);
        assert_eq!(snap_large.len(), 120);
    }

    #[test]
    fn fast_map_bitmap_hamt_preserves_cow_snapshots_and_collapses_branches() {
        let mut map: FastMap<PersistentSet> = FastMap::new();
        let mut ref_map: std::collections::BTreeMap<String, BTreeSet<String>> =
            std::collections::BTreeMap::new();

        for i in 0..256usize {
            let k = format!("mod_{i:03}");
            let mut s = PersistentSet::new();
            let mut rs = BTreeSet::new();
            for j in 0..3 {
                let v = format!("node_{i:03}_{j}");
                s.insert(&v);
                rs.insert(v);
            }
            map.insert_arc(Arc::from(k.as_str()), s);
            ref_map.insert(k, rs);
        }
        let snap = map.clone();
        let snap_ref = ref_map.clone();

        for i in 0..200usize {
            let k = format!("mod_{i:03}");
            map.update_entry(&k, |_| EntryAction::Remove);
            ref_map.remove(&k);
        }
        for i in 200..220usize {
            let k = format!("mod_{i:03}");
            let added = format!("node_{i:03}_extra");
            map.update_entry(&k, |slot| match slot {
                Some(set) => {
                    set.insert(&added);
                    EntryAction::Keep
                }
                None => EntryAction::Keep,
            });
            ref_map.get_mut(&k).unwrap().insert(added);
        }

        assert_eq!(map.len(), ref_map.len());
        assert_eq!(map.keys_sorted(), ref_map.keys().cloned().collect());
        for (k, expected_set) in &ref_map {
            assert_eq!(map.get(k).unwrap().keys_sorted(), *expected_set);
        }

        assert_eq!(snap.len(), snap_ref.len());
        for (k, expected_set) in &snap_ref {
            assert_eq!(snap.get(k).unwrap().keys_sorted(), *expected_set);
        }
    }

    #[test]
    fn prehashed_byte_shards_match_incremental_merkle_root_across_shapes() {
        let build_entry = |k: &str, payload: &[u8]| -> PrehashedMerkleEntry<BytesVal> {
            let val = Arc::new(BytesVal(payload.to_vec()));
            let key_hash = hash_key_merkle_with(k, default_sha512);
            let value_digest = val.merkle_digest();
            let leaf_hash =
                compute_single_leaf_hash_with(&key_hash, k, &value_digest, default_sha512);
            PrehashedMerkleEntry {
                key_hash,
                key: Arc::from(k),
                value: val,
                leaf_hash,
            }
        };

        let empty_shards: Vec<Vec<Vec<PrehashedMerkleEntry<BytesVal>>>> = Vec::new();
        let empty = MerkleNodeMap::from_prehashed_byte_shards(empty_shards, default_sha512);
        assert!(empty.is_empty());
        assert_eq!(empty.merkle_root_bytes(), [0u8; 64]);

        let mut single_worker: Vec<Vec<PrehashedMerkleEntry<BytesVal>>> =
            (0..256).map(|_| Vec::new()).collect();
        let single_entry = build_entry("only_key", b"only_val");
        single_worker[single_entry.key_hash[0] as usize].push(single_entry);
        let single_fast =
            MerkleNodeMap::from_prehashed_byte_shards(vec![single_worker], default_sha512);
        let single_ref = MerkleNodeMap::from_entries([(
            "only_key".to_string(),
            BytesVal(b"only_val".to_vec()),
        )]);
        assert_eq!(single_fast.len(), 1);
        assert_eq!(single_fast.merkle_root_hex(), single_ref.merkle_root_hex());

        let mut ref_entries = Vec::new();
        let mut workers: Vec<Vec<Vec<PrehashedMerkleEntry<BytesVal>>>> = (0..4)
            .map(|_| (0..256).map(|_| Vec::new()).collect())
            .collect();
        for i in 0..5000usize {
            let k = format!("node_{i:05}");
            let payload = format!("body_{i:05}");
            ref_entries.push((k.clone(), BytesVal(payload.as_bytes().to_vec())));
            let entry = build_entry(&k, payload.as_bytes());
            let byte_idx = entry.key_hash[0] as usize;
            workers[i % 4][byte_idx].push(entry);
        }
        let dup = build_entry("node_00042", b"updated_body_00042");
        let dup_byte = dup.key_hash[0] as usize;
        workers[3][dup_byte].push(dup);
        ref_entries.push(("node_00042".to_string(), BytesVal(b"updated_body_00042".to_vec())));

        let fast_map = MerkleNodeMap::from_prehashed_byte_shards(workers, default_sha512);
        let ref_map = MerkleNodeMap::from_entries(ref_entries);
        assert_eq!(fast_map.len(), ref_map.len());
        assert_eq!(fast_map.merkle_root_hex(), ref_map.merkle_root_hex());
        assert_eq!(fast_map.get("node_00042").unwrap().0, b"updated_body_00042");
        assert!(fast_map.diff_keys(&ref_map).is_empty());
    }

    #[test]
    fn fast_map_from_prehashed_buckets_matches_sequential_inserts() {
        let mut seq = FastMap::new();
        let mut buckets: [Vec<(u64, Arc<str>, u32)>; 16] = std::array::from_fn(|_| Vec::new());
        for i in 0..2000u32 {
            let key = format!("sym_{i:04}");
            let kh = hash_key_fast(&key);
            let arc: Arc<str> = Arc::from(key.as_str());
            seq.insert_arc(Arc::clone(&arc), i);
            buckets[nibble_at_u64(kh, 0)].push((kh, arc, i));
        }
        let parallel = FastMap::from_prehashed_buckets(buckets);
        assert_eq!(parallel.len(), seq.len());
        assert_eq!(parallel.keys_sorted(), seq.keys_sorted());
        for i in 0..2000u32 {
            let key = format!("sym_{i:04}");
            assert_eq!(parallel.get(&key), Some(&i));
        }
    }

    #[test]
    fn merkle_inclusion_proof_verifies_members_and_rejects_tampering() {
        let single = MerkleNodeMap::from_entries([(
            "only_node".to_string(),
            BytesVal(b"only_payload".to_vec()),
        )]);
        let single_root = single.merkle_root_hex();
        let single_proof = single.prove_key("only_node").expect("single proof");
        assert!(single_proof.verify("only_node", &BytesVal(b"only_payload".to_vec()), &single_root));
        assert!(!single_proof.verify("only_node", &BytesVal(b"tampered".to_vec()), &single_root));
        assert!(!single_proof.verify("other_node", &BytesVal(b"only_payload".to_vec()), &single_root));
        assert!(single.prove_key("missing_node").is_none());

        let entries: Vec<(String, Vec<u8>)> = (0..250usize)
            .map(|i| (format!("node_{i:04}"), format!("body_{i:04}").into_bytes()))
            .collect();
        let map = MerkleNodeMap::from_entries(
            entries
                .iter()
                .map(|(k, b)| (k.clone(), BytesVal(b.clone()))),
        );
        let root_hex = map.merkle_root_hex();
        for (k, raw) in &entries {
            let v = BytesVal(raw.clone());
            let proof = map.prove_key(k).expect("inclusion proof");
            assert!(proof.verify(k, &v, &root_hex), "proof must verify for {k}");
            let mut tampered = raw.clone();
            tampered.push(b'!');
            assert!(!proof.verify(k, &BytesVal(tampered), &root_hex));
            assert!(!proof.verify("wrong_key", &v, &root_hex));
            assert!(!proof.verify(k, &v, &"0".repeat(128)));
        }
        assert!(map.prove_key("node_9999").is_none());
    }
}
