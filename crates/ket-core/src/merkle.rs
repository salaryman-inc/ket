//! Persistent 16-way content-addressed Merkle trie (`MerkleNodeMap`) and fast non-hashed
//! structural-sharing index trie (`PersistentMap`).
//!
//! Both provide `O(1)` structural-sharing clones and `O(log_16 N)` point updates with in-place
//! `Arc::make_mut` mutation when uniquely owned. `MerkleNodeMap` additionally maintains `O(1)`
//! cryptographic SHA-512 root hashes (CNSA 2.0), `O(k log N)` subtree-skipping diffs, and
//! single-pass bottom-up bulk construction (`from_entries`).

use sha2::{Digest, Sha512};
use std::collections::hash_map::RandomState;
use std::collections::BTreeSet;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::{Arc, OnceLock};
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

fn hash_key_merkle(key: &str) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"ket-key-v2:");
    h.update(key.as_bytes());
    h.finalize().into()
}

fn hash_key_fast(key: &str) -> u64 {
    FAST_KEY_HASHER
        .get_or_init(RandomState::new)
        .hash_one(key)
}

const fn nibble_at_bytes(hash: &[u8; 64], depth: usize) -> usize {
    let byte = hash[depth / 2];
    if depth.is_multiple_of(2) {
        (byte >> 4) as usize
    } else {
        (byte & 0x0f) as usize
    }
}

const fn nibble_at_u64(hash: u64, depth: usize) -> usize {
    ((hash >> (depth * 4)) & 0x0f) as usize
}

fn compute_branch_hash<V>(children: &[Option<TrieNode<V>>; 16]) -> [u8; 64] {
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
    Sha512::digest(&buf[..pos]).into()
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

impl<V: MerkleValue> TrieNode<V> {
    fn insert_in_place(
        slot: &mut Option<Self>,
        key: &str,
        kh: [u8; 64],
        value: Arc<V>,
        depth: usize,
        mode: InsertMode,
    ) {
        let Some(existing) = slot else {
            let mut leaf = LeafNode {
                key_hash: kh,
                key: Arc::from(key),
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
                    leaf.upsert(key, value);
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

/// Persistent structural-sharing Merkle map keyed by `String`.
///
/// Cloning is `O(1)` (a single `Arc` refcount bump), insertions/removals are `O(log_16 N)`,
/// `merkle_root_hex()` is `O(1)`, and `diff_keys()` skips all identical subtrees in `O(1)`.
pub struct MerkleNodeMap<V> {
    root: Option<TrieNode<V>>,
}

impl<V> Clone for MerkleNodeMap<V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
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
            .finish()
    }
}

impl<V: PartialEq> PartialEq for MerkleNodeMap<V> {
    fn eq(&self, other: &Self) -> bool {
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                if a.len() != b.len() || a.content_hash() != b.content_hash() {
                    return false;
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
        Self { root: None }
    }

    pub(crate) fn key_hash(key: &str) -> [u8; 64] {
        hash_key_merkle(key)
    }

    /// Number of stored entries in `O(1)`.
    pub fn len(&self) -> usize {
        self.root.as_ref().map_or(0, TrieNode::len)
    }

    /// Returns `true` if the map contains no entries.
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Returns the 64-byte SHA-512 Merkle root hash in `O(1)`.
    pub fn merkle_root_bytes(&self) -> [u8; 64] {
        self.root
            .as_ref()
            .map_or([0u8; 64], |r| *r.content_hash())
    }

    /// Returns the hex-encoded SHA-512 Merkle root hash in `O(1)`.
    pub fn merkle_root_hex(&self) -> String {
        hex::encode(self.merkle_root_bytes())
    }

    /// Lookup a value by key in `O(log_16 N)`.
    pub fn get(&self, key: &str) -> Option<&V> {
        let kh = hash_key_merkle(key);
        self.get_with_hash(key, &kh)
    }

    pub(crate) fn get_with_hash(&self, key: &str, kh: &[u8; 64]) -> Option<&V> {
        self.root
            .as_ref()
            .and_then(|r| r.get(key, kh, 0))
            .map(Arc::as_ref)
    }

    /// Lookup an `Arc<V>` handle by key in `O(log_16 N)`.
    pub fn get_arc(&self, key: &str) -> Option<Arc<V>> {
        let kh = hash_key_merkle(key);
        self.get_arc_with_hash(key, &kh)
    }

    pub(crate) fn get_arc_with_hash(&self, key: &str, kh: &[u8; 64]) -> Option<Arc<V>> {
        self.root
            .as_ref()
            .and_then(|r| r.get(key, kh, 0))
            .cloned()
    }

    /// Check whether `key` exists in `O(log_16 N)`.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Collect all `(key, &value)` pairs.
    pub fn entries(&self) -> Vec<(&str, &V)> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(ref r) = self.root {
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
        self.entries()
            .into_iter()
            .map(|(_, v)| v)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Collect shared `Arc<V>` handles to all values in a single traversal without hashing keys.
    pub fn values_arc(&self) -> Vec<Arc<V>> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(ref r) = self.root {
            r.collect_all_arcs(&mut out);
        }
        out
    }

    /// Collect all keys in deterministic sorted order.
    pub fn keys_sorted(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(ref r) = self.root {
            r.collect_keys(&mut out, &mut || {});
        }
        out
    }
}

impl<V: MerkleValue> MerkleNodeMap<V> {
    /// Insert or replace `key` in `O(log_16 N)` with `Arc::make_mut` structural sharing.
    #[allow(clippy::needless_pass_by_value)]
    pub fn insert(&mut self, key: String, value: V) {
        let kh = hash_key_merkle(&key);
        self.insert_with_hash(&key, kh, value);
    }

    pub(crate) fn insert_with_hash(&mut self, key: &str, kh: [u8; 64], value: V) {
        TrieNode::insert_in_place(
            &mut self.root,
            key,
            kh,
            Arc::new(value),
            0,
            InsertMode::EagerHash,
        );
    }

    pub(crate) fn insert_dirty_with_hash(&mut self, key: &str, kh: [u8; 64], value: V) {
        TrieNode::insert_in_place(
            &mut self.root,
            key,
            kh,
            Arc::new(value),
            0,
            InsertMode::DeferredDirty,
        );
    }

    pub(crate) fn rehash_dirty(&mut self) {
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
            &key,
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
            &key,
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
        TrieNode::diff_nodes(self.root.as_ref(), other.root.as_ref(), 0, &mut out, &mut visit);
        out
    }
}

#[derive(Debug, Clone)]
enum FastTrieNode<V> {
    Leaf {
        key_hash: u64,
        entries: Vec<(String, Arc<V>)>,
    },
    Branch {
        children: Box<[Option<Arc<Self>>; 16]>,
        len: usize,
    },
}

impl<V> FastTrieNode<V> {
    const fn len(&self) -> usize {
        match self {
            Self::Leaf { entries, .. } => entries.len(),
            Self::Branch { len, .. } => *len,
        }
    }

    fn get(&self, key: &str, kh: u64, depth: usize) -> Option<&Arc<V>> {
        match self {
            Self::Leaf { key_hash, entries } => {
                if *key_hash != kh {
                    return None;
                }
                entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            Self::Branch { children, .. } => {
                let idx = nibble_at_u64(kh, depth);
                children[idx]
                    .as_ref()
                    .and_then(|c| c.get(key, kh, depth + 1))
            }
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Leaf { entries, .. } => {
                for (k, _) in entries {
                    out.insert(k.clone());
                }
            }
            Self::Branch { children, .. } => {
                for child in children.iter().flatten() {
                    child.collect_keys(out);
                }
            }
        }
    }

    fn visit_keys<'a>(&'a self, f: &mut impl FnMut(&'a str)) {
        match self {
            Self::Leaf { entries, .. } => {
                for (k, _) in entries {
                    f(k.as_str());
                }
            }
            Self::Branch { children, .. } => {
                for child in children.iter().flatten() {
                    child.visit_keys(f);
                }
            }
        }
    }
}

impl<V: Clone> FastTrieNode<V> {
    fn mutate_entry(
        slot: &mut Option<Arc<Self>>,
        key: String,
        kh: u64,
        depth: usize,
        mutate_fn: &mut dyn FnMut(&mut Option<Arc<V>>),
    ) {
        let Some(existing_arc) = slot else {
            let mut val: Option<Arc<V>> = None;
            mutate_fn(&mut val);
            if let Some(v) = val {
                *slot = Some(Arc::new(Self::Leaf {
                    key_hash: kh,
                    entries: vec![(key, v)],
                }));
            }
            return;
        };

        let existing_mut = Arc::make_mut(existing_arc);
        match existing_mut {
            Self::Leaf { key_hash, entries } => {
                if *key_hash == kh || depth >= 16 {
                    if let Some(pos) = entries.iter().position(|(k, _)| k == &key) {
                        let mut val = Some(Arc::clone(&entries[pos].1));
                        mutate_fn(&mut val);
                        if let Some(next_v) = val {
                            entries[pos].1 = next_v;
                        } else {
                            entries.remove(pos);
                        }
                    } else {
                        let mut val = None;
                        mutate_fn(&mut val);
                        if let Some(v) = val {
                            entries.push((key, v));
                        }
                    }
                    if entries.is_empty() {
                        *slot = None;
                    }
                    return;
                }

                let mut probe = None;
                mutate_fn(&mut probe);
                let Some(new_v) = probe else {
                    return;
                };

                let old_kh = *key_hash;
                let old_leaf = Self::Leaf {
                    key_hash: old_kh,
                    entries: std::mem::take(entries),
                };
                let mut children: Box<[Option<Arc<Self>>; 16]> =
                    Box::new(std::array::from_fn(|_| None));
                let old_idx = nibble_at_u64(old_kh, depth);
                children[old_idx] = Some(Arc::new(old_leaf));
                let new_idx = nibble_at_u64(kh, depth);
                let mut inserted = Some(new_v);
                Self::mutate_entry(&mut children[new_idx], key, kh, depth + 1, &mut |dst| {
                    *dst = inserted.take();
                });
                let len = children.iter().flatten().map(|c| c.len()).sum();
                *existing_mut = Self::Branch { children, len };
            }
            Self::Branch { children, len } => {
                let idx = nibble_at_u64(kh, depth);
                let prev_len = children[idx].as_ref().map_or(0, |c| c.len());
                Self::mutate_entry(&mut children[idx], key, kh, depth + 1, mutate_fn);
                let next_len = children[idx].as_ref().map_or(0, |c| c.len());
                *len = *len - prev_len + next_len;
                if *len == 0 {
                    *slot = None;
                }
            }
        }
    }
}

/// Fast non-hashed persistent `Arc`-shared map for derived secondary indexes
/// (`by_module`, `by_name`, `reverse_edges`).
///
/// Cloning is `O(1)` via structural sharing, updates use `Arc::make_mut` in-place mutation
/// when uniquely owned, and zero cryptographic hashing is spent on derived index buckets.
pub struct PersistentMap<V> {
    root: Option<Arc<FastTrieNode<V>>>,
}

impl<V> Clone for PersistentMap<V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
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
        Self { root: None }
    }

    /// Number of stored keys in `O(1)`.
    pub fn len(&self) -> usize {
        self.root.as_ref().map_or(0, |r| r.len())
    }

    /// Returns `true` if empty.
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Lookup a value by key in `O(log_16 N)`.
    pub fn get(&self, key: &str) -> Option<&V> {
        let kh = hash_key_fast(key);
        self.root
            .as_ref()
            .and_then(|r| r.get(key, kh, 0))
            .map(Arc::as_ref)
    }

    /// Collect all keys in sorted order.
    pub fn keys_sorted(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(ref r) = self.root {
            r.collect_keys(&mut out);
        }
        out
    }

    /// Visit every stored key without allocating a temporary collection.
    pub fn visit_keys<'a>(&'a self, mut f: impl FnMut(&'a str)) {
        if let Some(ref r) = self.root {
            r.visit_keys(&mut f);
        }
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
        let kh = hash_key_fast(key);
        FastTrieNode::mutate_entry(&mut self.root, key.to_string(), kh, 0, &mut f);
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
}
