//! Persistent 16-way content-addressed Merkle trie (`MerkleNodeMap`) and fast non-hashed
//! structural-sharing index trie (`PersistentMap`).
//!
//! Both provide `O(1)` structural-sharing clones and `O(log_16 N)` point updates with in-place
//! `Arc::make_mut` mutation when uniquely owned. `MerkleNodeMap` additionally maintains `O(1)`
//! cryptographic SHA-256 root hashes, `O(k log N)` subtree-skipping diffs, and single-pass
//! bottom-up bulk construction (`from_entries`).

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::thread;

const PARALLEL_MERKLE_THRESHOLD: usize = 4_096;

/// Deterministic 32-byte digest for values stored in a [`MerkleNodeMap`].
pub trait MerkleValue {
    /// Compute a stable SHA-256 content digest for this value.
    fn merkle_digest(&self) -> [u8; 32];
}

fn hash_key_merkle(key: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ket-key-v1:");
    h.update(key.as_bytes());
    h.finalize().into()
}

fn hash_key_fast(key: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

const fn nibble_at_bytes(hash: &[u8; 32], depth: usize) -> usize {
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

fn compute_leaf_hash<V: MerkleValue>(key_hash: &[u8; 32], entries: &[(String, Arc<V>)]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ket-merkle-leaf-v1:");
    h.update(key_hash);
    for (k, v) in entries {
        h.update((k.len() as u64).to_be_bytes());
        h.update(k.as_bytes());
        h.update(v.merkle_digest());
    }
    h.finalize().into()
}

fn compute_branch_hash<V>(children: &[Option<Arc<TrieNode<V>>>; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ket-merkle-branch-v1:");
    for (idx, child) in children.iter().enumerate() {
        if let Some(c) = child {
            h.update([idx as u8]);
            h.update(c.content_hash());
        }
    }
    h.finalize().into()
}

#[derive(Debug)]
enum TrieNode<V> {
    Leaf {
        key_hash: [u8; 32],
        entries: Vec<(String, Arc<V>)>,
        content_hash: [u8; 32],
    },
    Branch {
        children: Box<[Option<Arc<Self>>; 16]>,
        len: usize,
        content_hash: [u8; 32],
    },
}

impl<V> Clone for TrieNode<V> {
    fn clone(&self) -> Self {
        match self {
            Self::Leaf {
                key_hash,
                entries,
                content_hash,
            } => Self::Leaf {
                key_hash: *key_hash,
                entries: entries.clone(),
                content_hash: *content_hash,
            },
            Self::Branch {
                children,
                len,
                content_hash,
            } => Self::Branch {
                children: children.clone(),
                len: *len,
                content_hash: *content_hash,
            },
        }
    }
}

impl<V> TrieNode<V> {
    const fn len(&self) -> usize {
        match self {
            Self::Leaf { entries, .. } => entries.len(),
            Self::Branch { len, .. } => *len,
        }
    }

    const fn content_hash(&self) -> &[u8; 32] {
        match self {
            Self::Leaf { content_hash, .. } | Self::Branch { content_hash, .. } => content_hash,
        }
    }

    fn get(&self, key: &str, kh: &[u8; 32], depth: usize) -> Option<&Arc<V>> {
        match self {
            Self::Leaf {
                key_hash, entries, ..
            } => {
                if key_hash != kh {
                    return None;
                }
                entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            Self::Branch { children, .. } => {
                let idx = nibble_at_bytes(kh, depth);
                children[idx]
                    .as_ref()
                    .and_then(|c| c.get(key, kh, depth + 1))
            }
        }
    }

    fn collect_all<'a>(&'a self, out: &mut Vec<(&'a str, &'a V)>) {
        match self {
            Self::Leaf { entries, .. } => {
                for (k, v) in entries {
                    out.push((k.as_str(), v.as_ref()));
                }
            }
            Self::Branch { children, .. } => {
                for child in children.iter().flatten() {
                    child.collect_all(out);
                }
            }
        }
    }

    fn collect_keys(&self, out: &mut BTreeSet<String>, visit: &mut impl FnMut()) {
        visit();
        match self {
            Self::Leaf { entries, .. } => {
                for (k, _) in entries {
                    out.insert(k.clone());
                }
            }
            Self::Branch { children, .. } => {
                for child in children.iter().flatten() {
                    child.collect_keys(out, visit);
                }
            }
        }
    }
}

impl<V: MerkleValue> TrieNode<V> {
    fn insert_in_place(
        slot: &mut Option<Arc<Self>>,
        key: String,
        kh: [u8; 32],
        value: Arc<V>,
        depth: usize,
        rehash: bool,
    ) {
        let Some(existing_arc) = slot else {
            let entries = vec![(key, value)];
            let content_hash = if rehash {
                compute_leaf_hash(&kh, &entries)
            } else {
                [0u8; 32]
            };
            *slot = Some(Arc::new(Self::Leaf {
                key_hash: kh,
                entries,
                content_hash,
            }));
            return;
        };

        let existing_mut = Arc::make_mut(existing_arc);
        match existing_mut {
            Self::Leaf {
                key_hash,
                entries,
                content_hash,
            } => {
                if *key_hash == kh || depth >= 64 {
                    if let Some(entry) = entries.iter_mut().find(|(k, _)| k == &key) {
                        entry.1 = value;
                    } else {
                        entries.push((key, value));
                        entries.sort_by(|a, b| a.0.cmp(&b.0));
                    }
                    if rehash {
                        *content_hash = compute_leaf_hash(key_hash, entries);
                    }
                    return;
                }

                let old_kh = *key_hash;
                let old_leaf = Self::Leaf {
                    key_hash: old_kh,
                    entries: std::mem::take(entries),
                    content_hash: *content_hash,
                };
                let mut children: Box<[Option<Arc<Self>>; 16]> =
                    Box::new(std::array::from_fn(|_| None));
                let old_idx = nibble_at_bytes(&old_kh, depth);
                children[old_idx] = Some(Arc::new(old_leaf));
                let new_idx = nibble_at_bytes(&kh, depth);
                Self::insert_in_place(
                    &mut children[new_idx],
                    key,
                    kh,
                    value,
                    depth + 1,
                    rehash,
                );
                let len = children.iter().flatten().map(|c| c.len()).sum();
                let branch_hash = if rehash {
                    compute_branch_hash(&children)
                } else {
                    [0u8; 32]
                };
                *existing_mut = Self::Branch {
                    children,
                    len,
                    content_hash: branch_hash,
                };
            }
            Self::Branch {
                children,
                len,
                content_hash,
            } => {
                let idx = nibble_at_bytes(&kh, depth);
                let prev_child_len = children[idx].as_ref().map_or(0, |c| c.len());
                Self::insert_in_place(&mut children[idx], key, kh, value, depth + 1, rehash);
                let next_child_len = children[idx].as_ref().map_or(0, |c| c.len());
                *len = *len - prev_child_len + next_child_len;
                if rehash {
                    *content_hash = compute_branch_hash(children);
                }
            }
        }
    }

    fn finalize_hashes(arc: &mut Arc<Self>) {
        let node = Arc::make_mut(arc);
        match node {
            Self::Leaf {
                key_hash,
                entries,
                content_hash,
            } => {
                *content_hash = compute_leaf_hash(key_hash, entries);
            }
            Self::Branch {
                children,
                len,
                content_hash,
            } => {
                let mut total = 0usize;
                for child in children.iter_mut().flatten() {
                    Self::finalize_hashes(child);
                    total += child.len();
                }
                *len = total;
                *content_hash = compute_branch_hash(children);
            }
        }
    }

    fn remove(node: &Arc<Self>, key: &str, kh: &[u8; 32], depth: usize) -> Option<Arc<Self>> {
        match node.as_ref() {
            Self::Leaf {
                key_hash, entries, ..
            } => {
                if key_hash != kh {
                    return Some(Arc::clone(node));
                }
                let next: Vec<(String, Arc<V>)> =
                    entries.iter().filter(|(k, _)| k != key).cloned().collect();
                if next.is_empty() {
                    None
                } else if next.len() == entries.len() {
                    Some(Arc::clone(node))
                } else {
                    let content_hash = compute_leaf_hash(key_hash, &next);
                    Some(Arc::new(Self::Leaf {
                        key_hash: *key_hash,
                        entries: next,
                        content_hash,
                    }))
                }
            }
            Self::Branch { children, .. } => {
                let idx = nibble_at_bytes(kh, depth);
                let child = children[idx].as_ref()?;
                let updated_child = Self::remove(child, key, kh, depth + 1);
                let mut next_children = children.clone();
                next_children[idx] = updated_child;

                let mut non_empty_count = 0usize;
                let mut only_child: Option<Arc<Self>> = None;
                for c in next_children.iter().flatten() {
                    non_empty_count += 1;
                    only_child = Some(Arc::clone(c));
                }
                if non_empty_count == 0 {
                    None
                } else if non_empty_count == 1 {
                    if let Some(ref only) = only_child {
                        if matches!(only.as_ref(), Self::Leaf { .. }) {
                            return only_child;
                        }
                    }
                    let len = next_children.iter().flatten().map(|c| c.len()).sum();
                    let content_hash = compute_branch_hash(&next_children);
                    Some(Arc::new(Self::Branch {
                        children: next_children,
                        len,
                        content_hash,
                    }))
                } else {
                    let len = next_children.iter().flatten().map(|c| c.len()).sum();
                    let content_hash = compute_branch_hash(&next_children);
                    Some(Arc::new(Self::Branch {
                        children: next_children,
                        len,
                        content_hash,
                    }))
                }
            }
        }
    }

    fn diff_nodes(
        a: Option<&Arc<Self>>,
        b: Option<&Arc<Self>>,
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
                if Arc::ptr_eq(na, nb) || na.content_hash() == nb.content_hash() {
                    return;
                }
                match (na.as_ref(), nb.as_ref()) {
                    (Self::Branch { children: ca, .. }, Self::Branch { children: cb, .. }) => {
                        for idx in 0..16 {
                            Self::diff_nodes(ca[idx].as_ref(), cb[idx].as_ref(), depth + 1, out, visit);
                        }
                    }
                    (Self::Leaf { key_hash: kha, .. }, Self::Branch { children: cb, .. }) => {
                        let slot = nibble_at_bytes(kha, depth);
                        for (idx, child) in cb.iter().enumerate() {
                            if idx == slot {
                                Self::diff_nodes(Some(na), child.as_ref(), depth + 1, out, visit);
                            } else if let Some(c) = child.as_ref() {
                                c.collect_keys(out, visit);
                            }
                        }
                    }
                    (Self::Branch { children: ca, .. }, Self::Leaf { key_hash: khb, .. }) => {
                        let slot = nibble_at_bytes(khb, depth);
                        for (idx, child) in ca.iter().enumerate() {
                            if idx == slot {
                                Self::diff_nodes(child.as_ref(), Some(nb), depth + 1, out, visit);
                            } else if let Some(c) = child.as_ref() {
                                c.collect_keys(out, visit);
                            }
                        }
                    }
                    (
                        Self::Leaf {
                            key_hash: kha,
                            entries: ea,
                            ..
                        },
                        Self::Leaf {
                            key_hash: khb,
                            entries: eb,
                            ..
                        },
                    ) => {
                        if kha == khb {
                            for (ka, va) in ea {
                                match eb.iter().find(|(kb, _)| kb == ka) {
                                    Some((_, vb))
                                        if Arc::ptr_eq(va, vb)
                                            || va.merkle_digest() == vb.merkle_digest() => {}
                                    _ => {
                                        out.insert(ka.clone());
                                    }
                                }
                            }
                            for (kb, _) in eb {
                                if !ea.iter().any(|(ka, _)| ka == kb) {
                                    out.insert(kb.clone());
                                }
                            }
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
    root: Option<Arc<TrieNode<V>>>,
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
                if Arc::ptr_eq(a, b) {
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

    /// Number of stored entries in `O(1)`.
    pub fn len(&self) -> usize {
        self.root.as_ref().map_or(0, |r| r.len())
    }

    /// Returns `true` if the map contains no entries.
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Returns the 32-byte Merkle root hash in `O(1)`.
    pub fn merkle_root_bytes(&self) -> [u8; 32] {
        self.root
            .as_ref()
            .map_or([0u8; 32], |r| *r.content_hash())
    }

    /// Returns the hex-encoded SHA-256 Merkle root hash in `O(1)`.
    pub fn merkle_root_hex(&self) -> String {
        hex::encode(self.merkle_root_bytes())
    }

    /// Lookup a value by key in `O(log_16 N)`.
    pub fn get(&self, key: &str) -> Option<&V> {
        let kh = hash_key_merkle(key);
        self.root
            .as_ref()
            .and_then(|r| r.get(key, &kh, 0))
            .map(Arc::as_ref)
    }

    /// Lookup an `Arc<V>` handle by key in `O(log_16 N)`.
    pub fn get_arc(&self, key: &str) -> Option<Arc<V>> {
        let kh = hash_key_merkle(key);
        self.root
            .as_ref()
            .and_then(|r| r.get(key, &kh, 0))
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
    pub fn insert(&mut self, key: String, value: V) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(&mut self.root, key, kh, Arc::new(value), 0, true);
    }

    /// Insert without recomputing Merkle hashes yet (pair with [`Self::finalize_hashes`] for bulk builds).
    pub fn insert_deferred(&mut self, key: String, value: V) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(&mut self.root, key, kh, Arc::new(value), 0, false);
    }

    /// Insert an `Arc<V>` without recomputing Merkle hashes yet.
    pub fn insert_deferred_arc(&mut self, key: String, value: Arc<V>) {
        let kh = hash_key_merkle(&key);
        TrieNode::insert_in_place(&mut self.root, key, kh, value, 0, false);
    }

    /// Compute every leaf and branch SHA-256 Merkle hash in a single bottom-up pass.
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
            TrieNode::finalize_hashes(root);
            return;
        }
        let root_mut = Arc::make_mut(root);
        if let TrieNode::Branch {
            children,
            len,
            content_hash,
        } = root_mut
        {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(16);
            if workers <= 1 {
                for child in children.iter_mut().flatten() {
                    TrieNode::finalize_hashes(child);
                }
            } else {
                let chunk_size = 16usize.div_ceil(workers);
                thread::scope(|scope| {
                    for chunk in children.chunks_mut(chunk_size) {
                        scope.spawn(move || {
                            for child in chunk.iter_mut().flatten() {
                                TrieNode::finalize_hashes(child);
                            }
                        });
                    }
                });
            }
            *len = children.iter().flatten().map(|c| c.len()).sum();
            *content_hash = compute_branch_hash(children);
        } else {
            TrieNode::finalize_hashes(root);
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
        let Some(ref root) = self.root else {
            return false;
        };
        if root.get(key, &kh, 0).is_none() {
            return false;
        }
        self.root = TrieNode::remove(root, key, &kh, 0);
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
