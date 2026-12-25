//! Persistent 16-way content-addressed Merkle trie (`MerkleNodeMap`).
//!
//! Provides `O(1)` structural-sharing snapshot clones, `O(log_16 N)` point updates,
//! `O(1)` cryptographic root hashes, and `O(k log N)` subtree-skipping diffs between
//! Frontiers even at multi-million-node repository scale.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

/// Deterministic 32-byte digest for values stored in a [`MerkleNodeMap`].
pub trait MerkleValue {
    /// Compute a stable SHA-256 content digest for this value.
    fn merkle_digest(&self) -> [u8; 32];
}

impl MerkleValue for BTreeSet<String> {
    fn merkle_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ket-set-v1:");
        for item in self {
            h.update((item.len() as u64).to_be_bytes());
            h.update(item.as_bytes());
        }
        h.finalize().into()
    }
}

fn hash_key(key: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ket-key-v1:");
    h.update(key.as_bytes());
    h.finalize().into()
}

const fn nibble_at(hash: &[u8; 32], depth: usize) -> usize {
    let byte = hash[depth / 2];
    if depth.is_multiple_of(2) {
        (byte >> 4) as usize
    } else {
        (byte & 0x0f) as usize
    }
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
                let idx = nibble_at(kh, depth);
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
}

impl<V: MerkleValue> TrieNode<V> {
    fn insert(
        node: Option<&Arc<Self>>,
        key: String,
        kh: [u8; 32],
        value: Arc<V>,
        depth: usize,
    ) -> Arc<Self> {
        let Some(existing) = node else {
            let entries = vec![(key, value)];
            let content_hash = compute_leaf_hash(&kh, &entries);
            return Arc::new(Self::Leaf {
                key_hash: kh,
                entries,
                content_hash,
            });
        };

        match existing.as_ref() {
            Self::Leaf {
                key_hash, entries, ..
            } => {
                if *key_hash == kh || depth >= 64 {
                    let mut next = entries.clone();
                    if let Some(slot) = next.iter_mut().find(|(k, _)| k == &key) {
                        slot.1 = value;
                    } else {
                        next.push((key, value));
                        next.sort_by(|a, b| a.0.cmp(&b.0));
                    }
                    let content_hash = compute_leaf_hash(key_hash, &next);
                    return Arc::new(Self::Leaf {
                        key_hash: *key_hash,
                        entries: next,
                        content_hash,
                    });
                }

                let mut children: Box<[Option<Arc<Self>>; 16]> = Box::new(std::array::from_fn(|_| None));
                let old_idx = nibble_at(key_hash, depth);
                children[old_idx] = Some(Arc::clone(existing));
                let new_idx = nibble_at(&kh, depth);
                children[new_idx] = Some(Self::insert(
                    children[new_idx].as_ref(),
                    key,
                    kh,
                    value,
                    depth + 1,
                ));
                let len = children.iter().flatten().map(|c| c.len()).sum();
                let content_hash = compute_branch_hash(&children);
                Arc::new(Self::Branch {
                    children,
                    len,
                    content_hash,
                })
            }
            Self::Branch { children, .. } => {
                let mut next_children = children.clone();
                let idx = nibble_at(&kh, depth);
                next_children[idx] = Some(Self::insert(
                    next_children[idx].as_ref(),
                    key,
                    kh,
                    value,
                    depth + 1,
                ));
                let len = next_children.iter().flatten().map(|c| c.len()).sum();
                let content_hash = compute_branch_hash(&next_children);
                Arc::new(Self::Branch {
                    children: next_children,
                    len,
                    content_hash,
                })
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
                let idx = nibble_at(kh, depth);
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

    fn diff_nodes(a: Option<&Arc<Self>>, b: Option<&Arc<Self>>, out: &mut BTreeSet<String>) {
        match (a, b) {
            (None, None) => {}
            (Some(na), None) => na.collect_keys(out),
            (None, Some(nb)) => nb.collect_keys(out),
            (Some(na), Some(nb)) => {
                if Arc::ptr_eq(na, nb) || na.content_hash() == nb.content_hash() {
                    return;
                }
                if let (
                    Self::Branch { children: ca, .. },
                    Self::Branch { children: cb, .. },
                ) = (na.as_ref(), nb.as_ref())
                {
                    for idx in 0..16 {
                        Self::diff_nodes(ca[idx].as_ref(), cb[idx].as_ref(), out);
                    }
                } else {
                    na.collect_keys(out);
                    nb.collect_keys(out);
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
        let kh = hash_key(key);
        self.root
            .as_ref()
            .and_then(|r| r.get(key, &kh, 0))
            .map(Arc::as_ref)
    }

    /// Lookup an `Arc<V>` handle by key in `O(log_16 N)`.
    pub fn get_arc(&self, key: &str) -> Option<Arc<V>> {
        let kh = hash_key(key);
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
            r.collect_keys(&mut out);
        }
        out
    }
}

impl<V: MerkleValue> MerkleNodeMap<V> {
    /// Insert or replace `key` in `O(log_16 N)` with structural sharing.
    pub fn insert(&mut self, key: String, value: V) {
        let kh = hash_key(&key);
        self.root = Some(TrieNode::insert(
            self.root.as_ref(),
            key,
            kh,
            Arc::new(value),
            0,
        ));
    }

    /// Insert an already-wrapped `Arc<V>` in `O(log_16 N)`.
    pub fn insert_arc(&mut self, key: String, value: Arc<V>) {
        let kh = hash_key(&key);
        self.root = Some(TrieNode::insert(self.root.as_ref(), key, kh, value, 0));
    }

    /// Remove `key` in `O(log_16 N)` with structural sharing.
    pub fn remove(&mut self, key: &str) -> bool {
        let kh = hash_key(key);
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
        let mut out = BTreeSet::new();
        TrieNode::diff_nodes(self.root.as_ref(), other.root.as_ref(), &mut out);
        out
    }
}
