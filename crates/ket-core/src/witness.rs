//! Target-indexed witness registry for selective verification.
//!
//! Avoids linear scans over all registered witnesses when selecting witnesses
//! affected by a dirty reverse-dependency cone, while preserving registration
//! order and deduplicating witnesses that match multiple dirty targets.

use crate::types::{CausalPatch, NodeId, Witness};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::iter::Flatten;
use std::slice;

/// Result of selecting affected witnesses from a [`WitnessIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessSelection<'a> {
    /// Affected witnesses in original registration order, deduplicated across targets.
    pub witnesses: Vec<&'a Witness>,
    /// Number of candidate index entries examined across matching target buckets and the global bucket.
    pub examined_candidates: usize,
}

/// Target-indexed registry of witnesses with a dedicated bucket for global witnesses.
#[derive(Debug, Clone, Default)]
pub struct WitnessIndex {
    slots: Vec<Option<Witness>>,
    by_target: HashMap<NodeId, Vec<usize>>,
    global: Vec<usize>,
    by_id: HashMap<String, Vec<usize>>,
    live_count: usize,
}

impl PartialEq for WitnessIndex {
    fn eq(&self, other: &Self) -> bool {
        self.live_count == other.live_count && self.iter().eq(other.iter())
    }
}

impl Eq for WitnessIndex {}

impl WitnessIndex {
    /// Create an empty witness index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a witness index from an initial sequence of witnesses, preserving order.
    pub fn from_witnesses(witnesses: impl IntoIterator<Item = Witness>) -> Self {
        let iter = witnesses.into_iter();
        let (lower, _) = iter.size_hint();
        let mut index = Self {
            slots: Vec::with_capacity(lower),
            by_target: HashMap::with_capacity(lower),
            global: Vec::new(),
            by_id: HashMap::with_capacity(lower),
            live_count: 0,
        };
        index.extend(iter);
        index
    }

    /// Number of live registered witnesses.
    pub const fn len(&self) -> usize {
        self.live_count
    }

    /// Returns `true` if no live witnesses are registered.
    pub const fn is_empty(&self) -> bool {
        self.live_count == 0
    }

    /// Returns `true` if any live witness has `witness_id`.
    pub fn contains_id(&self, witness_id: &str) -> bool {
        self.by_id.contains_key(witness_id)
    }

    /// Iterate over all live witnesses in registration order.
    pub fn iter(&self) -> Flatten<slice::Iter<'_, Option<Witness>>> {
        self.slots.iter().flatten()
    }

    /// Materialize all live witnesses in registration order.
    pub fn to_vec(&self) -> Vec<Witness> {
        let mut out = Vec::with_capacity(self.live_count);
        out.extend(self.iter().cloned());
        out
    }

    /// Register a witness and index all of its unique target nodes (or the global bucket).
    pub fn register(&mut self, witness: Witness) {
        let slot = self.slots.len();
        match witness.target_nodes.as_slice() {
            [] => self.global.push(slot),
            [single] => {
                self.by_target
                    .entry(single.clone())
                    .or_default()
                    .push(slot);
            }
            many => {
                let mut seen_targets = HashSet::with_capacity(many.len());
                for target in many {
                    if seen_targets.insert(target.as_str()) {
                        self.by_target
                            .entry(target.clone())
                            .or_default()
                            .push(slot);
                    }
                }
            }
        }
        self.by_id.entry(witness.id.clone()).or_default().push(slot);
        self.slots.push(Some(witness));
        self.live_count += 1;
    }

    /// Remove all live witnesses matching `witness_id`. Returns `true` if at least one was removed.
    pub fn remove(&mut self, witness_id: &str) -> bool {
        let removed = self.remove_without_compacting(witness_id);
        self.maybe_compact();
        removed > 0
    }

    /// Remove all live witnesses whose ID appears in `witness_ids`. Returns total removed count.
    pub fn remove_ids<S: AsRef<str>>(&mut self, witness_ids: &[S]) -> usize {
        let mut removed = 0;
        for id in witness_ids {
            removed += self.remove_without_compacting(id.as_ref());
        }
        self.maybe_compact();
        removed
    }

    /// Apply witness removals and additions from a committed patch.
    pub fn apply_patch(&mut self, patch: &CausalPatch) {
        if !patch.removed_witnesses.is_empty() {
            self.remove_ids(&patch.removed_witnesses);
        }
        for witness in &patch.witnesses {
            self.register(witness.clone());
        }
    }

    /// Select all live witnesses targeting any node in `cone`, plus all global witnesses.
    ///
    /// Preserves original registration order and deduplicates witnesses that match
    /// multiple nodes in `cone`.
    pub fn select_for_cone(&self, cone: &BTreeSet<NodeId>) -> WitnessSelection<'_> {
        if cone.is_empty() {
            return WitnessSelection {
                witnesses: Vec::new(),
                examined_candidates: 0,
            };
        }
        let mut examined_candidates = self.global.len();
        let mut candidate_slots = Vec::with_capacity(self.global.len());
        candidate_slots.extend_from_slice(&self.global);
        for node_id in cone {
            if let Some(bucket) = self.by_target.get(node_id) {
                examined_candidates += bucket.len();
                candidate_slots.extend_from_slice(bucket);
            }
        }
        candidate_slots.sort_unstable();
        candidate_slots.dedup();
        let witnesses = candidate_slots
            .into_iter()
            .filter_map(|slot| self.slots[slot].as_ref())
            .collect();
        WitnessSelection {
            witnesses,
            examined_candidates,
        }
    }

    fn remove_slot_from_target(
        by_target: &mut HashMap<NodeId, Vec<usize>>,
        target: &str,
        slot: usize,
    ) {
        if let Some(bucket) = by_target.get_mut(target) {
            if let Ok(pos) = bucket.binary_search(&slot) {
                bucket.remove(pos);
            }
            if bucket.is_empty() {
                by_target.remove(target);
            }
        }
    }

    fn remove_without_compacting(&mut self, witness_id: &str) -> usize {
        let Some(slots) = self.by_id.remove(witness_id) else {
            return 0;
        };
        let mut removed = 0;
        for slot in slots {
            if let Some(witness) = self.slots[slot].take() {
                removed += 1;
                self.live_count -= 1;
                match witness.target_nodes.as_slice() {
                    [] => {
                        if let Ok(pos) = self.global.binary_search(&slot) {
                            self.global.remove(pos);
                        }
                    }
                    [single] => Self::remove_slot_from_target(&mut self.by_target, single, slot),
                    many => {
                        let mut seen_targets = HashSet::with_capacity(many.len());
                        for target in many {
                            if seen_targets.insert(target.as_str()) {
                                Self::remove_slot_from_target(&mut self.by_target, target, slot);
                            }
                        }
                    }
                }
            }
        }
        removed
    }

    fn maybe_compact(&mut self) {
        if self.slots.len() > 64 && self.live_count * 2 < self.slots.len() {
            let target_cap = self.live_count;
            let old_slots = std::mem::take(&mut self.slots);
            self.by_target.clear();
            self.global.clear();
            self.by_id.clear();
            self.live_count = 0;
            self.slots.reserve(target_cap);
            for witness in old_slots.into_iter().flatten() {
                self.register(witness);
            }
        }
    }
}

impl Extend<Witness> for WitnessIndex {
    fn extend<T: IntoIterator<Item = Witness>>(&mut self, iter: T) {
        for witness in iter {
            self.register(witness);
        }
    }
}

impl FromIterator<Witness> for WitnessIndex {
    fn from_iter<T: IntoIterator<Item = Witness>>(iter: T) -> Self {
        Self::from_witnesses(iter)
    }
}

impl<'a> IntoIterator for &'a WitnessIndex {
    type Item = &'a Witness;
    type IntoIter = Flatten<slice::Iter<'a, Option<Witness>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
