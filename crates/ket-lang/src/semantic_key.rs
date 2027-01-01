//! Versioned semantic key derivation, bounded disk-backed caching, semantic graph diffing,
//! and byte/location-sensitive consumer selection (#325).
//!
//! Operates strictly through Ket's language parser workers (`ket-lang-rust` / `ket-lang-ts`)
//! without installing or running any external formatter. Confidential and secret nodes are
//! never normalized or written to the cache.

use crate::registry::LanguageRegistry;
use ket_core::{
    compute_node_semantic_source_digest, compute_semantic_source_digest,
    current_semantic_parser_version, node_depends_on_source_bytes_or_locations,
    nodes_have_same_semantic_surface, text_depends_on_source_bytes_or_locations, BlobRef, Contract,
    Edge, NodeId, SemanticComparisonKey, SemanticGraph, SemanticKeyInput, SemanticKeyOutcome,
    SemanticNode, SharedStr, SuperpositionNode, SymbolSpanRef, Witness, WitnessIndex,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Schema version for `.ket/cache/semantic-keys.json`.
pub const SEMANTIC_KEY_CACHE_SCHEMA_VERSION: u32 = 1;

const MAX_CACHE_ENTRIES: usize = 16_384;
const BATCH_CHUNK_SIZE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CacheEntryKey {
    language: String,
    parser_version: String,
    source_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSemanticKeyEntry {
    language: String,
    parser_version: String,
    source_digest: String,
    outcome: SemanticKeyOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSemanticKeyCache {
    schema_version: u32,
    entries: Vec<PersistedSemanticKeyEntry>,
}

/// Runtime counters for [`SemanticKeyCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SemanticKeyCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
}

#[derive(Debug, Default)]
struct CacheState {
    map: BTreeMap<CacheEntryKey, SemanticKeyOutcome>,
    order: VecDeque<CacheEntryKey>,
    pending_validation: BTreeSet<CacheEntryKey>,
    hits: u64,
    misses: u64,
    dirty: bool,
}

impl CacheState {
    fn insert(&mut self, key: CacheEntryKey, outcome: SemanticKeyOutcome) {
        self.pending_validation.remove(&key);
        if let Some(existing) = self.map.get_mut(&key) {
            if *existing == outcome {
                return;
            }
            *existing = outcome;
            self.dirty = true;
            return;
        }
        while self.map.len() >= MAX_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.pending_validation.remove(&oldest);
            self.map.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.map.insert(key, outcome);
        self.dirty = true;
    }
}

/// Non-authoritative, versioned cache mapping `(language, parser_version, source_digest)` to
/// derived [`SemanticKeyOutcome`]s.
///
/// Never stores confidential or secret nodes and never replaces byte-sensitive integrity checks.
#[derive(Debug)]
pub struct SemanticKeyCache {
    path: Option<PathBuf>,
    read_only: bool,
    state: Mutex<CacheState>,
}

impl Default for SemanticKeyCache {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl SemanticKeyCache {
    /// Create a bounded in-memory semantic key cache.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            read_only: false,
            state: Mutex::new(CacheState::default()),
        }
    }

    /// Open a versioned disk-backed semantic key cache at `path`.
    ///
    /// Missing, unreadable, or corrupt cache files are ignored cleanly because the cache is
    /// strictly non-authoritative and every entry is verified against its `source_digest` and
    /// `parser_version`.
    pub fn open(path: PathBuf, read_only: bool) -> Self {
        let mut state = CacheState::default();
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(persisted) = serde_json::from_slice::<PersistedSemanticKeyCache>(&bytes) {
                if persisted.schema_version == SEMANTIC_KEY_CACHE_SCHEMA_VERSION {
                    for entry in persisted.entries {
                        let valid = match &entry.outcome {
                            SemanticKeyOutcome::Normalized { key } => {
                                key.language.as_str() == entry.language
                                    && key.is_valid_for(&entry.parser_version, &entry.source_digest)
                            }
                            SemanticKeyOutcome::Conservative {
                                language,
                                parser_version,
                                ..
                            } => {
                                language.as_str() == entry.language
                                    && parser_version.as_str() == entry.parser_version
                            }
                        };
                        if valid {
                            state.insert(
                                CacheEntryKey {
                                    language: entry.language,
                                    parser_version: entry.parser_version,
                                    source_digest: entry.source_digest,
                                },
                                entry.outcome,
                            );
                        }
                    }
                    state.pending_validation = state.map.keys().cloned().collect();
                    state.dirty = false;
                }
            }
        }
        Self {
            path: Some(path),
            read_only,
            state: Mutex::new(state),
        }
    }

    /// Lookup a cached outcome under an explicit `(language, parser_version, source_digest)`.
    pub fn get(
        &self,
        language: &str,
        parser_version: &str,
        source_digest: &str,
    ) -> Option<SemanticKeyOutcome> {
        let lookup = CacheEntryKey {
            language: language.to_owned(),
            parser_version: parser_version.to_owned(),
            source_digest: source_digest.to_owned(),
        };
        let mut guard = self.state.lock().unwrap();
        if guard.pending_validation.contains(&lookup) {
            guard.misses = guard.misses.saturating_add(1);
            return None;
        }
        if let Some(found) = guard.map.get(&lookup).cloned() {
            guard.hits = guard.hits.saturating_add(1);
            Some(found)
        } else {
            guard.misses = guard.misses.saturating_add(1);
            None
        }
    }

    /// Insert a derived outcome under `(language, parser_version, source_digest)`.
    pub fn put(
        &self,
        language: &str,
        parser_version: &str,
        source_digest: &str,
        outcome: SemanticKeyOutcome,
    ) {
        let key = CacheEntryKey {
            language: language.to_owned(),
            parser_version: parser_version.to_owned(),
            source_digest: source_digest.to_owned(),
        };
        let mut guard = self.state.lock().unwrap();
        guard.insert(key, outcome);
    }

    /// Return current hit/miss/entry counters.
    pub fn stats(&self) -> SemanticKeyCacheStats {
        let guard = self.state.lock().unwrap();
        SemanticKeyCacheStats {
            hits: guard.hits,
            misses: guard.misses,
            entries: guard.map.len(),
        }
    }

    /// Atomically persist dirty cache entries to disk when opened writable.
    pub fn flush(&self) -> Result<(), String> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if self.read_only {
            return Ok(());
        }
        let snapshot = {
            let mut guard = self.state.lock().unwrap();
            if !guard.dirty {
                return Ok(());
            }
            guard.dirty = false;
            PersistedSemanticKeyCache {
                schema_version: SEMANTIC_KEY_CACHE_SCHEMA_VERSION,
                entries: guard
                    .map
                    .iter()
                    .map(|(k, v)| PersistedSemanticKeyEntry {
                        language: k.language.clone(),
                        parser_version: k.parser_version.clone(),
                        source_digest: k.source_digest.clone(),
                        outcome: v.clone(),
                    })
                    .collect(),
            }
        };
        write_cache_atomic(path, &snapshot)
    }

    /// Path of the disk-backed cache file, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn write_cache_atomic(path: &Path, payload: &PersistedSemanticKeyCache) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("semantic key cache dir: {e}"))?;
    }
    let bytes = serde_json::to_vec(payload).map_err(|e| format!("semantic key cache encode: {e}"))?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, &bytes).map_err(|e| format!("semantic key cache write: {e}"))?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("semantic key cache rename: {err}"));
    }
    Ok(())
}

fn conservative_outcome(language: &str, reason: impl Into<String>) -> SemanticKeyOutcome {
    SemanticKeyOutcome::Conservative {
        language: SharedStr::new(language),
        parser_version: SharedStr::new(current_semantic_parser_version(language).unwrap_or("none")),
        reason: reason.into(),
    }
}

#[derive(serde::Serialize)]
struct SemanticKeyBatchReq<'a> {
    kind: &'static str,
    inputs: &'a [SemanticKeyInput],
}

fn derive_inputs_uncached(
    registry: &LanguageRegistry,
    language: &str,
    inputs: &[SemanticKeyInput],
) -> Vec<SemanticKeyOutcome> {
    let Some(expected_version) = current_semantic_parser_version(language) else {
        return vec![conservative_outcome(language, "unsupported_language"); inputs.len()];
    };
    if inputs.is_empty() {
        return Vec::new();
    }
    if !registry.has_adapter(language) {
        return vec![conservative_outcome(language, "adapter_unavailable"); inputs.len()];
    }

    let mut out = Vec::with_capacity(inputs.len());
    for chunk in inputs.chunks(BATCH_CHUNK_SIZE) {
        let res = crate::official::request_typed::<_, Vec<SemanticKeyOutcome>>(
            language,
            "plugin/analyze",
            &SemanticKeyBatchReq {
                kind: "semantic_key_batch",
                inputs: chunk,
            },
        );
        match res {
            Ok(outcomes) if outcomes.len() == chunk.len() => {
                for (inp, outcome) in chunk.iter().zip(outcomes) {
                    let verified = match &outcome {
                        SemanticKeyOutcome::Normalized { key }
                            if key.language.as_str() == language
                                && key.is_valid_for(expected_version, &inp.source_digest) =>
                        {
                            outcome
                        }
                        SemanticKeyOutcome::Conservative { .. } => outcome,
                        SemanticKeyOutcome::Normalized { .. } => {
                            conservative_outcome(language, "mismatched_worker_key")
                        }
                    };
                    out.push(verified);
                }
            }
            _ => {
                for _ in chunk {
                    out.push(conservative_outcome(language, "worker_analysis_unavailable"));
                }
            }
        }
    }
    out
}

/// Derive versioned [`SemanticKeyOutcome`]s for a batch of [`SemanticKeyInput`]s, using the
/// registry's versioned [`SemanticKeyCache`] and never invoking external formatters.
pub fn derive_inputs_semantic_keys(
    registry: &LanguageRegistry,
    inputs: &[SemanticKeyInput],
) -> Vec<SemanticKeyOutcome> {
    if inputs.is_empty() {
        return Vec::new();
    }
    let cache = registry.semantic_key_cache();
    let mut results: Vec<Option<SemanticKeyOutcome>> = vec![None; inputs.len()];
    let mut misses_by_lang: BTreeMap<&str, Vec<(usize, SemanticKeyInput)>> = BTreeMap::new();

    for (idx, inp) in inputs.iter().enumerate() {
        let lang = inp.language.as_str();
        let Some(version) = current_semantic_parser_version(lang) else {
            results[idx] = Some(conservative_outcome(lang, "unsupported_language"));
            continue;
        };
        if let Some(hit) = cache.get(lang, version, &inp.source_digest) {
            results[idx] = Some(hit);
        } else {
            misses_by_lang
                .entry(lang)
                .or_default()
                .push((idx, inp.clone()));
        }
    }

    let mut any_computed = false;
    for (lang, batch) in misses_by_lang {
        let Some(version) = current_semantic_parser_version(lang) else {
            continue;
        };
        let req_inputs: Vec<SemanticKeyInput> = batch.iter().map(|(_, inp)| inp.clone()).collect();
        let derived = derive_inputs_uncached(registry, lang, &req_inputs);
        for ((idx, inp), outcome) in batch.into_iter().zip(derived) {
            let should_cache = !matches!(
                &outcome,
                SemanticKeyOutcome::Conservative { reason, .. }
                    if reason == "worker_analysis_unavailable" || reason == "adapter_unavailable"
            );
            if should_cache {
                cache.put(lang, version, &inp.source_digest, outcome.clone());
                any_computed = true;
            }
            results[idx] = Some(outcome);
        }
    }
    if any_computed {
        let _ = cache.flush();
    }

    results
        .into_iter()
        .enumerate()
        .map(|(i, opt)| {
            opt.unwrap_or_else(|| {
                conservative_outcome(inputs[i].language.as_str(), "missing_semantic_key")
            })
        })
        .collect()
}

/// Derive a versioned [`SemanticKeyOutcome`] for a single [`SemanticNode`].
///
/// Confidential, secret, and non-Rust/TS nodes always return [`SemanticKeyOutcome::Conservative`]
/// and are never written to the cache.
pub fn derive_node_semantic_key(
    registry: &LanguageRegistry,
    node: &SemanticNode,
) -> SemanticKeyOutcome {
    derive_nodes_semantic_keys(registry, &[node])
        .into_iter()
        .next()
        .unwrap_or_else(|| conservative_outcome(node.language.as_str(), "missing_semantic_key"))
}

/// Batch-derive versioned [`SemanticKeyOutcome`]s for a slice of [`SemanticNode`]s.
pub fn derive_nodes_semantic_keys(
    registry: &LanguageRegistry,
    nodes: &[&SemanticNode],
) -> Vec<SemanticKeyOutcome> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<SemanticKeyOutcome>> = vec![None; nodes.len()];
    let mut eligible_indices = Vec::new();
    let mut eligible_inputs = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        if node.is_confidential()
            || node.kind.is_secret()
            || node.secret_metadata.is_some()
            || node.blob_ref.is_some()
        {
            results[idx] = Some(conservative_outcome(
                node.language.as_str(),
                "confidential_or_binary_node",
            ));
            continue;
        }
        if current_semantic_parser_version(node.language.as_str()).is_none() {
            results[idx] = Some(conservative_outcome(
                node.language.as_str(),
                "unsupported_language",
            ));
            continue;
        }
        eligible_indices.push(idx);
        eligible_inputs.push(SemanticKeyInput::from_node(node));
    }

    if !eligible_inputs.is_empty() {
        let derived = derive_inputs_semantic_keys(registry, &eligible_inputs);
        for (idx, outcome) in eligible_indices.into_iter().zip(derived) {
            results[idx] = Some(outcome);
        }
    }

    results
        .into_iter()
        .enumerate()
        .map(|(i, opt)| {
            opt.unwrap_or_else(|| {
                conservative_outcome(nodes[i].language.as_str(), "missing_semantic_key")
            })
        })
        .collect()
}

/// Return `true` only when `a` and `b` are proven semantically equivalent under the same
/// language and versioned parser ruleset (or are byte-identical on all semantic fields).
pub fn nodes_semantically_equal(
    registry: &LanguageRegistry,
    a: &SemanticNode,
    b: &SemanticNode,
) -> bool {
    if a.body == b.body
        && a.file_path == b.file_path
        && a.order_rank == b.order_rank
        && a.leading_trivia == b.leading_trivia
        && a.edges == b.edges
        && a.contract == b.contract
        && a.symbol_spans == b.symbol_spans
        && a.span_indexed == b.span_indexed
        && a.exported == b.exported
        && a.is_default_export == b.is_default_export
        && a.directive == b.directive
        && a.kind == b.kind
        && a.name == b.name
        && a.module == b.module
        && a.language == b.language
        && a.blob_ref == b.blob_ref
        && a.assumptions == b.assumptions
        && a.external_imports == b.external_imports
        && a.confidentiality == b.confidentiality
        && a.secret_metadata == b.secret_metadata
    {
        return true;
    }
    if !nodes_have_same_semantic_surface(a, b) {
        return false;
    }
    let Some(expected_version) = current_semantic_parser_version(a.language.as_str()) else {
        return false;
    };
    let outcomes = derive_nodes_semantic_keys(registry, &[a, b]);
    let [ka, kb] = outcomes.as_slice() else {
        return false;
    };
    let (Some(ka), Some(kb)) = (ka.key(), kb.key()) else {
        return false;
    };
    let digest_a = compute_node_semantic_source_digest(a);
    let digest_b = compute_node_semantic_source_digest(b);
    ka.is_valid_for(expected_version, &digest_a)
        && kb.is_valid_for(expected_version, &digest_b)
        && ka.semantically_matches(kb)
}

/// Return `true` when `a` and `b` have semantically equivalent signatures (and identical
/// `behavior_tags`) under the same language and parser version.
pub fn nodes_signatures_semantically_equal(
    registry: &LanguageRegistry,
    a: &SemanticNode,
    b: &SemanticNode,
) -> bool {
    if a.contract.behavior_tags != b.contract.behavior_tags {
        return false;
    }
    if a.contract == b.contract {
        return true;
    }
    if a.body == b.body
        || a.language != b.language
        || a.is_confidential()
        || b.is_confidential()
        || a.kind.is_secret()
        || b.kind.is_secret()
    {
        return false;
    }
    let Some(expected_version) = current_semantic_parser_version(a.language.as_str()) else {
        return false;
    };
    let outcomes = derive_nodes_semantic_keys(registry, &[a, b]);
    let [ka, kb] = outcomes.as_slice() else {
        return false;
    };
    let (Some(ka), Some(kb)) = (ka.key(), kb.key()) else {
        return false;
    };
    let digest_a = compute_node_semantic_source_digest(a);
    let digest_b = compute_node_semantic_source_digest(b);
    ka.is_valid_for(expected_version, &digest_a)
        && kb.is_valid_for(expected_version, &digest_b)
        && ka.signature_matches(kb)
}

/// Return `true` when a proposed body/contract mutation on `existing` is proven to be a
/// cosmetic-only change (zero semantic difference under the versioned language parser).
#[allow(clippy::too_many_arguments)]
pub fn node_matches_op_semantically(
    registry: &LanguageRegistry,
    existing: &SemanticNode,
    new_body: &str,
    new_edges: &[Edge],
    new_symbol_spans: Option<&[SymbolSpanRef]>,
    new_contract: Option<&Contract>,
    new_blob_ref: Option<&BlobRef>,
) -> bool {
    if existing.is_confidential()
        || existing.kind.is_secret()
        || existing.secret_metadata.is_some()
        || existing.blob_ref.as_deref() != new_blob_ref
        || existing.blob_ref.is_some()
    {
        return false;
    }
    if let Some(contract) = new_contract {
        if existing.contract.behavior_tags != contract.behavior_tags
            || (existing.body == new_body && &existing.contract != contract)
        {
            return false;
        }
    }
    if ket_core::canonical_edge_set(&existing.edges) != ket_core::canonical_edge_set(new_edges) {
        return false;
    }
    let Some(expected_version) = current_semantic_parser_version(existing.language.as_str()) else {
        return false;
    };
    let new_spans: Vec<SymbolSpanRef> = new_symbol_spans.map_or_default(<[SymbolSpanRef]>::to_vec);
    let new_span_indexed = new_symbol_spans.is_some();
    let old_input = SemanticKeyInput::from_node(existing);
    let new_source_digest = compute_semantic_source_digest(
        existing.language.as_str(),
        &existing.kind,
        existing.file_path.as_deref(),
        new_body,
        existing.leading_trivia.as_deref(),
        &new_spans,
        new_span_indexed,
    );
    let new_input = SemanticKeyInput {
        language: existing.language.clone(),
        kind: existing.kind.clone(),
        file_path: existing.file_path.clone(),
        body: new_body.to_owned(),
        leading_trivia: existing.leading_trivia.clone(),
        symbol_spans: new_spans,
        span_indexed: new_span_indexed,
        source_digest: new_source_digest.clone(),
    };

    let outcomes = derive_inputs_semantic_keys(registry, &[old_input.clone(), new_input]);
    let [ka, kb] = outcomes.as_slice() else {
        return false;
    };
    let (Some(ka), Some(kb)) = (ka.key(), kb.key()) else {
        return false;
    };
    ka.is_valid_for(expected_version, &old_input.source_digest)
        && kb.is_valid_for(expected_version, &new_source_digest)
        && ka.semantically_matches(kb)
}

/// Partition of modified node IDs between two [`SemanticGraph`]s separating byte-exact
/// differences from proven cosmetic-only formatting edits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemanticDiffPartition {
    /// All node IDs whose stored bytes/fields differ (`base.diff_node_ids(candidate)`).
    pub byte_changed: BTreeSet<NodeId>,
    /// Subset of `byte_changed` with a meaningful semantic change or conservative fallback.
    pub semantic_changed: BTreeSet<NodeId>,
    /// Subset of `byte_changed` proven to be formatting-only (cosmetic) edits.
    pub cosmetic_only: BTreeSet<NodeId>,
}

/// Classify every node changed between `base` and `candidate` into `semantic_changed` vs
/// `cosmetic_only`, preserving `byte_changed` intact for byte-sensitive consumers.
pub fn semantic_diff_node_ids(
    registry: &LanguageRegistry,
    base: &SemanticGraph,
    candidate: &SemanticGraph,
) -> SemanticDiffPartition {
    let byte_changed = base.diff_node_ids(candidate);
    if byte_changed.is_empty() {
        return SemanticDiffPartition::default();
    }

    let mut semantic_changed = BTreeSet::new();
    let mut cosmetic_only = BTreeSet::new();
    let mut pairs_to_check: Vec<(NodeId, &SemanticNode, &SemanticNode)> = Vec::new();

    for id in &byte_changed {
        match (base.get_node(id), candidate.get_node(id)) {
            (Some(old), Some(new))
                if nodes_have_same_semantic_surface(old, new)
                    && current_semantic_parser_version(old.language.as_str()).is_some() =>
            {
                pairs_to_check.push((id.clone(), old, new));
            }
            _ => {
                semantic_changed.insert(id.clone());
            }
        }
    }

    if !pairs_to_check.is_empty() {
        let mut nodes_flat: Vec<&SemanticNode> = Vec::with_capacity(pairs_to_check.len() * 2);
        for (_, old, new) in &pairs_to_check {
            nodes_flat.push(*old);
            nodes_flat.push(*new);
        }
        let outcomes = derive_nodes_semantic_keys(registry, &nodes_flat);
        for (idx, (id, old, new)) in pairs_to_check.into_iter().enumerate() {
            let old_out = outcomes.get(idx * 2);
            let new_out = outcomes.get(idx * 2 + 1);
            let expected_version = current_semantic_parser_version(old.language.as_str());
            let is_cosmetic = match (expected_version, old_out.and_then(SemanticKeyOutcome::key), new_out.and_then(SemanticKeyOutcome::key)) {
                (Some(ver), Some(ka), Some(kb)) => {
                    let da = compute_node_semantic_source_digest(old);
                    let db = compute_node_semantic_source_digest(new);
                    ka.is_valid_for(ver, &da)
                        && kb.is_valid_for(ver, &db)
                        && ka.semantically_matches(kb)
                }
                _ => false,
            };
            if is_cosmetic {
                cosmetic_only.insert(id);
            } else {
                semantic_changed.insert(id);
            }
        }
    }

    SemanticDiffPartition {
        byte_changed,
        semantic_changed,
        cosmetic_only,
    }
}

fn collect_cosmetic_edited_context<'a>(
    base: &'a SemanticGraph,
    candidate: &'a SemanticGraph,
    cosmetic_only: &BTreeSet<NodeId>,
) -> (Vec<&'a str>, BTreeSet<String>, BTreeSet<String>) {
    let mut edited_names = Vec::new();
    let mut edited_modules = BTreeSet::new();
    let mut edited_file_tokens = BTreeSet::new();
    for id in cosmetic_only {
        for node in [base.get_node(id), candidate.get_node(id)]
            .into_iter()
            .flatten()
        {
            if !edited_names.contains(&node.name.as_str()) {
                edited_names.push(node.name.as_str());
            }
            edited_modules.insert(node.module.as_str().to_owned());
            if let Some(fp) = node.file_path.as_deref() {
                edited_file_tokens.insert(fp.to_owned());
                if let Some(basename) = fp.rsplit('/').next() {
                    edited_file_tokens.insert(basename.to_owned());
                }
            }
        }
    }
    (edited_names, edited_modules, edited_file_tokens)
}

fn cone_has_byte_sensitive_node(
    graph: &SemanticGraph,
    cone: &BTreeSet<NodeId>,
    edited_names: &[&str],
) -> bool {
    cone.iter().any(|nid| {
        graph
            .get_node(nid)
            .is_some_and(|n| node_depends_on_source_bytes_or_locations(n, edited_names))
    })
}

/// Filter a pre-selected witness set using versioned semantic diffing.
///
/// Leaves pure semantic test selection unchanged on proven formatting-only edits while
/// continuing to invalidate witnesses and consumers that depend on source bytes or locations.
pub fn filter_witnesses_for_semantic_diff(
    registry: &LanguageRegistry,
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    witnesses: &[Witness],
    patch_added_witness_ids: &BTreeSet<String>,
) -> Vec<Witness> {
    if witnesses.is_empty() {
        return Vec::new();
    }
    let diff = semantic_diff_node_ids(registry, base, candidate);
    if diff.cosmetic_only.is_empty() {
        return witnesses.to_vec();
    }
    let semantic_cone_cand = candidate.dirty_cone(&diff.semantic_changed);
    let semantic_cone_base = base.dirty_cone(&diff.semantic_changed);
    let cosmetic_cone_cand = candidate.dirty_cone(&diff.cosmetic_only);
    let cosmetic_cone_base = base.dirty_cone(&diff.cosmetic_only);
    let (edited_names, _, edited_file_tokens) =
        collect_cosmetic_edited_context(base, candidate, &diff.cosmetic_only);
    let cone_byte_sensitive = cone_has_byte_sensitive_node(candidate, &cosmetic_cone_cand, &edited_names)
        || cone_has_byte_sensitive_node(base, &cosmetic_cone_base, &edited_names);

    witnesses
        .iter()
        .filter(|w| {
            if patch_added_witness_ids.contains(&w.id) {
                return true;
            }
            if !diff.semantic_changed.is_empty()
                && (w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|t| semantic_cone_cand.contains(t) || semantic_cone_base.contains(t)))
            {
                return true;
            }
            let witness_is_byte_sensitive =
                text_depends_on_source_bytes_or_locations(&w.code, &edited_names)
                    || edited_file_tokens.iter().any(|tok| w.code.contains(tok.as_str()));
            if witness_is_byte_sensitive {
                return true;
            }
            if cone_byte_sensitive
                && (w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|t| cosmetic_cone_cand.contains(t) || cosmetic_cone_base.contains(t)))
            {
                return true;
            }
            false
        })
        .cloned()
        .collect()
}

/// Select registered and patch-carried witnesses using versioned semantic diffing.
///
/// Leaves pure semantic test selection unchanged on proven formatting-only edits while
/// preserving byte- and location-sensitive witness invalidation.
pub fn select_semantic_witnesses_for_patches(
    registry: &LanguageRegistry,
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    registered: &WitnessIndex,
    active_superpositions: &[SuperpositionNode],
    patches: &[ket_core::CausalPatch],
) -> Vec<Witness> {
    let diff = semantic_diff_node_ids(registry, base, candidate);
    let all_changed = &diff.byte_changed;
    let raw_selection = candidate.select_affected_witnesses_indexed(all_changed, registered);

    let removed_ids: BTreeSet<&str> = patches
        .iter()
        .flat_map(|p| p.removed_witnesses.iter().map(String::as_str))
        .collect();
    let mut patch_added_ids = BTreeSet::new();
    let mut combined = Vec::new();
    let mut seen = BTreeSet::new();

    for w in raw_selection.witnesses {
        if !removed_ids.contains(w.id.as_str()) && seen.insert(w.id.clone()) {
            combined.push(w.clone());
        }
    }
    for p in patches {
        for w in &p.witnesses {
            patch_added_ids.insert(w.id.clone());
            if seen.insert(w.id.clone()) {
                combined.push(w.clone());
            }
        }
    }
    for p in patches {
        for op in &p.mutates {
            if let ket_core::GraphOp::ResolveSuperposition { node_id, .. } = op {
                for sup in active_superpositions.iter().filter(|s| &s.node_id == node_id) {
                    for v in &sup.variants {
                        for w in &v.witnesses {
                            patch_added_ids.insert(w.id.clone());
                            if seen.insert(w.id.clone()) {
                                combined.push(w.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    filter_witnesses_for_semantic_diff(registry, base, candidate, &combined, &patch_added_ids)
}

/// Select project test suite IDs that depend on source bytes or locations.
///
/// Ensures byte- and location-sensitive suites remain invalidated for `cosmetic_only` edits
/// even when pure semantic suites are skipped.
pub(crate) fn select_byte_sensitive_suite_ids<'a>(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    cosmetic_only: &BTreeSet<NodeId>,
    suites: impl IntoIterator<Item = (&'a str, &'a str, &'a Witness)>,
) -> BTreeSet<String> {
    if cosmetic_only.is_empty() {
        return BTreeSet::new();
    }
    let cosmetic_cone_cand = candidate.dirty_cone(cosmetic_only);
    let cosmetic_cone_base = base.dirty_cone(cosmetic_only);
    let (edited_names, edited_modules, edited_file_tokens) =
        collect_cosmetic_edited_context(base, candidate, cosmetic_only);
    let cone_byte_sensitive =
        cone_has_byte_sensitive_node(candidate, &cosmetic_cone_cand, &edited_names)
            || cone_has_byte_sensitive_node(base, &cosmetic_cone_base, &edited_names);

    let mut out = BTreeSet::new();
    for (suite_node_id, _suite_path, witness) in suites {
        let node_is_byte_sensitive = candidate
            .get_node(suite_node_id)
            .is_some_and(|n| node_depends_on_source_bytes_or_locations(n, &edited_names));
        let witness_code_is_byte_sensitive =
            text_depends_on_source_bytes_or_locations(&witness.code, &edited_names);
        let mentions_edited_file = edited_file_tokens
            .iter()
            .any(|tok| witness.code.contains(tok.as_str()));
        let in_edited_module = candidate
            .get_node(suite_node_id)
            .is_some_and(|n| edited_modules.contains(n.module.as_str()));
        let targets_cosmetic_cone = witness.target_nodes.is_empty()
            || witness
                .target_nodes
                .iter()
                .any(|t| cosmetic_cone_cand.contains(t) || cosmetic_cone_base.contains(t));

        let should_run = (node_is_byte_sensitive || witness_code_is_byte_sensitive)
            && (targets_cosmetic_cone || in_edited_module || mentions_edited_file)
            || (cone_byte_sensitive && targets_cosmetic_cone);
        if should_run {
            out.insert(witness.id.clone());
        }
    }
    out
}

/// Convenience helper returning the versioned [`SemanticComparisonKey`] for `node` if normalized,
/// or `None` if conservative.
pub fn node_semantic_key(
    registry: &LanguageRegistry,
    node: &SemanticNode,
) -> Option<SemanticComparisonKey> {
    derive_node_semantic_key(registry, node).key().cloned()
}
