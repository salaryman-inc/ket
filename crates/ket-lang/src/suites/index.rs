//! Factored, versioned, incrementally-updatable test witness index.
//!
//! Instead of materializing the quadratic `(suite × symbol_with_same_name)` cross-product on
//! every reopen or edit, this index stores:
//! - A compact **hot read section** containing sorted contiguous interned identifiers, per-suite
//!   resolved direct targets, delta-varint unbound identifier lists, and plugin witnesses.
//!   Cold contextual reads read, SHA-512 verify, and decode ONLY this hot section.
//! - A lazily loaded **edit metadata section** containing cached parsed TS/Py imports, TS
//!   relative asset stems, bound identifier IDs, static direct targets, and Rust rendered-body
//!   dependencies. It is only read and decoded when an incremental edit occurs.

use super::{extract_rust_cases, python_file, relative_file, standalone_test};
use crate::{asset_bytes, LanguageRegistry};
use ket_core::{
    extract_node_refs, NodeId, NodeKind, SemanticGraph, SemanticNode, SemanticNodeMeta,
    SymbolRefTarget,
};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "index_v3.rs"]
mod v3;
pub use v3::WitnessSummaryOwned;

/// Binary container magic bytes (`KETWIDX\0`).
const MAGIC: &[u8; 8] = b"KETWIDX\0";
/// On-disk binary wire format version (v4: compact file-backed sectioned blocks + shared intern table + zero duplicate `hot_v2`).
pub const WITNESS_INDEX_FORMAT_VERSION: u32 = v3::WITNESS_INDEX_FORMAT_VERSION_V4;
const WITNESS_INDEX_FORMAT_VERSION_V2: u32 = 2;
/// Witness discovery semantics version; bump whenever discovery/association rules change.
pub const WITNESS_INDEX_SEMANTICS_VERSION: u32 = 1;
const FLAG_ZSTD: u32 = 1;
/// Fixed 176-byte header layout:
/// `magic(8) + format_ver(4) + flags(4)`
/// `+ hot_comp_len(8) + hot_uncomp_len(8) + hot_comp_sha512(64)`
/// `+ edit_comp_len(8) + edit_uncomp_len(8) + edit_comp_sha512(64)`.
const HEADER_LEN: usize = 8 + 4 + 4 + 8 + 8 + 64 + 8 + 8 + 64;
const MAX_ENCODED_BYTES: usize = 256 * 1024 * 1024;
const MAX_UNCOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
#[cfg(test)]
const ZSTD_LEVEL: i32 = 1;
const UNCACHEABLE_FINGERPRINT: &str = "uncacheable";

/// Lightweight borrowed summary for contextual symbol reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessSummaryRef<'a> {
    pub id: &'a str,
    pub description: &'a str,
    pub kind: &'static str,
    pub status: &'static str,
}

/// Fully expanded witness summary including resolved `target_nodes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedWitnessSummary {
    pub id: String,
    pub description: String,
    pub target_nodes: Vec<NodeId>,
}

/// Diagnostic counters from an incremental [`WitnessIndex::update_from_diff`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WitnessIndexUpdateStats {
    pub changed_nodes: usize,
    pub reextracted_sources: usize,
    pub reresolved_sources: usize,
    pub refreshed_plugins: usize,
    pub rebuilt_postings: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
enum WitnessLang {
    Rust = 0,
    TypeScript = 1,
    Python = 2,
}

impl WitnessLang {
    const fn from_str(s: &str) -> Option<Self> {
        match s.as_bytes() {
            b"rs" => Some(Self::Rust),
            b"ts" => Some(Self::TypeScript),
            b"py" => Some(Self::Python),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rs",
            Self::TypeScript => "ts",
            Self::Python => "py",
        }
    }

    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Rust),
            1 => Ok(Self::TypeScript),
            2 => Ok(Self::Python),
            _ => Err(format!("Invalid witness language tag {v}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedTsImport {
    module: String,
    imported_name: String,
    local_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedPyImport {
    alias: String,
    module_dunder: String,
    name: String,
}

/// Hot per-case data needed for contextual read queries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HotCaseRecord {
    id: String,
    description: String,
    self_if_targets_empty: bool,
    resolved_direct_targets: Vec<NodeId>,
    /// Sorted unique unbound interned identifier IDs (`all_idents \ bound_idents`).
    unbound_idents: Vec<u32>,
}

/// Hot per-source-node data needed for contextual read queries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HotSourceRecord {
    source_node_id: NodeId,
    language: WitnessLang,
    path: String,
    is_rust_statement: bool,
    cases: Vec<HotCaseRecord>,
}

/// Deferred per-case edit metadata needed only for incremental updates.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EditCaseRecord {
    static_direct_targets: Vec<NodeId>,
    ts_imports: Vec<CachedTsImport>,
    /// Base relative paths (`relative_file(path, literal)`); expanded to `[p, p.js, p/index.js]`.
    ts_asset_bases: Vec<String>,
    py_imports: Vec<CachedPyImport>,
    /// Sorted unique bound interned identifier IDs (disjoint from `unbound_idents`).
    bound_idents: Vec<u32>,
}

/// Deferred per-source edit metadata aligned 1-to-1 with [`HotSourceRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct EditSourceRecord {
    body_ref_deps: Vec<NodeId>,
    cases: Vec<EditCaseRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EditMetadata {
    sources: Vec<EditSourceRecord>,
    plugin_ref_deps: Vec<Vec<NodeId>>,
}

#[derive(Debug, Clone)]
enum DeferredEditSource {
    File {
        path: PathBuf,
        offset: u64,
        compressed_len: usize,
        uncompressed_len: usize,
        sha512: [u8; 64],
        is_v4: bool,
    },
    Inline {
        compressed: Vec<u8>,
        uncompressed_len: usize,
        sha512: [u8; 64],
        is_v4: bool,
    },
}

#[derive(Debug, Clone)]
enum EditMetaState {
    Loaded(EditMetadata),
    Deferred(DeferredEditSource),
}

impl Default for EditMetaState {
    fn default() -> Self {
        Self::Loaded(EditMetadata::default())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PluginWitnessRecord {
    id: String,
    description: String,
    target_nodes: Vec<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PluginLangBucket {
    lang_id: String,
    witnesses: Vec<PluginWitnessRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuiteRef {
    Builtin { source_idx: u32, case_idx: u32 },
    Plugin { bucket_idx: u32, case_idx: u32 },
}

/// Sorted contiguous string table with O(log V) lookup on decode and O(1) incremental appends.
#[derive(Debug, Clone, Default)]
struct InternTable {
    sorted_bytes: Vec<u8>,
    sorted_offsets: Vec<u32>,
    extra: Vec<String>,
    extra_map: HashMap<String, u32>,
}

impl InternTable {
    const fn sorted_len(&self) -> usize {
        self.sorted_offsets.len().saturating_sub(1)
    }

    const fn len(&self) -> usize {
        self.sorted_len() + self.extra.len()
    }

    fn sorted_str(&self, idx: usize) -> &str {
        let start = self.sorted_offsets[idx] as usize;
        let end = self.sorted_offsets[idx + 1] as usize;
        std::str::from_utf8(&self.sorted_bytes[start..end]).unwrap_or("")
    }

    fn get(&self, s: &str) -> Option<u32> {
        let n = self.sorted_len();
        if n > 0 {
            let mut lo = 0usize;
            let mut hi = n;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                match self.sorted_str(mid).cmp(s) {
                    std::cmp::Ordering::Less => lo = mid + 1,
                    std::cmp::Ordering::Greater => hi = mid,
                    std::cmp::Ordering::Equal => return Some(mid as u32),
                }
            }
        }
        self.extra_map.get(s).copied()
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(id) = self.get(s) {
            return id;
        }
        let id = self.len() as u32;
        self.extra.push(s.to_owned());
        self.extra_map.insert(s.to_owned(), id);
        id
    }

    fn resolve(&self, id: u32) -> &str {
        let idx = id as usize;
        let sorted = self.sorted_len();
        if idx < sorted {
            self.sorted_str(idx)
        } else {
            self.extra[idx - sorted].as_str()
        }
    }

    fn compact(&mut self) -> Option<Vec<u32>> {
        if self.extra.is_empty() {
            return None;
        }
        let total = self.len();
        let mut pairs: Vec<(String, u32)> = Vec::with_capacity(total);
        for i in 0..self.sorted_len() {
            pairs.push((self.sorted_str(i).to_owned(), i as u32));
        }
        let base = self.sorted_len();
        for (i, s) in self.extra.drain(..).enumerate() {
            pairs.push((s, (base + i) as u32));
        }
        self.extra_map.clear();
        pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let total_bytes: usize = pairs.iter().map(|(s, _)| s.len()).sum();
        let mut new_bytes = Vec::with_capacity(total_bytes);
        let mut new_offsets = Vec::with_capacity(total + 1);
        let mut remap = vec![0u32; total];
        new_offsets.push(0);
        for (new_id, (s, old_id)) in pairs.into_iter().enumerate() {
            new_bytes.extend_from_slice(s.as_bytes());
            new_offsets.push(new_bytes.len() as u32);
            remap[old_id as usize] = new_id as u32;
        }
        self.sorted_bytes = new_bytes;
        self.sorted_offsets = new_offsets;
        Some(remap)
    }
}

/// Compact Compressed Sparse Row (CSR) reverse posting lists for one language.
#[derive(Debug, Clone, Default)]
struct CsrPostings {
    offsets: Vec<u32>,
    suites: Vec<u32>,
}

impl CsrPostings {
    fn slice(&self, ident_id: u32) -> &[u32] {
        let idx = ident_id as usize;
        if idx + 1 >= self.offsets.len() {
            return &[];
        }
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.suites[start..end]
    }
}

/// Lazily constructed reverse dependency maps used only during incremental updates.
#[derive(Debug, Clone, Default)]
struct WatchMaps {
    rust_sources_by_body_ref: HashMap<NodeId, Vec<NodeId>>,
    ts_sources_by_watch_module: HashMap<String, Vec<NodeId>>,
    ts_sources_by_asset_name: HashMap<String, Vec<NodeId>>,
    py_sources_by_watch_symbol: HashMap<(String, String), Vec<NodeId>>,
    plugin_langs_by_ref_dep: HashMap<NodeId, Vec<String>>,
}

/// Factored, incrementally updatable witness index with exact equivalence to
/// `ket_lang::suites::all_witnesses`.
#[derive(Debug, Clone, Default)]
pub struct WitnessIndex {
    graph_merkle_root: String,
    registry_fingerprints: BTreeMap<String, String>,
    intern: InternTable,
    builtin_sources: Vec<HotSourceRecord>,
    plugin_buckets: Vec<PluginLangBucket>,
    edit_meta: EditMetaState,
    suites: Vec<SuiteRef>,
    /// Flat sorted `(target_node_id, suite_idx)` pairs (avoids per-key `Vec` & `HashMap` overhead).
    direct_target_pairs: Vec<(NodeId, u32)>,
    rs_postings: CsrPostings,
    ts_postings: CsrPostings,
    py_postings: CsrPostings,
    rust_stmt_self_fallback: HashMap<NodeId, Vec<u32>>,
    watch_maps: Option<WatchMaps>,
    backed: Option<Arc<v3::BackedWitnessIndex>>,
}

impl WitnessIndex {
    /// Merkle root hex of the [`SemanticGraph`] this index corresponds to.
    pub fn graph_merkle_root(&self) -> &str {
        &self.graph_merkle_root
    }

    /// Registered plugin/package fingerprints bound to this index.
    pub const fn registry_fingerprints(&self) -> &BTreeMap<String, String> {
        &self.registry_fingerprints
    }

    /// Total number of discovered witnesses (built-in + plugin).
    pub fn suite_count(&self) -> usize {
        if let Some(ref backed) = self.backed {
            backed.suite_count
        } else {
            self.suites.len()
        }
    }

    /// Returns `true` if this witness index is currently serving contextual reads from disk blocks.
    pub const fn is_file_backed(&self) -> bool {
        self.backed.is_some()
    }

    /// Update the byte budget for file-backed witness block caches.
    pub fn apply_cache_budgets(&self, budgets: &ket_core::WorkspaceCacheBudgets) {
        if let Some(ref backed) = self.backed {
            backed.apply_cache_budgets(budgets);
        }
    }

    /// Attach a shared workspace cache pool to file-backed witness block caches.
    pub fn attach_cache_pool(&self, pool: &Arc<ket_core::WorkspaceCachePool>) {
        if let Some(ref backed) = self.backed {
            backed.attach_cache_pool(pool);
        }
    }

    /// Invalidate all evictable block caches owned by a file-backed witness index.
    pub fn invalidate_caches(&self) {
        if let Some(ref backed) = self.backed {
            backed.invalidate_caches();
        }
    }

    /// Return cache metrics for a file-backed witness index, if file-backed.
    pub fn cache_metrics(&self) -> Option<ket_core::CacheMetricsSnapshot> {
        self.backed
            .as_ref()
            .map(|b| b.cache_metrics(Arc::strong_count(b)))
    }

    /// Return `(identity, strong_count)` of the shared file-backed witness index, if file-backed.
    pub fn backing_identity(&self) -> Option<(usize, usize)> {
        self.backed
            .as_ref()
            .map(|b| (Arc::as_ptr(b) as usize, Arc::strong_count(b)))
    }

    /// Approximate non-evictable structural directory bytes for baseline attribution.
    pub fn directory_bytes(&self) -> u64 {
        if let Some(ref backed) = self.backed {
            backed.directory_bytes()
        } else {
            self.approx_in_memory_bytes()
        }
    }

    /// Approximate heap bytes of an in-memory witness index (for historical snapshot budgeting).
    pub fn approx_in_memory_bytes(&self) -> u64 {
        if let Some(ref backed) = self.backed {
            return backed.directory_bytes();
        }
        let mut bytes = 256u64
            + self.graph_merkle_root.len() as u64
            + (self.suites.len() * std::mem::size_of::<SuiteRef>()) as u64
            + self.intern.sorted_bytes.len() as u64
            + (self.intern.sorted_offsets.len() * 4) as u64
            + (self.direct_target_pairs.len() * 48) as u64
            + ((self.rs_postings.suites.len()
                + self.ts_postings.suites.len()
                + self.py_postings.suites.len()
                + self.rs_postings.offsets.len()
                + self.ts_postings.offsets.len()
                + self.py_postings.offsets.len())
                * 4) as u64;
        for src in &self.builtin_sources {
            bytes = bytes.saturating_add(128 + src.source_node_id.len() as u64 + src.path.len() as u64);
            for c in &src.cases {
                bytes = bytes.saturating_add(
                    96 + c.id.len() as u64
                        + c.description.len() as u64
                        + (c.resolved_direct_targets.len() * 32) as u64
                        + (c.unbound_idents.len() * 4) as u64,
                );
            }
        }
        bytes
    }

    /// Returns `true` if a file-backed witness index carries per-suite target descriptors for
    /// bounded grouped expansion without materializing `hot_v2`.
    pub fn has_suite_targets(&self) -> bool {
        self.backed
            .as_ref()
            .is_none_or(|b| b.has_suite_targets())
    }

    /// Returns `true` if any adapter fingerprint prevents reusing a persisted disk image.
    pub fn has_uncacheable_plugin(&self) -> bool {
        self.registry_fingerprints
            .values()
            .any(|v| v == UNCACHEABLE_FINGERPRINT)
    }

    /// Check whether this index matches `graph`'s Merkle root and `registry`'s plugin fingerprints.
    pub fn matches_exact(
        &self,
        graph_merkle_root: &str,
        current_fps: &BTreeMap<String, String>,
    ) -> bool {
        !self.has_uncacheable_plugin()
            && self.graph_merkle_root == graph_merkle_root
            && &self.registry_fingerprints == current_fps
    }

    /// Check whether this index's core built-in parsers (`ts`, `rs`, `py`) are compatible with
    /// `current_fps` so incremental update from an older snapshot can safely reuse cached imports.
    pub fn builtin_parsers_compatible(&self, current_fps: &BTreeMap<String, String>) -> bool {
        for lang in ["ts", "rs", "py"] {
            if self.registry_fingerprints.get(lang) != current_fps.get(lang) {
                return false;
            }
        }
        true
    }

    /// Build a fresh witness index from `graph` and `registry` without materializing the
    /// quadratic identifier-to-node cross product.
    pub fn build(registry: &LanguageRegistry, graph: &SemanticGraph) -> Result<Self, String> {
        let _workers = crate::official::Scope::enter(registry, graph)?;
        let registry_fingerprints = registry.witness_registry_fingerprints()?;
        let mut intern = InternTable::default();
        let mut combined_sources: Vec<(HotSourceRecord, EditSourceRecord)> = Vec::new();

        let t_scan = std::time::Instant::now();
        let mut pending_ts: Vec<(&SemanticNode, &str, String)> = Vec::new();
        let mut pending_py: Vec<(&SemanticNode, &str, String)> = Vec::new();
        let mut active_plugin_langs: BTreeSet<String> = BTreeSet::new();

        for node in graph.nodes.values() {
            if !node.kind.is_secret()
                && !node.is_opaque_scope()
                && registry.may_discover_plugin_tests(&node.language)
            {
                active_plugin_langs.insert(node.language.as_str().to_owned());
            }
            let Some(path) = node.file_path.as_deref() else {
                continue;
            };
            if standalone_test(path) && node.kind == NodeKind::Asset {
                let Ok(source) = String::from_utf8(asset_bytes(node)?) else {
                    continue;
                };
                if python_file(path) {
                    pending_py.push((node, path, source));
                } else {
                    pending_ts.push((node, path, source));
                }
            } else if node.language == "rs" {
                if let Some(pair) = extract_rust_source_record(graph, node, &mut intern)? {
                    combined_sources.push(pair);
                }
            }
        }
        ket_core::startup_profile_span(
            "witness.scan_nodes",
            t_scan,
            &format!("ts={} py={} rs={}", pending_ts.len(), pending_py.len(), combined_sources.len()),
        );

        let t_imports = std::time::Instant::now();
        let parsed_ts = if pending_ts.is_empty() {
            Vec::new()
        } else {
            let batch_inputs: Vec<(&str, &str)> = pending_ts
                .iter()
                .map(|(_, path, src)| (*path, src.as_str()))
                .collect();
            crate::ts::relative_imports_batch(&batch_inputs)?
        };
        let parsed_py = if pending_py.is_empty() {
            Vec::new()
        } else {
            let batch_inputs: Vec<&str> = pending_py
                .iter()
                .map(|(_, _, src)| src.as_str())
                .collect();
            crate::python::imports_batch(&batch_inputs)?
        };
        ket_core::startup_profile_span("witness.imports_batch", t_imports, "");

        let t_records = std::time::Instant::now();
        if !pending_ts.is_empty() || !pending_py.is_empty() {
            let mut needed_modules: HashSet<String> = HashSet::new();
            let mut need_assets = false;
            for ((_, path, source), imports) in pending_ts.iter().zip(&parsed_ts) {
                for imp in imports {
                    if let Some(file) = relative_file(path, &imp.specifier) {
                        let stem = file.strip_suffix(".js").unwrap_or(&file);
                        let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
                        needed_modules.insert(format!("{module}__index"));
                        needed_modules.insert(module);
                    }
                }
                if !need_assets
                    && source
                        .split(['\'', '"'])
                        .skip(1)
                        .step_by(2)
                        .any(|lit| relative_file(path, lit).is_some())
                {
                    need_assets = true;
                }
            }
            for imports in &parsed_py {
                for (module, _) in imports.values() {
                    needed_modules.insert(module.replace('.', "__"));
                }
            }
            let scoped = ScopedModuleIndex::build(graph, &needed_modules, need_assets);
            let lookup = ModuleLookup::Scoped(&scoped);

            if pending_ts.len() >= 128 {
                let workers = std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(12)
                    .min(pending_ts.len());
                let paired_ts: Vec<(&SemanticNode, &str, String, Vec<crate::ts::ParsedTsImport>)> =
                    pending_ts
                        .into_iter()
                        .zip(parsed_ts)
                        .map(|((n, p, s), imp)| (n, p, s, imp))
                        .collect();
                let chunk_size = paired_ts.len().div_ceil(workers);
                let parts: Vec<(InternTable, Vec<(HotSourceRecord, EditSourceRecord)>)> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for chunk in paired_ts.chunks(chunk_size) {
                            handles.push(scope.spawn(move || {
                                let mut local_intern = InternTable::default();
                                let mut local_out = Vec::with_capacity(chunk.len());
                                for (node, path, source, imports) in chunk {
                                    local_out.push(build_ts_source_record(
                                        lookup,
                                        node,
                                        path,
                                        source,
                                        imports,
                                        &mut local_intern,
                                    ));
                                }
                                (local_intern, local_out)
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("witness ts record builder panicked"))
                            .collect()
                    });
                for (local_intern, mut local_records) in parts {
                    let remap: Vec<u32> = (0..local_intern.len())
                        .map(|idx| intern.intern(local_intern.resolve(idx as u32)))
                        .collect();
                    for (hot, edit) in &mut local_records {
                        for hc in &mut hot.cases {
                            for id in &mut hc.unbound_idents {
                                *id = remap[*id as usize];
                            }
                            hc.unbound_idents.sort_unstable();
                            hc.unbound_idents.dedup();
                        }
                        for ec in &mut edit.cases {
                            for id in &mut ec.bound_idents {
                                *id = remap[*id as usize];
                            }
                            ec.bound_idents.sort_unstable();
                            ec.bound_idents.dedup();
                        }
                    }
                    combined_sources.extend(local_records);
                }
            } else {
                for ((node, path, source), imports) in pending_ts.into_iter().zip(parsed_ts) {
                    combined_sources.push(build_ts_source_record(
                        lookup,
                        node,
                        path,
                        &source,
                        &imports,
                        &mut intern,
                    ));
                }
            }
            for ((node, path, source), imports) in pending_py.into_iter().zip(parsed_py) {
                combined_sources.push(build_py_source_record(
                    lookup,
                    node,
                    path,
                    &source,
                    &imports,
                    &mut intern,
                ));
            }
        }
        ket_core::startup_profile_span("witness.build_records", t_records, "");

        combined_sources.sort_by(|a, b| a.0.source_node_id.cmp(&b.0.source_node_id));
        let (builtin_sources, edit_sources): (Vec<_>, Vec<_>) =
            combined_sources.into_iter().unzip();

        let mut plugin_buckets = Vec::new();
        let mut plugin_ref_deps = Vec::new();
        for lang_id in active_plugin_langs {
            if let Some((bucket, deps)) = discover_plugin_bucket(registry, graph, &lang_id)? {
                plugin_buckets.push(bucket);
                plugin_ref_deps.push(deps);
            }
        }

        let mut index = Self {
            graph_merkle_root: graph.merkle_root_hex(),
            registry_fingerprints,
            intern,
            builtin_sources,
            plugin_buckets,
            edit_meta: EditMetaState::Loaded(EditMetadata {
                sources: edit_sources,
                plugin_ref_deps,
            }),
            suites: Vec::new(),
            direct_target_pairs: Vec::new(),
            rs_postings: CsrPostings::default(),
            ts_postings: CsrPostings::default(),
            py_postings: CsrPostings::default(),
            rust_stmt_self_fallback: HashMap::new(),
            watch_maps: None,
            backed: None,
        };
        index.compact_intern_if_needed();
        index.rebuild_derived();
        Ok(index)
    }

    /// Build a fresh witness index by streaming [`SemanticNode`] values one at a time while
    /// resolving cross-file symbol metadata against a file-backed [`SemanticGraph`].
    ///
    /// Never calls `graph.nodes.values()` and avoids holding all node bodies in RAM.
    pub fn build_from_streaming_nodes<F>(
        registry: &LanguageRegistry,
        file_backed_graph: &SemanticGraph,
        max_workers: usize,
        stream_nodes: F,
    ) -> Result<Self, String>
    where
        F: FnOnce(&mut dyn FnMut(SemanticNode) -> Result<(), String>) -> Result<(), String>,
    {
        let mut all_package_langs = BTreeSet::new();
        for &(id, _, _) in crate::official::LANGUAGES {
            if registry.is_package(id) {
                all_package_langs.insert(id.to_owned());
            }
        }
        let _workers = crate::official::Scope::enter_for_languages(registry, &all_package_langs)?;
        let registry_fingerprints = registry.witness_registry_fingerprints()?;
        let mut intern = InternTable::default();
        let mut combined_sources: Vec<(HotSourceRecord, EditSourceRecord)> = Vec::new();

        let t_scan = std::time::Instant::now();
        let mut pending_ts: Vec<(NodeId, String, String)> = Vec::new();
        let mut pending_py: Vec<(NodeId, String, String)> = Vec::new();
        let mut active_plugin_langs: BTreeSet<String> = BTreeSet::new();

        let mut visitor = |node: SemanticNode| -> Result<(), String> {
            if !node.kind.is_secret()
                && !node.is_opaque_scope()
                && registry.may_discover_plugin_tests(&node.language)
            {
                active_plugin_langs.insert(node.language.as_str().to_owned());
            }
            let Some(path) = node.file_path.as_deref() else {
                return Ok(());
            };
            if standalone_test(path) && node.kind == NodeKind::Asset {
                let Ok(source) = String::from_utf8(asset_bytes(&node)?) else {
                    return Ok(());
                };
                if python_file(path) {
                    pending_py.push((node.id, path.to_owned(), source));
                } else {
                    pending_ts.push((node.id, path.to_owned(), source));
                }
            } else if node.language == "rs" {
                if let Some(pair) = extract_rust_source_record(file_backed_graph, &node, &mut intern)?
                {
                    combined_sources.push(pair);
                }
            }
            Ok(())
        };
        stream_nodes(&mut visitor)?;
        ket_core::startup_profile_span(
            "witness.scan_nodes_streaming",
            t_scan,
            &format!(
                "ts={} py={} rs={}",
                pending_ts.len(),
                pending_py.len(),
                combined_sources.len()
            ),
        );

        let t_imports = std::time::Instant::now();
        let parsed_ts = if pending_ts.is_empty() {
            Vec::new()
        } else {
            let batch_inputs: Vec<(&str, &str)> = pending_ts
                .iter()
                .map(|(_, path, src)| (path.as_str(), src.as_str()))
                .collect();
            crate::ts::relative_imports_batch(&batch_inputs)?
        };
        let parsed_py = if pending_py.is_empty() {
            Vec::new()
        } else {
            let batch_inputs: Vec<&str> = pending_py
                .iter()
                .map(|(_, _, src)| src.as_str())
                .collect();
            crate::python::imports_batch(&batch_inputs)?
        };
        ket_core::startup_profile_span("witness.imports_batch", t_imports, "");

        let t_records = std::time::Instant::now();
        if !pending_ts.is_empty() || !pending_py.is_empty() {
            let mut needed_modules: HashSet<String> = HashSet::new();
            let mut need_assets = false;
            for ((_, path, source), imports) in pending_ts.iter().zip(&parsed_ts) {
                for imp in imports {
                    if let Some(file) = relative_file(path, &imp.specifier) {
                        let stem = file.strip_suffix(".js").unwrap_or(&file);
                        let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
                        needed_modules.insert(format!("{module}__index"));
                        needed_modules.insert(module);
                    }
                }
                if !need_assets
                    && source
                        .split(['\'', '"'])
                        .skip(1)
                        .step_by(2)
                        .any(|lit| relative_file(path, lit).is_some())
                {
                    need_assets = true;
                }
            }
            for imports in &parsed_py {
                for (module, _) in imports.values() {
                    needed_modules.insert(module.replace('.', "__"));
                }
            }
            let scoped =
                OwnedScopedModuleIndex::build(file_backed_graph, &needed_modules, need_assets);
            let lookup = ModuleLookup::ScopedOwned(&scoped);
            let effective_workers = max_workers.clamp(1, 12);

            if pending_ts.len() >= 128 && effective_workers > 1 {
                let workers = effective_workers.min(pending_ts.len());
                let paired_ts: Vec<(NodeId, String, String, Vec<crate::ts::ParsedTsImport>)> =
                    pending_ts
                        .into_iter()
                        .zip(parsed_ts)
                        .map(|((id, p, s), imp)| (id, p, s, imp))
                        .collect();
                let chunk_size = paired_ts.len().div_ceil(workers);
                let parts: Vec<(InternTable, Vec<(HotSourceRecord, EditSourceRecord)>)> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for chunk in paired_ts.chunks(chunk_size) {
                            handles.push(scope.spawn(move || {
                                let mut local_intern = InternTable::default();
                                let mut local_out = Vec::with_capacity(chunk.len());
                                for (node_id, path, source, imports) in chunk {
                                    local_out.push(build_ts_source_record_by_id(
                                        lookup,
                                        node_id,
                                        path,
                                        source,
                                        imports,
                                        &mut local_intern,
                                    ));
                                }
                                (local_intern, local_out)
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("witness ts record builder panicked"))
                            .collect()
                    });
                for (local_intern, mut local_records) in parts {
                    let remap: Vec<u32> = (0..local_intern.len())
                        .map(|idx| intern.intern(local_intern.resolve(idx as u32)))
                        .collect();
                    for (hot, edit) in &mut local_records {
                        for hc in &mut hot.cases {
                            for id in &mut hc.unbound_idents {
                                *id = remap[*id as usize];
                            }
                            hc.unbound_idents.sort_unstable();
                            hc.unbound_idents.dedup();
                        }
                        for ec in &mut edit.cases {
                            for id in &mut ec.bound_idents {
                                *id = remap[*id as usize];
                            }
                            ec.bound_idents.sort_unstable();
                            ec.bound_idents.dedup();
                        }
                    }
                    combined_sources.extend(local_records);
                }
            } else {
                for ((node_id, path, source), imports) in pending_ts.into_iter().zip(parsed_ts) {
                    combined_sources.push(build_ts_source_record_by_id(
                        lookup,
                        &node_id,
                        &path,
                        &source,
                        &imports,
                        &mut intern,
                    ));
                }
            }
            for ((node_id, path, source), imports) in pending_py.into_iter().zip(parsed_py) {
                combined_sources.push(build_py_source_record_by_id(
                    lookup,
                    &node_id,
                    &path,
                    &source,
                    &imports,
                    &mut intern,
                ));
            }
        }
        ket_core::startup_profile_span("witness.build_records", t_records, "");

        combined_sources.sort_by(|a, b| a.0.source_node_id.cmp(&b.0.source_node_id));
        let (builtin_sources, edit_sources): (Vec<_>, Vec<_>) =
            combined_sources.into_iter().unzip();

        let mut plugin_buckets = Vec::new();
        let mut plugin_ref_deps = Vec::new();
        for lang_id in active_plugin_langs {
            if let Some((bucket, deps)) =
                discover_plugin_bucket(registry, file_backed_graph, &lang_id)?
            {
                plugin_buckets.push(bucket);
                plugin_ref_deps.push(deps);
            }
        }

        let mut index = Self {
            graph_merkle_root: file_backed_graph.merkle_root_hex(),
            registry_fingerprints,
            intern,
            builtin_sources,
            plugin_buckets,
            edit_meta: EditMetaState::Loaded(EditMetadata {
                sources: edit_sources,
                plugin_ref_deps,
            }),
            suites: Vec::new(),
            direct_target_pairs: Vec::new(),
            rs_postings: CsrPostings::default(),
            ts_postings: CsrPostings::default(),
            py_postings: CsrPostings::default(),
            rust_stmt_self_fallback: HashMap::new(),
            watch_maps: None,
            backed: None,
        };
        index.compact_intern_if_needed();
        index.rebuild_derived();
        Ok(index)
    }

    /// Incrementally update this index from `prev_graph` to `new_graph` in `O(|diff| + |affected|)`.
    pub fn update_from_diff(
        &mut self,
        prev_graph: &SemanticGraph,
        new_graph: &SemanticGraph,
        registry: &LanguageRegistry,
    ) -> Result<WitnessIndexUpdateStats, String> {
        let new_root = new_graph.merkle_root_hex();
        let new_fps = registry.witness_registry_fingerprints()?;
        if !self.builtin_parsers_compatible(&new_fps) {
            *self = Self::build(registry, new_graph)?;
            return Ok(WitnessIndexUpdateStats {
                changed_nodes: new_graph.nodes.len(),
                reextracted_sources: self.builtin_sources.len(),
                reresolved_sources: 0,
                refreshed_plugins: self.plugin_buckets.len(),
                rebuilt_postings: true,
            });
        }

        let changed_ids = prev_graph.diff_node_ids(new_graph);
        let plugins_changed = self.registry_fingerprints != new_fps || self.has_uncacheable_plugin();
        if changed_ids.is_empty() && !plugins_changed {
            self.graph_merkle_root = new_root;
            return Ok(WitnessIndexUpdateStats::default());
        }

        if self.ensure_hot_loaded().is_err() || self.ensure_edit_metadata_loaded().is_err() {
            *self = Self::build(registry, new_graph)?;
            return Ok(WitnessIndexUpdateStats {
                changed_nodes: changed_ids.len(),
                reextracted_sources: self.builtin_sources.len(),
                reresolved_sources: 0,
                refreshed_plugins: self.plugin_buckets.len(),
                rebuilt_postings: true,
            });
        }

        let mut stats = WitnessIndexUpdateStats {
            changed_nodes: changed_ids.len(),
            ..WitnessIndexUpdateStats::default()
        };

        self.ensure_watch_maps();
        let mut sources_to_reextract: BTreeSet<NodeId> = BTreeSet::new();
        let mut sources_to_reresolve: BTreeSet<NodeId> = BTreeSet::new();
        let mut affected_plugin_langs: BTreeSet<String> = BTreeSet::new();

        for (lang_id, new_fp) in &new_fps {
            if registry.may_discover_plugin_tests(lang_id)
                && (self.registry_fingerprints.get(lang_id) != Some(new_fp)
                    || new_fp == UNCACHEABLE_FINGERPRINT)
            {
                affected_plugin_langs.insert(lang_id.clone());
            }
        }
        for lang_id in self.registry_fingerprints.keys() {
            if !new_fps.contains_key(lang_id) {
                affected_plugin_langs.insert(lang_id.clone());
            }
        }

        {
            let watch = self.watch_maps.as_ref().unwrap();
            for cid in &changed_ids {
                let old_node = prev_graph.get_node_arc(cid);
                let new_node = new_graph.get_node_arc(cid);

                if self.has_builtin_source(cid)
                    || new_node.as_deref().is_some_and(is_potential_builtin_source)
                {
                    sources_to_reextract.insert(cid.clone());
                }

                if let Some(deps) = watch.rust_sources_by_body_ref.get(cid) {
                    for src_id in deps {
                        sources_to_reextract.insert(src_id.clone());
                    }
                }

                for node_opt in [old_node.as_deref(), new_node.as_deref()] {
                    let Some(node) = node_opt else {
                        continue;
                    };
                    if let Some(ts_srcs) = watch.ts_sources_by_watch_module.get(node.module.as_str()) {
                        for src_id in ts_srcs {
                            sources_to_reresolve.insert(src_id.clone());
                        }
                    }
                    if node.module == "__assets__" {
                        if let Some(ts_srcs) = watch.ts_sources_by_asset_name.get(&node.name) {
                            for src_id in ts_srcs {
                                sources_to_reresolve.insert(src_id.clone());
                            }
                        }
                    }
                    if let Some(py_srcs) = watch
                        .py_sources_by_watch_symbol
                        .get(&(node.module.as_str().to_owned(), node.name.clone()))
                    {
                        for src_id in py_srcs {
                            sources_to_reresolve.insert(src_id.clone());
                        }
                    }
                    if registry.may_discover_plugin_tests(&node.language) {
                        affected_plugin_langs.insert(node.language.as_str().to_owned());
                    }
                }

                if let Some(langs) = watch.plugin_langs_by_ref_dep.get(cid) {
                    for lang_id in langs {
                        affected_plugin_langs.insert(lang_id.clone());
                    }
                }
            }
        }

        for id in &sources_to_reextract {
            sources_to_reresolve.remove(id);
        }
        sources_to_reresolve.retain(|id| self.has_builtin_source(id));

        let mut any_index_changed = false;

        if !sources_to_reextract.is_empty()
            || !sources_to_reresolve.is_empty()
            || !affected_plugin_langs.is_empty()
        {
            let _workers = crate::official::Scope::enter(registry, new_graph)?;

            if !sources_to_reextract.is_empty() {
                stats.reextracted_sources = sources_to_reextract.len();
                let mut replacements: BTreeMap<NodeId, Option<(HotSourceRecord, EditSourceRecord)>> =
                    BTreeMap::new();
                let mut pending_ts: Vec<(&SemanticNode, &str, String)> = Vec::new();
                let mut pending_py: Vec<(&SemanticNode, &str, String)> = Vec::new();

                for src_id in &sources_to_reextract {
                    let Some(node) = new_graph.get_node(src_id) else {
                        replacements.insert(src_id.clone(), None);
                        continue;
                    };
                    let Some(path) = node.file_path.as_deref() else {
                        replacements.insert(src_id.clone(), None);
                        continue;
                    };
                    if standalone_test(path) && node.kind == NodeKind::Asset {
                        let Ok(source) = String::from_utf8(asset_bytes(node)?) else {
                            replacements.insert(src_id.clone(), None);
                            continue;
                        };
                        if python_file(path) {
                            pending_py.push((node, path, source));
                        } else {
                            pending_ts.push((node, path, source));
                        }
                    } else if node.language == "rs" {
                        let rec = extract_rust_source_record(new_graph, node, &mut self.intern)?;
                        replacements.insert(src_id.clone(), rec);
                    } else {
                        replacements.insert(src_id.clone(), None);
                    }
                }

                if !pending_ts.is_empty() {
                    let batch_inputs: Vec<(&str, &str)> = pending_ts
                        .iter()
                        .map(|(_, path, src)| (*path, src.as_str()))
                        .collect();
                    let parsed_batches = crate::ts::relative_imports_batch(&batch_inputs)?;
                    for ((node, path, source), imports) in pending_ts.into_iter().zip(parsed_batches)
                    {
                        let rec = build_ts_source_record(
                            ModuleLookup::Graph(new_graph),
                            node,
                            path,
                            &source,
                            &imports,
                            &mut self.intern,
                        );
                        replacements.insert(node.id.clone(), Some(rec));
                    }
                }

                if !pending_py.is_empty() {
                    let batch_inputs: Vec<&str> = pending_py
                        .iter()
                        .map(|(_, _, src)| src.as_str())
                        .collect();
                    let parsed_batches = crate::python::imports_batch(&batch_inputs)?;
                    for ((node, path, source), imports) in pending_py.into_iter().zip(parsed_batches)
                    {
                        let rec = build_py_source_record(
                            ModuleLookup::Graph(new_graph),
                            node,
                            path,
                            &source,
                            &imports,
                            &mut self.intern,
                        );
                        replacements.insert(node.id.clone(), Some(rec));
                    }
                }

                let EditMetaState::Loaded(ref mut edit_meta) = self.edit_meta else {
                    unreachable!("edit metadata was loaded above");
                };
                let mut updated_hot =
                    Vec::with_capacity(self.builtin_sources.len() + replacements.len());
                let mut updated_edit =
                    Vec::with_capacity(edit_meta.sources.len() + replacements.len());
                let mut old_iter = self
                    .builtin_sources
                    .drain(..)
                    .zip(edit_meta.sources.drain(..))
                    .peekable();

                for (id, repl) in replacements {
                    while let Some((existing_hot, _)) = old_iter.peek() {
                        if existing_hot.source_node_id < id {
                            let (h, e) = old_iter.next().unwrap();
                            updated_hot.push(h);
                            updated_edit.push(e);
                        } else {
                            break;
                        }
                    }
                    let old = if old_iter
                        .peek()
                        .is_some_and(|(h, _)| h.source_node_id == id)
                    {
                        old_iter.next()
                    } else {
                        None
                    };
                    if old != repl {
                        any_index_changed = true;
                    }
                    if let Some((h, e)) = repl {
                        updated_hot.push(h);
                        updated_edit.push(e);
                    }
                }
                for (h, e) in old_iter {
                    updated_hot.push(h);
                    updated_edit.push(e);
                }
                self.builtin_sources = updated_hot;
                edit_meta.sources = updated_edit;
            }

            if !sources_to_reresolve.is_empty() {
                stats.reresolved_sources = sources_to_reresolve.len();
                let EditMetaState::Loaded(ref mut edit_meta) = self.edit_meta else {
                    unreachable!("edit metadata was loaded above");
                };
                for src_id in &sources_to_reresolve {
                    if let Ok(idx) = self
                        .builtin_sources
                        .binary_search_by(|r| r.source_node_id.as_str().cmp(src_id.as_str()))
                    {
                        let changed = reresolve_source_record(
                            &mut self.builtin_sources[idx],
                            &mut edit_meta.sources[idx],
                            new_graph,
                            &self.intern,
                        );
                        if changed {
                            any_index_changed = true;
                        }
                    }
                }
            }

            if !affected_plugin_langs.is_empty() {
                stats.refreshed_plugins = affected_plugin_langs.len();
                let EditMetaState::Loaded(ref mut edit_meta) = self.edit_meta else {
                    unreachable!("edit metadata was loaded above");
                };
                for lang_id in affected_plugin_langs {
                    let has_visible_nodes = new_graph.nodes.values().any(|n| {
                        n.language == lang_id && !n.kind.is_secret() && !n.is_opaque_scope()
                    });
                    let next_bucket =
                        if has_visible_nodes && registry.may_discover_plugin_tests(&lang_id) {
                            discover_plugin_bucket(registry, new_graph, &lang_id)?
                        } else {
                            None
                        };
                    match self
                        .plugin_buckets
                        .binary_search_by(|b| b.lang_id.as_str().cmp(lang_id.as_str()))
                    {
                        Ok(idx) => {
                            if let Some((bucket, deps)) = next_bucket {
                                if self.plugin_buckets[idx] != bucket
                                    || edit_meta.plugin_ref_deps[idx] != deps
                                {
                                    self.plugin_buckets[idx] = bucket;
                                    edit_meta.plugin_ref_deps[idx] = deps;
                                    any_index_changed = true;
                                }
                            } else {
                                self.plugin_buckets.remove(idx);
                                edit_meta.plugin_ref_deps.remove(idx);
                                any_index_changed = true;
                            }
                        }
                        Err(insert_idx) => {
                            if let Some((bucket, deps)) = next_bucket {
                                self.plugin_buckets.insert(insert_idx, bucket);
                                edit_meta.plugin_ref_deps.insert(insert_idx, deps);
                                any_index_changed = true;
                            }
                        }
                    }
                }
            }
        }

        self.graph_merkle_root = new_root;
        self.registry_fingerprints = new_fps;
        if any_index_changed {
            self.watch_maps = None;
            self.rebuild_derived();
            stats.rebuilt_postings = true;
        }
        Ok(stats)
    }

    /// Return the exact ordered discovered witness summaries targeting `node` in `graph` using
    /// bounded file-backed block reads when backed on disk.
    pub fn witnesses_for_node_owned(
        &self,
        graph: &SemanticGraph,
        node: &SemanticNode,
    ) -> Result<Vec<WitnessSummaryOwned>, String> {
        self.witnesses_for_parts_owned(graph, &node.id, &node.language, &node.name, &node.kind)
    }

    /// Return the exact ordered discovered witness summaries targeting lightweight `meta` in
    /// `graph` without decoding heavy node bodies.
    pub fn witnesses_for_node_meta_owned(
        &self,
        graph: &SemanticGraph,
        meta: &SemanticNodeMeta,
    ) -> Result<Vec<WitnessSummaryOwned>, String> {
        self.witnesses_for_parts_owned(graph, &meta.id, &meta.language, &meta.name, &meta.kind)
    }

    fn witnesses_for_parts_owned(
        &self,
        graph: &SemanticGraph,
        node_id: &str,
        language: &str,
        name: &str,
        kind: &NodeKind,
    ) -> Result<Vec<WitnessSummaryOwned>, String> {
        if let Some(ref backed) = self.backed {
            return backed.witnesses_for_parts_owned(graph, node_id, language, name, kind);
        }
        let mut matched: Vec<u32> = Vec::new();
        self.collect_matching_suite_indices_for_parts(
            graph,
            node_id,
            language,
            name,
            kind,
            &mut matched,
        );
        Ok(matched
            .into_iter()
            .map(|idx| {
                let s = self.summary_ref(idx);
                WitnessSummaryOwned {
                    id: s.id.to_owned(),
                    description: s.description.to_owned(),
                    kind: s.kind,
                    status: s.status,
                }
            })
            .collect())
    }

    fn materialize_from_backed(backed: &v3::BackedWitnessIndex) -> Result<Self, String> {
        let is_v4 = backed.format_version >= v3::WITNESS_INDEX_FORMAT_VERSION_V4;
        let edit_source = DeferredEditSource::File {
            path: backed.path().to_path_buf(),
            offset: backed.edit_v2.file_offset,
            compressed_len: backed.edit_v2.comp_len as usize,
            uncompressed_len: backed.edit_v2.uncomp_len as usize,
            sha512: backed.edit_v2.sha512,
            is_v4,
        };
        if is_v4 {
            let (intern, builtin_sources, plugin_buckets) = backed.materialize_v4_hot()?;
            let mut index = Self {
                graph_merkle_root: backed.graph_merkle_root.clone(),
                registry_fingerprints: backed.registry_fingerprints.clone(),
                intern,
                builtin_sources,
                plugin_buckets,
                edit_meta: EditMetaState::Deferred(edit_source),
                suites: Vec::new(),
                direct_target_pairs: Vec::new(),
                rs_postings: CsrPostings::default(),
                ts_postings: CsrPostings::default(),
                py_postings: CsrPostings::default(),
                rust_stmt_self_fallback: HashMap::new(),
                watch_maps: None,
                backed: None,
            };
            index.rebuild_derived();
            return Ok(index);
        }
        let hot_v2 = backed
            .hot_v2
            .ok_or_else(|| "Legacy witness v3 missing hot_v2 section".to_string())?;
        let hot_comp = backed.read_hot_v2_compressed()?;
        let hdr = ParsedHeader {
            hot_comp_len: hot_v2.comp_len as usize,
            hot_uncomp_len: hot_v2.uncomp_len as usize,
            hot_sha512: hot_v2.sha512,
            edit_comp_len: backed.edit_v2.comp_len as usize,
            edit_uncomp_len: backed.edit_v2.uncomp_len as usize,
            edit_sha512: backed.edit_v2.sha512,
        };
        Self::decode_hot_section_from_compressed_with_hasher(
            &hdr,
            &hot_comp,
            edit_source,
            |data| Sha512::digest(data).into(),
        )
    }

    fn ensure_hot_loaded(&mut self) -> Result<(), String> {
        let Some(backed) = self.backed.take() else {
            return Ok(());
        };
        match Self::materialize_from_backed(&backed) {
            Ok(loaded) => {
                *self = loaded;
                Ok(())
            }
            Err(e) => {
                self.backed = Some(backed);
                Err(e)
            }
        }
    }

    /// Return the exact ordered discovered witness summaries targeting `node` in `graph`.
    pub fn witnesses_for_node<'a>(
        &'a self,
        graph: &SemanticGraph,
        node: &SemanticNode,
    ) -> Vec<WitnessSummaryRef<'a>> {
        if let Some(ref backed) = self.backed {
            let hot = backed.legacy_hot_fallback.get_or_init(|| {
                Box::new(Self::materialize_from_backed(backed).unwrap_or_default())
            });
            return hot.witnesses_for_node(graph, node);
        }
        let mut matched: Vec<u32> = Vec::new();
        self.collect_matching_suite_indices(graph, node, &mut matched);
        matched
            .into_iter()
            .map(|idx| self.summary_ref(idx))
            .collect()
    }

    /// Return deduplicated, canonical-order witnesses matching any node in `nodes`,
    /// with on-demand expanded `target_nodes`.
    pub fn expanded_witnesses_for_nodes(
        &self,
        graph: &SemanticGraph,
        nodes: &[&SemanticNode],
    ) -> Vec<ExpandedWitnessSummary> {
        let metas: Vec<SemanticNodeMeta> = nodes
            .iter()
            .map(|n| SemanticNodeMeta::from_node(n))
            .collect();
        let meta_refs: Vec<&SemanticNodeMeta> = metas.iter().collect();
        self.expanded_witnesses_for_node_metas(graph, &meta_refs)
    }

    /// Return deduplicated, canonical-order witnesses matching any node in `metas`,
    /// expanding `target_nodes` via bounded block reads and lightweight metadata without
    /// materializing `hot_v2` or decoding heavy node bodies.
    pub fn expanded_witnesses_for_node_metas(
        &self,
        graph: &SemanticGraph,
        metas: &[&SemanticNodeMeta],
    ) -> Vec<ExpandedWitnessSummary> {
        if let Some(ref backed) = self.backed {
            if let Ok(Some(expanded)) = backed.expanded_witnesses_for_node_metas(graph, metas) {
                return expanded;
            }
            return Self::materialize_from_backed(backed)
                .map_or_default(|m| m.expanded_witnesses_for_node_metas(graph, metas));
        }
        let mut matched_set: BTreeSet<u32> = BTreeSet::new();
        let mut tmp: Vec<u32> = Vec::new();
        for &meta in metas {
            tmp.clear();
            self.collect_matching_suite_indices_for_parts(
                graph,
                &meta.id,
                &meta.language,
                &meta.name,
                &meta.kind,
                &mut tmp,
            );
            matched_set.extend(tmp.iter().copied());
        }
        matched_set
            .into_iter()
            .map(|idx| self.expand_suite(graph, idx))
            .collect()
    }

    /// Return all discovered witnesses with expanded `target_nodes` in canonical order.
    pub fn expand_all(&self, graph: &SemanticGraph) -> Vec<ExpandedWitnessSummary> {
        if let Some(ref backed) = self.backed {
            return Self::materialize_from_backed(backed)
                .map_or_default(|m| m.expand_all(graph));
        }
        (0..self.suites.len() as u32)
            .map(|idx| self.expand_suite(graph, idx))
            .collect()
    }

    /// Count discovered witnesses matching the explore summary filter and optional ACL predicate
    /// without expanding quadratic `target_nodes` vectors.
    pub fn count_visible_suites<P>(
        &self,
        graph: &SemanticGraph,
        matching_nodes: Option<&[&SemanticNode]>,
        is_denied: Option<P>,
    ) -> (usize, bool)
    where
        P: Fn(&SemanticNode) -> bool,
    {
        if let Some(ref backed) = self.backed {
            return Self::materialize_from_backed(backed)
                .map_or((0, false), |m| m.count_visible_suites(graph, matching_nodes, is_denied));
        }
        match (matching_nodes, is_denied) {
            (None, None) => {
                let mut count = 0usize;
                for idx in 0..self.suites.len() as u32 {
                    if self.suite_has_any_live_or_empty_target(graph, idx) {
                        count += 1;
                    }
                }
                (count, false)
            }
            (Some(nodes), None) => {
                let mut matched_set: HashSet<u32> = HashSet::new();
                let mut tmp: Vec<u32> = Vec::new();
                for &node in nodes {
                    tmp.clear();
                    self.collect_matching_suite_indices(graph, node, &mut tmp);
                    matched_set.extend(tmp.iter().copied());
                }
                (matched_set.len(), false)
            }
            (None, Some(check_denied)) => {
                let mut count = 0usize;
                let mut any_denied = false;
                for idx in 0..self.suites.len() as u32 {
                    if self.suite_has_denied_target(graph, idx, &check_denied) {
                        any_denied = true;
                    } else if self.suite_has_any_live_or_empty_target(graph, idx) {
                        count += 1;
                    }
                }
                (count, any_denied)
            }
            (Some(nodes), Some(check_denied)) => {
                let mut matched_set: HashSet<u32> = HashSet::new();
                let mut tmp: Vec<u32> = Vec::new();
                for &node in nodes {
                    tmp.clear();
                    self.collect_matching_suite_indices(graph, node, &mut tmp);
                    matched_set.extend(tmp.iter().copied());
                }
                let mut count = 0usize;
                let mut any_denied = false;
                for idx in matched_set {
                    if self.suite_has_denied_target(graph, idx, &check_denied) {
                        any_denied = true;
                    } else {
                        count += 1;
                    }
                }
                if !any_denied {
                    for idx in 0..self.suites.len() as u32 {
                        if self.suite_has_denied_target(graph, idx, &check_denied) {
                            any_denied = true;
                            break;
                        }
                    }
                }
                (count, any_denied)
            }
        }
    }

    /// Count discovered witnesses matching the explore summary filter and optional ACL predicate
    /// using lightweight [`SemanticNodeMeta`] without decoding heavy node bodies.
    pub fn count_visible_suites_meta<P>(
        &self,
        graph: &SemanticGraph,
        matching_metas: Option<&[&SemanticNodeMeta]>,
        is_denied: Option<P>,
    ) -> (usize, bool)
    where
        P: Fn(&SemanticNodeMeta) -> bool,
    {
        if let Some(ref backed) = self.backed {
            return Self::materialize_from_backed(backed).map_or((0, false), |m| {
                m.count_visible_suites_meta(graph, matching_metas, is_denied)
            });
        }
        match (matching_metas, is_denied) {
            (None, None) => {
                let mut count = 0usize;
                for idx in 0..self.suites.len() as u32 {
                    if self.suite_has_any_live_or_empty_target(graph, idx) {
                        count += 1;
                    }
                }
                (count, false)
            }
            (Some(metas), None) => {
                let mut matched_set: HashSet<u32> = HashSet::new();
                let mut tmp: Vec<u32> = Vec::new();
                for &meta in metas {
                    tmp.clear();
                    self.collect_matching_suite_indices_for_parts(
                        graph,
                        &meta.id,
                        &meta.language,
                        &meta.name,
                        &meta.kind,
                        &mut tmp,
                    );
                    matched_set.extend(tmp.iter().copied());
                }
                (matched_set.len(), false)
            }
            (None, Some(check_denied)) => {
                let mut count = 0usize;
                let mut any_denied = false;
                for idx in 0..self.suites.len() as u32 {
                    if self.suite_has_denied_target_meta(graph, idx, &check_denied) {
                        any_denied = true;
                    } else if self.suite_has_any_live_or_empty_target(graph, idx) {
                        count += 1;
                    }
                }
                (count, any_denied)
            }
            (Some(metas), Some(check_denied)) => {
                let mut matched_set: HashSet<u32> = HashSet::new();
                let mut tmp: Vec<u32> = Vec::new();
                for &meta in metas {
                    tmp.clear();
                    self.collect_matching_suite_indices_for_parts(
                        graph,
                        &meta.id,
                        &meta.language,
                        &meta.name,
                        &meta.kind,
                        &mut tmp,
                    );
                    matched_set.extend(tmp.iter().copied());
                }
                let mut count = 0usize;
                let mut any_denied = false;
                for idx in matched_set {
                    if self.suite_has_denied_target_meta(graph, idx, &check_denied) {
                        any_denied = true;
                    } else {
                        count += 1;
                    }
                }
                if !any_denied {
                    for idx in 0..self.suites.len() as u32 {
                        if self.suite_has_denied_target_meta(graph, idx, &check_denied) {
                            any_denied = true;
                            break;
                        }
                    }
                }
                (count, any_denied)
            }
        }
    }

    fn suite_has_any_live_or_empty_target(&self, graph: &SemanticGraph, suite_idx: u32) -> bool {
        match self.suites[suite_idx as usize] {
            SuiteRef::Builtin {
                source_idx,
                case_idx,
            } => {
                let src = &self.builtin_sources[source_idx as usize];
                let case = &src.cases[case_idx as usize];
                let lang_str = src.language.as_str();
                if case
                    .resolved_direct_targets
                    .iter()
                    .any(|tid| graph.nodes.contains_key(tid))
                {
                    return true;
                }
                let mut any_unbound_live = false;
                for &ident_id in &case.unbound_idents {
                    let ident = self.intern.resolve(ident_id);
                    graph.visit_node_metas_by_name(ident, |symbol| {
                        if symbol.language == lang_str {
                            any_unbound_live = true;
                        }
                    });
                    if any_unbound_live {
                        return true;
                    }
                }
                if case.resolved_direct_targets.is_empty() {
                    return !case.self_if_targets_empty
                        || graph.nodes.contains_key(&src.source_node_id);
                }
                false
            }
            SuiteRef::Plugin {
                bucket_idx,
                case_idx,
            } => {
                let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                w.target_nodes.is_empty()
                    || w.target_nodes.iter().any(|tid| graph.nodes.contains_key(tid))
            }
        }
    }

    fn suite_has_denied_target_meta<P>(
        &self,
        graph: &SemanticGraph,
        suite_idx: u32,
        check_denied: &P,
    ) -> bool
    where
        P: Fn(&SemanticNodeMeta) -> bool,
    {
        match self.suites[suite_idx as usize] {
            SuiteRef::Builtin {
                source_idx,
                case_idx,
            } => {
                let src = &self.builtin_sources[source_idx as usize];
                let case = &src.cases[case_idx as usize];
                let lang_str = src.language.as_str();
                let mut any_target = !case.resolved_direct_targets.is_empty();
                for tid in &case.resolved_direct_targets {
                    if let Some(meta) = graph.get_node_meta(tid) {
                        if check_denied(&meta) {
                            return true;
                        }
                    }
                }
                let mut denied = false;
                for &ident_id in &case.unbound_idents {
                    let ident = self.intern.resolve(ident_id);
                    graph.visit_node_metas_by_name(ident, |symbol| {
                        if symbol.language == lang_str {
                            any_target = true;
                            if check_denied(symbol) {
                                denied = true;
                            }
                        }
                    });
                    if denied {
                        return true;
                    }
                }
                if case.self_if_targets_empty && !any_target {
                    if let Some(meta) = graph.get_node_meta(&src.source_node_id) {
                        return check_denied(&meta);
                    }
                }
                false
            }
            SuiteRef::Plugin {
                bucket_idx,
                case_idx,
            } => {
                let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                w.target_nodes
                    .iter()
                    .any(|tid| graph.get_node_meta(tid).is_some_and(|m| check_denied(&m)))
            }
        }
    }

    fn suite_has_denied_target<P>(
        &self,
        graph: &SemanticGraph,
        suite_idx: u32,
        check_denied: &P,
    ) -> bool
    where
        P: Fn(&SemanticNode) -> bool,
    {
        match self.suites[suite_idx as usize] {
            SuiteRef::Builtin {
                source_idx,
                case_idx,
            } => {
                let src = &self.builtin_sources[source_idx as usize];
                let case = &src.cases[case_idx as usize];
                let lang_str = src.language.as_str();
                let mut any_target = !case.resolved_direct_targets.is_empty();
                for tid in &case.resolved_direct_targets {
                    if let Some(node) = graph.get_node_arc(tid) {
                        if check_denied(&node) {
                            return true;
                        }
                    }
                }
                let mut denied = false;
                for &ident_id in &case.unbound_idents {
                    let ident = self.intern.resolve(ident_id);
                    graph.visit_nodes_by_name(ident, |symbol| {
                        if symbol.language == lang_str {
                            any_target = true;
                            if check_denied(symbol) {
                                denied = true;
                            }
                        }
                    });
                    if denied {
                        return true;
                    }
                }
                if case.self_if_targets_empty && !any_target {
                    if let Some(node) = graph.get_node_arc(&src.source_node_id) {
                        return check_denied(&node);
                    }
                }
                false
            }
            SuiteRef::Plugin {
                bucket_idx,
                case_idx,
            } => {
                let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                w.target_nodes
                    .iter()
                    .any(|tid| graph.get_node_arc(tid).is_some_and(|n| check_denied(&n)))
            }
        }
    }

    /// Release in-memory witness tables after successfully persisting a v3 file to `path`,
    /// switching this index to file-backed positional block reads.
    pub fn defer_edit_metadata_to_file(&mut self, path: &Path, encoded_bytes: &[u8]) {
        self.defer_edit_metadata_to_file_with_hasher(path, encoded_bytes, |data| {
            Sha512::digest(data).into()
        });
    }

    pub fn defer_edit_metadata_to_file_with_hasher(
        &mut self,
        path: &Path,
        encoded_bytes: &[u8],
        sha512: fn(&[u8]) -> [u8; 64],
    ) {
        if let Ok(backed) = v3::open_v3_file(path, sha512) {
            if backed.graph_merkle_root == self.graph_merkle_root {
                let edit_source = DeferredEditSource::File {
                    path: path.to_path_buf(),
                    offset: backed.edit_v2.file_offset,
                    compressed_len: backed.edit_v2.comp_len as usize,
                    uncompressed_len: backed.edit_v2.uncomp_len as usize,
                    sha512: backed.edit_v2.sha512,
                    is_v4: backed.format_version >= v3::WITNESS_INDEX_FORMAT_VERSION_V4,
                };
                *self = Self {
                    graph_merkle_root: backed.graph_merkle_root.clone(),
                    registry_fingerprints: backed.registry_fingerprints.clone(),
                    intern: InternTable::default(),
                    builtin_sources: Vec::new(),
                    plugin_buckets: Vec::new(),
                    edit_meta: EditMetaState::Deferred(edit_source),
                    suites: Vec::new(),
                    direct_target_pairs: Vec::new(),
                    rs_postings: CsrPostings::default(),
                    ts_postings: CsrPostings::default(),
                    py_postings: CsrPostings::default(),
                    rust_stmt_self_fallback: HashMap::new(),
                    watch_maps: None,
                    backed: Some(backed),
                };
                return;
            }
        }
        if encoded_bytes.len() < HEADER_LEN {
            return;
        }
        let Ok(hdr) = parse_header(&encoded_bytes[..HEADER_LEN], encoded_bytes.len() as u64) else {
            return;
        };
        self.edit_meta = EditMetaState::Deferred(DeferredEditSource::File {
            path: path.to_path_buf(),
            offset: (HEADER_LEN + hdr.hot_comp_len) as u64,
            compressed_len: hdr.edit_comp_len,
            uncompressed_len: hdr.edit_uncomp_len,
            sha512: hdr.edit_sha512,
            is_v4: false,
        });
        self.watch_maps = None;
    }

    /// Encode this index into a v4 compact file-backed sectioned `zstd`-compressed binary envelope
    /// where the header, every block, and the full file are protected by `SHA-512`.
    pub fn encode_binary(&mut self) -> Result<Vec<u8>, String> {
        self.encode_binary_with_hasher(|data| Sha512::digest(data).into())
    }

    /// Encode this index into a v4 compact file-backed sectioned binary envelope using a
    /// caller-provided FIPS 180-4 SHA-512 function.
    pub fn encode_binary_with_hasher(
        &mut self,
        sha512: fn(&[u8]) -> [u8; 64],
    ) -> Result<Vec<u8>, String> {
        self.ensure_hot_loaded()?;
        self.ensure_edit_metadata_loaded()?;
        if self.compact_intern_if_needed() {
            self.rebuild_derived();
        }
        let edit_payload = self.encode_edit_section_v4()?;

        let mut suites_data: Vec<v3::SuiteInputV4> = Vec::with_capacity(self.suites.len());
        for &sref in &self.suites {
            match sref {
                SuiteRef::Builtin {
                    source_idx,
                    case_idx,
                } => {
                    let src = &self.builtin_sources[source_idx as usize];
                    let case = &src.cases[case_idx as usize];
                    let fallback_ident_ids =
                        if case.self_if_targets_empty && case.resolved_direct_targets.is_empty() {
                            case.unbound_idents.clone()
                        } else {
                            Vec::new()
                        };
                    suites_data.push(v3::SuiteInputV4 {
                        id: case.id.clone(),
                        description: case.description.clone(),
                        self_fallback_ident_ids: fallback_ident_ids,
                        lang: Some(src.language),
                        self_if_empty_source: case
                            .self_if_targets_empty
                            .then(|| src.source_node_id.clone()),
                        direct_targets: case.resolved_direct_targets.clone(),
                        unbound_ident_ids: case.unbound_idents.clone(),
                    });
                }
                SuiteRef::Plugin {
                    bucket_idx,
                    case_idx,
                } => {
                    let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                    suites_data.push(v3::SuiteInputV4 {
                        id: w.id.clone(),
                        description: w.description.clone(),
                        self_fallback_ident_ids: Vec::new(),
                        lang: None,
                        self_if_empty_source: None,
                        direct_targets: w.target_nodes.clone(),
                        unbound_ident_ids: Vec::new(),
                    });
                }
            }
        }

        let intern_len = self.intern.sorted_len();
        let mut ident_postings: Vec<v3::IdentPostingSlice<'_>> = Vec::new();
        for idx in 0..intern_len {
            let id_u32 = idx as u32;
            let rs = self.rs_postings.slice(id_u32);
            let ts = self.ts_postings.slice(id_u32);
            let py = self.py_postings.slice(id_u32);
            if !rs.is_empty() || !ts.is_empty() || !py.is_empty() {
                ident_postings.push((self.intern.sorted_str(idx), rs, ts, py));
            }
        }

        v3::encode_v4_binary(
            &self.graph_merkle_root,
            &self.registry_fingerprints,
            &self.rust_stmt_self_fallback,
            &self.intern,
            &self.builtin_sources,
            &self.plugin_buckets,
            &suites_data,
            &self.direct_target_pairs,
            &ident_postings,
            &edit_payload,
            sha512,
        )
    }

    #[cfg(test)]
    fn encode_binary_v3(&mut self) -> Result<Vec<u8>, String> {
        self.ensure_hot_loaded()?;
        self.ensure_edit_metadata_loaded()?;
        if self.compact_intern_if_needed() {
            self.rebuild_derived();
        }
        let hot_payload = self.encode_hot_section()?;
        let edit_payload = self.encode_edit_section()?;

        let mut suites_data: Vec<v3::SuiteInputV3> = Vec::with_capacity(self.suites.len());
        for &sref in &self.suites {
            match sref {
                SuiteRef::Builtin {
                    source_idx,
                    case_idx,
                } => {
                    let src = &self.builtin_sources[source_idx as usize];
                    let case = &src.cases[case_idx as usize];
                    let unbound_idents: Vec<String> = case
                        .unbound_idents
                        .iter()
                        .map(|&id| self.intern.resolve(id).to_owned())
                        .collect();
                    let fallback_idents =
                        if case.self_if_targets_empty && case.resolved_direct_targets.is_empty() {
                            unbound_idents.clone()
                        } else {
                            Vec::new()
                        };
                    suites_data.push(v3::SuiteInputV3 {
                        id: case.id.clone(),
                        description: case.description.clone(),
                        self_fallback_idents: fallback_idents,
                        lang: Some(src.language),
                        self_if_empty_source: case
                            .self_if_targets_empty
                            .then(|| src.source_node_id.clone()),
                        direct_targets: case.resolved_direct_targets.clone(),
                        unbound_idents,
                    });
                }
                SuiteRef::Plugin {
                    bucket_idx,
                    case_idx,
                } => {
                    let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                    suites_data.push(v3::SuiteInputV3 {
                        id: w.id.clone(),
                        description: w.description.clone(),
                        self_fallback_idents: Vec::new(),
                        lang: None,
                        self_if_empty_source: None,
                        direct_targets: w.target_nodes.clone(),
                        unbound_idents: Vec::new(),
                    });
                }
            }
        }

        let intern_len = self.intern.sorted_len();
        let mut ident_postings: Vec<v3::IdentPostingSlice<'_>> = Vec::new();
        for idx in 0..intern_len {
            let id_u32 = idx as u32;
            let rs = self.rs_postings.slice(id_u32);
            let ts = self.ts_postings.slice(id_u32);
            let py = self.py_postings.slice(id_u32);
            if !rs.is_empty() || !ts.is_empty() || !py.is_empty() {
                ident_postings.push((self.intern.sorted_str(idx), rs, ts, py));
            }
        }

        v3::encode_v3_binary(
            &self.graph_merkle_root,
            &self.registry_fingerprints,
            &self.rust_stmt_self_fallback,
            &suites_data,
            &self.direct_target_pairs,
            &ident_postings,
            &hot_payload,
            &edit_payload,
            |data| Sha512::digest(data).into(),
        )
    }

    #[cfg(test)]
    fn encode_binary_v2(&mut self) -> Result<Vec<u8>, String> {
        self.ensure_hot_loaded()?;
        self.ensure_edit_metadata_loaded()?;
        if self.compact_intern_if_needed() {
            self.rebuild_derived();
        }
        let hot_payload = self.encode_hot_section()?;
        let edit_payload = self.encode_edit_section()?;

        if hot_payload.len() > MAX_UNCOMPRESSED_BYTES
            || edit_payload.len() > MAX_UNCOMPRESSED_BYTES
        {
            return Err("Witness index payload exceeds maximum uncompressed size limit".into());
        }

        let hot_compressed = zstd::stream::encode_all(hot_payload.as_slice(), ZSTD_LEVEL)
            .map_err(|e| format!("Failed to compress witness index hot section: {e}"))?;
        let edit_compressed = zstd::stream::encode_all(edit_payload.as_slice(), ZSTD_LEVEL)
            .map_err(|e| format!("Failed to compress witness index edit section: {e}"))?;

        let hot_sha512: [u8; 64] = Sha512::digest(&hot_compressed).into();
        let edit_sha512: [u8; 64] = Sha512::digest(&edit_compressed).into();

        let total = HEADER_LEN + hot_compressed.len() + edit_compressed.len();
        if total > MAX_ENCODED_BYTES {
            return Err("Encoded witness index exceeds maximum file size limit".into());
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&WITNESS_INDEX_FORMAT_VERSION_V2.to_le_bytes());
        out.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
        out.extend_from_slice(&(hot_compressed.len() as u64).to_le_bytes());
        out.extend_from_slice(&(hot_payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&hot_sha512);
        out.extend_from_slice(&(edit_compressed.len() as u64).to_le_bytes());
        out.extend_from_slice(&(edit_payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&edit_sha512);
        out.extend_from_slice(&hot_compressed);
        out.extend_from_slice(&edit_compressed);
        Ok(out)
    }

    /// Decode and strictly validate a persisted witness index directly from a file on disk.
    /// For v3 files, opens a verified file-backed index without decompressing hot or edit tables;
    /// for legacy v2 files, reads and decompresses the hot section while deferring edit metadata.
    pub fn decode_binary_file(path: &Path) -> Result<Self, String> {
        Self::decode_binary_file_with_hasher(path, |data| Sha512::digest(data).into())
    }

    /// Decode and strictly validate a persisted witness index from disk using a caller-provided
    /// FIPS 180-4 SHA-512 function.
    pub fn decode_binary_file_with_hasher(
        path: &Path,
        sha512: fn(&[u8]) -> [u8; 64],
    ) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let file_len = file.metadata().map_err(|e| e.to_string())?.len();
        if file_len < 16 || file_len > MAX_ENCODED_BYTES as u64 {
            return Err("Invalid witness index file size".into());
        }
        let mut probe = [0u8; 12];
        file.read_exact(&mut probe).map_err(|e| e.to_string())?;
        if &probe[..8] != MAGIC {
            return Err("Invalid witness index magic".into());
        }
        let format_version = u32::from_le_bytes(probe[8..12].try_into().unwrap());
        if format_version == v3::WITNESS_INDEX_FORMAT_VERSION_V3
            || format_version == v3::WITNESS_INDEX_FORMAT_VERSION_V4
        {
            drop(file);
            let backed = v3::open_v3_file(path, sha512)?;
            let edit_source = DeferredEditSource::File {
                path: path.to_path_buf(),
                offset: backed.edit_v2.file_offset,
                compressed_len: backed.edit_v2.comp_len as usize,
                uncompressed_len: backed.edit_v2.uncomp_len as usize,
                sha512: backed.edit_v2.sha512,
                is_v4: backed.format_version >= v3::WITNESS_INDEX_FORMAT_VERSION_V4,
            };
            return Ok(Self {
                graph_merkle_root: backed.graph_merkle_root.clone(),
                registry_fingerprints: backed.registry_fingerprints.clone(),
                intern: InternTable::default(),
                builtin_sources: Vec::new(),
                plugin_buckets: Vec::new(),
                edit_meta: EditMetaState::Deferred(edit_source),
                suites: Vec::new(),
                direct_target_pairs: Vec::new(),
                rs_postings: CsrPostings::default(),
                ts_postings: CsrPostings::default(),
                py_postings: CsrPostings::default(),
                rust_stmt_self_fallback: HashMap::new(),
                watch_maps: None,
                backed: Some(backed),
            });
        }

        if file_len < HEADER_LEN as u64 {
            return Err("Invalid witness index file size".into());
        }
        let mut hdr_bytes = [0u8; HEADER_LEN];
        hdr_bytes[..12].copy_from_slice(&probe);
        file.read_exact(&mut hdr_bytes[12..])
            .map_err(|e| e.to_string())?;
        let hdr = parse_header(&hdr_bytes, file_len)?;

        let mut hot_compressed = vec![0u8; hdr.hot_comp_len];
        file.read_exact(&mut hot_compressed)
            .map_err(|e| e.to_string())?;
        let mut edit_compressed = vec![0u8; hdr.edit_comp_len];
        file.read_exact(&mut edit_compressed)
            .map_err(|e| e.to_string())?;

        let edit_source = DeferredEditSource::File {
            path: path.to_path_buf(),
            offset: (HEADER_LEN + hdr.hot_comp_len) as u64,
            compressed_len: hdr.edit_comp_len,
            uncompressed_len: hdr.edit_uncomp_len,
            sha512: hdr.edit_sha512,
            is_v4: false,
        };

        let expected_edit_sha = hdr.edit_sha512;
        let (edit_ok, hot_res) = std::thread::scope(|scope| {
            let edit_handle = scope.spawn(move || sha512(&edit_compressed) == expected_edit_sha);
            let hot_res = Self::decode_hot_section_from_compressed_with_hasher(
                &hdr,
                &hot_compressed,
                edit_source,
                sha512,
            );
            let edit_ok = edit_handle.join().unwrap_or(false);
            (edit_ok, hot_res)
        });
        if !edit_ok {
            return Err("Witness index edit section SHA-512 checksum mismatch".into());
        }
        hot_res
    }

    /// Decode and strictly validate an in-memory persisted witness index byte buffer (supports
    /// v2, v3, and v4 envelopes and verifies all SHA-512 checksums).
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 16 || bytes.len() > MAX_ENCODED_BYTES {
            return Err("Invalid witness index file size".into());
        }
        if &bytes[..8] != MAGIC {
            return Err("Invalid witness index magic".into());
        }
        let format_version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if format_version == v3::WITNESS_INDEX_FORMAT_VERSION_V4 {
            let dec = v3::parse_v4_in_memory(bytes)?;
            let edit_source = DeferredEditSource::Inline {
                compressed: dec.edit_comp.to_vec(),
                uncompressed_len: dec.edit_uncomp_len,
                sha512: dec.edit_sha512,
                is_v4: true,
            };
            let mut index = Self {
                graph_merkle_root: dec.graph_merkle_root,
                registry_fingerprints: dec.registry_fingerprints,
                intern: dec.intern,
                builtin_sources: dec.builtin_sources,
                plugin_buckets: dec.plugin_buckets,
                edit_meta: EditMetaState::Deferred(edit_source),
                suites: Vec::new(),
                direct_target_pairs: Vec::new(),
                rs_postings: CsrPostings::default(),
                ts_postings: CsrPostings::default(),
                py_postings: CsrPostings::default(),
                rust_stmt_self_fallback: HashMap::new(),
                watch_maps: None,
                backed: None,
            };
            index.rebuild_derived();
            return Ok(index);
        }
        if format_version == v3::WITNESS_INDEX_FORMAT_VERSION_V3 {
            let sec = v3::parse_v3_in_memory(bytes)?;
            let hdr = ParsedHeader {
                hot_comp_len: sec.hot_comp.len(),
                hot_uncomp_len: sec.hot_uncomp_len,
                hot_sha512: sec.hot_sha512,
                edit_comp_len: sec.edit_comp.len(),
                edit_uncomp_len: sec.edit_uncomp_len,
                edit_sha512: sec.edit_sha512,
            };
            let edit_source = DeferredEditSource::Inline {
                compressed: sec.edit_comp.to_vec(),
                uncompressed_len: sec.edit_uncomp_len,
                sha512: sec.edit_sha512,
                is_v4: false,
            };
            return Self::decode_hot_section_from_compressed_with_hasher(
                &hdr,
                sec.hot_comp,
                edit_source,
                |data| Sha512::digest(data).into(),
            );
        }

        if bytes.len() < HEADER_LEN {
            return Err("Invalid witness index file size".into());
        }
        let hdr = parse_header(&bytes[..HEADER_LEN], bytes.len() as u64)?;
        let hot_start = HEADER_LEN;
        let hot_end = hot_start + hdr.hot_comp_len;
        let edit_end = hot_end + hdr.edit_comp_len;
        let hot_compressed = &bytes[hot_start..hot_end];
        let edit_compressed = &bytes[hot_end..edit_end];

        let actual_edit_sha: [u8; 64] = Sha512::digest(edit_compressed).into();
        if actual_edit_sha != hdr.edit_sha512 {
            return Err("Witness index edit section SHA-512 checksum mismatch".into());
        }
        let edit_source = DeferredEditSource::Inline {
            compressed: edit_compressed.to_vec(),
            uncompressed_len: hdr.edit_uncomp_len,
            sha512: hdr.edit_sha512,
            is_v4: false,
        };
        Self::decode_hot_section_from_compressed_with_hasher(
            &hdr,
            hot_compressed,
            edit_source,
            |data| Sha512::digest(data).into(),
        )
    }

    fn decode_hot_section_from_compressed_with_hasher(
        hdr: &ParsedHeader,
        hot_compressed: &[u8],
        edit_source: DeferredEditSource,
        sha512: fn(&[u8]) -> [u8; 64],
    ) -> Result<Self, String> {
        let actual_hot_sha = sha512(hot_compressed);
        if actual_hot_sha != hdr.hot_sha512 {
            return Err("Witness index hot section SHA-512 checksum mismatch".into());
        }
        let hot_payload = decompress_bounded(hot_compressed, hdr.hot_uncomp_len)?;

        let mut r = Reader::new(&hot_payload);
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

        let intern_bytes_len = r.read_u32()? as usize;
        let intern_bytes = r.read_bytes(intern_bytes_len)?.to_vec();
        let intern_offsets_len = r.read_u32()? as usize;
        let mut intern_offsets = Vec::with_capacity(intern_offsets_len.min(r.remaining() / 4));
        for _ in 0..intern_offsets_len {
            intern_offsets.push(r.read_u32()?);
        }
        validate_intern_table(&intern_bytes, &intern_offsets)?;
        let intern_count = intern_offsets.len().saturating_sub(1) as u32;
        let intern = InternTable {
            sorted_bytes: intern_bytes,
            sorted_offsets: intern_offsets,
            extra: Vec::new(),
            extra_map: HashMap::new(),
        };

        let src_count = r.read_u32()? as usize;
        let mut builtin_sources = Vec::with_capacity(src_count.min(65_536));
        for _ in 0..src_count {
            let source_node_id = r.read_str()?;
            let language = WitnessLang::from_u8(r.read_u8()?)?;
            let path = r.read_str()?;
            let is_rust_statement = r.read_bool()?;
            let case_count = r.read_varint_u32()? as usize;
            let mut cases = Vec::with_capacity(case_count.min(1024));
            for _ in 0..case_count {
                let (id, description) = if language == WitnessLang::Rust {
                    let selector = r.read_str()?;
                    (format!("suite:{path}:{selector}"), selector)
                } else {
                    (format!("suite:{path}"), format!("./{path}"))
                };
                let self_if_targets_empty = r.read_bool()?;
                let resolved_direct_targets = r.read_str_vec()?;
                let unbound_idents = r.read_sorted_u32_deltas(intern_count)?;
                cases.push(HotCaseRecord {
                    id,
                    description,
                    self_if_targets_empty,
                    resolved_direct_targets,
                    unbound_idents,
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
        if !builtin_sources
            .windows(2)
            .all(|w| w[0].source_node_id < w[1].source_node_id)
        {
            return Err("Unsorted or duplicate built-in witness sources".into());
        }

        let bucket_count = r.read_u32()? as usize;
        let mut plugin_buckets = Vec::with_capacity(bucket_count.min(256));
        for _ in 0..bucket_count {
            let lang_id = r.read_str()?;
            let w_count = r.read_u32()? as usize;
            let mut witnesses = Vec::with_capacity(w_count.min(4096));
            for _ in 0..w_count {
                witnesses.push(PluginWitnessRecord {
                    id: r.read_str()?,
                    description: r.read_str()?,
                    target_nodes: r.read_str_vec()?,
                });
            }
            plugin_buckets.push(PluginLangBucket { lang_id, witnesses });
        }
        if !plugin_buckets.windows(2).all(|w| w[0].lang_id < w[1].lang_id) {
            return Err("Unsorted or duplicate plugin witness buckets".into());
        }

        if r.remaining() != 0 {
            return Err("Trailing bytes in witness index hot section".into());
        }

        let mut index = Self {
            graph_merkle_root,
            registry_fingerprints,
            intern,
            builtin_sources,
            plugin_buckets,
            edit_meta: EditMetaState::Deferred(edit_source),
            suites: Vec::new(),
            direct_target_pairs: Vec::new(),
            rs_postings: CsrPostings::default(),
            ts_postings: CsrPostings::default(),
            py_postings: CsrPostings::default(),
            rust_stmt_self_fallback: HashMap::new(),
            watch_maps: None,
            backed: None,
        };
        index.rebuild_derived();
        Ok(index)
    }

    #[cfg(test)]
    fn encode_hot_section(&self) -> Result<Vec<u8>, String> {
        let mut payload = Vec::with_capacity(4096);
        write_str(&mut payload, &self.graph_merkle_root)?;
        payload.extend_from_slice(&WITNESS_INDEX_SEMANTICS_VERSION.to_le_bytes());

        write_u32(&mut payload, self.registry_fingerprints.len())?;
        for (k, v) in &self.registry_fingerprints {
            write_str(&mut payload, k)?;
            write_str(&mut payload, v)?;
        }

        write_u32(&mut payload, self.intern.sorted_bytes.len())?;
        payload.extend_from_slice(&self.intern.sorted_bytes);
        write_u32(&mut payload, self.intern.sorted_offsets.len())?;
        for &off in &self.intern.sorted_offsets {
            payload.extend_from_slice(&off.to_le_bytes());
        }

        write_u32(&mut payload, self.builtin_sources.len())?;
        for src in &self.builtin_sources {
            write_str(&mut payload, &src.source_node_id)?;
            payload.push(src.language as u8);
            write_str(&mut payload, &src.path)?;
            payload.push(u8::from(src.is_rust_statement));
            write_varint_u32(&mut payload, u32::try_from(src.cases.len()).map_err(|_| "case count overflow")?);
            for case in &src.cases {
                if src.language == WitnessLang::Rust {
                    write_str(&mut payload, &case.description)?;
                }
                payload.push(u8::from(case.self_if_targets_empty));
                write_str_vec(&mut payload, &case.resolved_direct_targets)?;
                write_sorted_u32_deltas(&mut payload, &case.unbound_idents)?;
            }
        }

        write_u32(&mut payload, self.plugin_buckets.len())?;
        for bucket in &self.plugin_buckets {
            write_str(&mut payload, &bucket.lang_id)?;
            write_u32(&mut payload, bucket.witnesses.len())?;
            for w in &bucket.witnesses {
                write_str(&mut payload, &w.id)?;
                write_str(&mut payload, &w.description)?;
                write_str_vec(&mut payload, &w.target_nodes)?;
            }
        }
        Ok(payload)
    }

    #[cfg(test)]
    fn encode_edit_section(&self) -> Result<Vec<u8>, String> {
        let EditMetaState::Loaded(ref edit) = self.edit_meta else {
            return Err("Edit metadata not loaded before encoding".into());
        };
        let mut payload = Vec::with_capacity(1024);
        write_u32(&mut payload, edit.sources.len())?;
        for src in &edit.sources {
            write_str_vec(&mut payload, &src.body_ref_deps)?;
            write_varint_u32(
                &mut payload,
                u32::try_from(src.cases.len()).map_err(|_| "edit case count overflow")?,
            );
            for case in &src.cases {
                write_str_vec(&mut payload, &case.static_direct_targets)?;
                write_varint_u32(
                    &mut payload,
                    u32::try_from(case.ts_imports.len()).map_err(|_| "ts_imports overflow")?,
                );
                for imp in &case.ts_imports {
                    write_str(&mut payload, &imp.module)?;
                    write_str(&mut payload, &imp.imported_name)?;
                    write_str(&mut payload, &imp.local_name)?;
                }
                write_str_vec(&mut payload, &case.ts_asset_bases)?;
                write_varint_u32(
                    &mut payload,
                    u32::try_from(case.py_imports.len()).map_err(|_| "py_imports overflow")?,
                );
                for imp in &case.py_imports {
                    write_str(&mut payload, &imp.alias)?;
                    write_str(&mut payload, &imp.module_dunder)?;
                    write_str(&mut payload, &imp.name)?;
                }
                write_sorted_u32_deltas(&mut payload, &case.bound_idents)?;
            }
        }
        write_u32(&mut payload, edit.plugin_ref_deps.len())?;
        for deps in &edit.plugin_ref_deps {
            write_str_vec(&mut payload, deps)?;
        }
        Ok(payload)
    }

    fn encode_edit_section_v4(&self) -> Result<Vec<u8>, String> {
        let EditMetaState::Loaded(ref edit) = self.edit_meta else {
            return Err("Edit metadata not loaded before encoding".into());
        };
        let mut str_set: BTreeSet<&str> = BTreeSet::new();
        for src in &edit.sources {
            for dep in &src.body_ref_deps {
                str_set.insert(dep.as_str());
            }
            for case in &src.cases {
                for t in &case.static_direct_targets {
                    str_set.insert(t.as_str());
                }
                for imp in &case.ts_imports {
                    str_set.insert(imp.module.as_str());
                    str_set.insert(imp.imported_name.as_str());
                    str_set.insert(imp.local_name.as_str());
                }
                for b in &case.ts_asset_bases {
                    str_set.insert(b.as_str());
                }
                for imp in &case.py_imports {
                    str_set.insert(imp.alias.as_str());
                    str_set.insert(imp.module_dunder.as_str());
                    str_set.insert(imp.name.as_str());
                }
            }
        }
        for deps in &edit.plugin_ref_deps {
            for dep in deps {
                str_set.insert(dep.as_str());
            }
        }
        let dict: Vec<&str> = str_set.into_iter().collect();
        let dict_map: HashMap<&str, u32> = dict
            .iter()
            .enumerate()
            .map(|(i, &s)| (s, i as u32))
            .collect();

        let mut payload = Vec::with_capacity(4096);
        v3::write_front_coded_strings_witness(&mut payload, &dict)?;
        write_varint_u32(
            &mut payload,
            u32::try_from(edit.sources.len()).map_err(|_| "edit source count overflow")?,
        );
        for src in &edit.sources {
            write_varint_u32(
                &mut payload,
                u32::try_from(src.body_ref_deps.len()).map_err(|_| "body_ref_deps overflow")?,
            );
            for dep in &src.body_ref_deps {
                write_varint_u32(&mut payload, dict_map[dep.as_str()]);
            }
            write_varint_u32(
                &mut payload,
                u32::try_from(src.cases.len()).map_err(|_| "edit case count overflow")?,
            );
            for case in &src.cases {
                let mut mask = 0u8;
                if !case.static_direct_targets.is_empty() {
                    mask |= 1 << 0;
                }
                if !case.ts_imports.is_empty() {
                    mask |= 1 << 1;
                }
                if !case.ts_asset_bases.is_empty() {
                    mask |= 1 << 2;
                }
                if !case.py_imports.is_empty() {
                    mask |= 1 << 3;
                }
                if !case.bound_idents.is_empty() {
                    mask |= 1 << 4;
                }
                payload.push(mask);
                if !case.static_direct_targets.is_empty() {
                    write_varint_u32(
                        &mut payload,
                        u32::try_from(case.static_direct_targets.len())
                            .map_err(|_| "static targets overflow")?,
                    );
                    for t in &case.static_direct_targets {
                        write_varint_u32(&mut payload, dict_map[t.as_str()]);
                    }
                }
                if !case.ts_imports.is_empty() {
                    write_varint_u32(
                        &mut payload,
                        u32::try_from(case.ts_imports.len()).map_err(|_| "ts_imports overflow")?,
                    );
                    for imp in &case.ts_imports {
                        write_varint_u32(&mut payload, dict_map[imp.module.as_str()]);
                        write_varint_u32(&mut payload, dict_map[imp.imported_name.as_str()]);
                        write_varint_u32(&mut payload, dict_map[imp.local_name.as_str()]);
                    }
                }
                if !case.ts_asset_bases.is_empty() {
                    write_varint_u32(
                        &mut payload,
                        u32::try_from(case.ts_asset_bases.len())
                            .map_err(|_| "ts_asset_bases overflow")?,
                    );
                    for b in &case.ts_asset_bases {
                        write_varint_u32(&mut payload, dict_map[b.as_str()]);
                    }
                }
                if !case.py_imports.is_empty() {
                    write_varint_u32(
                        &mut payload,
                        u32::try_from(case.py_imports.len()).map_err(|_| "py_imports overflow")?,
                    );
                    for imp in &case.py_imports {
                        write_varint_u32(&mut payload, dict_map[imp.alias.as_str()]);
                        write_varint_u32(&mut payload, dict_map[imp.module_dunder.as_str()]);
                        write_varint_u32(&mut payload, dict_map[imp.name.as_str()]);
                    }
                }
                if !case.bound_idents.is_empty() {
                    write_sorted_u32_deltas(&mut payload, &case.bound_idents)?;
                }
            }
        }
        write_varint_u32(
            &mut payload,
            u32::try_from(edit.plugin_ref_deps.len()).map_err(|_| "plugin_ref_deps overflow")?,
        );
        for deps in &edit.plugin_ref_deps {
            write_varint_u32(
                &mut payload,
                u32::try_from(deps.len()).map_err(|_| "plugin_ref_deps item overflow")?,
            );
            for dep in deps {
                write_varint_u32(&mut payload, dict_map[dep.as_str()]);
            }
        }
        Ok(payload)
    }

    fn ensure_edit_metadata_loaded(&mut self) -> Result<(), String> {
        let deferred = match &self.edit_meta {
            EditMetaState::Loaded(_) => return Ok(()),
            EditMetaState::Deferred(src) => src.clone(),
        };
        let (compressed, uncompressed_len, expected_sha512, is_v4) = match deferred {
            DeferredEditSource::File {
                path,
                offset,
                compressed_len,
                uncompressed_len,
                sha512,
                is_v4,
            } => {
                let mut file = File::open(&path).map_err(|e| e.to_string())?;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; compressed_len];
                file.read_exact(&mut buf).map_err(|e| e.to_string())?;
                (buf, uncompressed_len, sha512, is_v4)
            }
            DeferredEditSource::Inline {
                compressed,
                uncompressed_len,
                sha512,
                is_v4,
            } => (compressed, uncompressed_len, sha512, is_v4),
        };

        let actual_sha: [u8; 64] = Sha512::digest(&compressed).into();
        if actual_sha != expected_sha512 {
            return Err("Witness index edit section SHA-512 checksum mismatch".into());
        }
        let payload = decompress_bounded(&compressed, uncompressed_len)?;
        let intern_count = self.intern.sorted_len() as u32;
        let mut r = Reader::new(&payload);

        if is_v4 {
            let dict = v3::read_front_coded_strings_witness(&mut r, true)?;
            let get_dict = |idx: u32| -> Result<String, String> {
                dict.get(idx as usize)
                    .cloned()
                    .ok_or_else(|| format!("Witness v4 edit dict index {idx} out of bounds"))
            };
            let src_count = r.read_varint_u32()? as usize;
            if src_count != self.builtin_sources.len() {
                return Err("Witness index v4 edit source count mismatch".into());
            }
            let mut sources = Vec::with_capacity(src_count);
            for hot_src in &self.builtin_sources {
                let dep_len = r.read_varint_u32()? as usize;
                let mut body_ref_deps = Vec::with_capacity(dep_len.min(r.remaining()));
                for _ in 0..dep_len {
                    body_ref_deps.push(get_dict(r.read_varint_u32()?)?);
                }
                let case_count = r.read_varint_u32()? as usize;
                if case_count != hot_src.cases.len() {
                    return Err("Witness index v4 edit case count mismatch".into());
                }
                let mut cases = Vec::with_capacity(case_count);
                for _ in 0..case_count {
                    let mask = r.read_u8()?;
                    if (mask & !0x1f) != 0 {
                        return Err(format!("Invalid witness v4 edit case mask {mask}"));
                    }
                    let static_direct_targets = if (mask & (1 << 0)) != 0 {
                        let n = r.read_varint_u32()? as usize;
                        let mut v = Vec::with_capacity(n.min(r.remaining()));
                        for _ in 0..n {
                            v.push(get_dict(r.read_varint_u32()?)?);
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    let ts_imports = if (mask & (1 << 1)) != 0 {
                        let n = r.read_varint_u32()? as usize;
                        let mut v = Vec::with_capacity(n.min(r.remaining() / 3));
                        for _ in 0..n {
                            let module = get_dict(r.read_varint_u32()?)?;
                            let imported_name = get_dict(r.read_varint_u32()?)?;
                            let local_name = get_dict(r.read_varint_u32()?)?;
                            v.push(CachedTsImport {
                                module,
                                imported_name,
                                local_name,
                            });
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    let ts_asset_bases = if (mask & (1 << 2)) != 0 {
                        let n = r.read_varint_u32()? as usize;
                        let mut v = Vec::with_capacity(n.min(r.remaining()));
                        for _ in 0..n {
                            v.push(get_dict(r.read_varint_u32()?)?);
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    let py_imports = if (mask & (1 << 3)) != 0 {
                        let n = r.read_varint_u32()? as usize;
                        let mut v = Vec::with_capacity(n.min(r.remaining() / 3));
                        for _ in 0..n {
                            let alias = get_dict(r.read_varint_u32()?)?;
                            let module_dunder = get_dict(r.read_varint_u32()?)?;
                            let name = get_dict(r.read_varint_u32()?)?;
                            v.push(CachedPyImport {
                                alias,
                                module_dunder,
                                name,
                            });
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    let bound_idents = if (mask & (1 << 4)) != 0 {
                        r.read_sorted_u32_deltas(intern_count)?
                    } else {
                        Vec::new()
                    };
                    cases.push(EditCaseRecord {
                        static_direct_targets,
                        ts_imports,
                        ts_asset_bases,
                        py_imports,
                        bound_idents,
                    });
                }
                sources.push(EditSourceRecord {
                    body_ref_deps,
                    cases,
                });
            }
            let bucket_count = r.read_varint_u32()? as usize;
            if bucket_count != self.plugin_buckets.len() {
                return Err("Witness index v4 edit plugin bucket count mismatch".into());
            }
            let mut plugin_ref_deps = Vec::with_capacity(bucket_count);
            for _ in 0..bucket_count {
                let n = r.read_varint_u32()? as usize;
                let mut v = Vec::with_capacity(n.min(r.remaining()));
                for _ in 0..n {
                    v.push(get_dict(r.read_varint_u32()?)?);
                }
                plugin_ref_deps.push(v);
            }
            if r.remaining() != 0 {
                return Err("Trailing bytes in witness index v4 edit section".into());
            }
            self.edit_meta = EditMetaState::Loaded(EditMetadata {
                sources,
                plugin_ref_deps,
            });
            return Ok(());
        }

        let src_count = r.read_u32()? as usize;
        if src_count != self.builtin_sources.len() {
            return Err("Witness index edit source count mismatch".into());
        }
        let mut sources = Vec::with_capacity(src_count);
        for hot_src in &self.builtin_sources {
            let body_ref_deps = r.read_str_vec()?;
            let case_count = r.read_varint_u32()? as usize;
            if case_count != hot_src.cases.len() {
                return Err("Witness index edit case count mismatch".into());
            }
            let mut cases = Vec::with_capacity(case_count);
            for _ in 0..case_count {
                let static_direct_targets = r.read_str_vec()?;
                let ts_imp_count = r.read_varint_u32()? as usize;
                let mut ts_imports = Vec::with_capacity(ts_imp_count.min(1024));
                for _ in 0..ts_imp_count {
                    ts_imports.push(CachedTsImport {
                        module: r.read_str()?,
                        imported_name: r.read_str()?,
                        local_name: r.read_str()?,
                    });
                }
                let ts_asset_bases = r.read_str_vec()?;
                let py_imp_count = r.read_varint_u32()? as usize;
                let mut py_imports = Vec::with_capacity(py_imp_count.min(1024));
                for _ in 0..py_imp_count {
                    py_imports.push(CachedPyImport {
                        alias: r.read_str()?,
                        module_dunder: r.read_str()?,
                        name: r.read_str()?,
                    });
                }
                let bound_idents = r.read_sorted_u32_deltas(intern_count)?;
                cases.push(EditCaseRecord {
                    static_direct_targets,
                    ts_imports,
                    ts_asset_bases,
                    py_imports,
                    bound_idents,
                });
            }
            sources.push(EditSourceRecord {
                body_ref_deps,
                cases,
            });
        }

        let bucket_count = r.read_u32()? as usize;
        if bucket_count != self.plugin_buckets.len() {
            return Err("Witness index edit plugin bucket count mismatch".into());
        }
        let mut plugin_ref_deps = Vec::with_capacity(bucket_count);
        for _ in 0..bucket_count {
            plugin_ref_deps.push(r.read_str_vec()?);
        }
        if r.remaining() != 0 {
            return Err("Trailing bytes in witness index edit section".into());
        }

        self.edit_meta = EditMetaState::Loaded(EditMetadata {
            sources,
            plugin_ref_deps,
        });
        Ok(())
    }

    fn has_builtin_source(&self, node_id: &str) -> bool {
        self.builtin_sources
            .binary_search_by(|r| r.source_node_id.as_str().cmp(node_id))
            .is_ok()
    }

    fn compact_intern_if_needed(&mut self) -> bool {
        let Some(remap) = self.intern.compact() else {
            return false;
        };
        for src in &mut self.builtin_sources {
            for case in &mut src.cases {
                for id in &mut case.unbound_idents {
                    *id = remap[*id as usize];
                }
                case.unbound_idents.sort_unstable();
            }
        }
        if let EditMetaState::Loaded(ref mut edit) = self.edit_meta {
            for src in &mut edit.sources {
                for case in &mut src.cases {
                    for id in &mut case.bound_idents {
                        *id = remap[*id as usize];
                    }
                    case.bound_idents.sort_unstable();
                }
            }
        }
        true
    }

    fn summary_ref(&self, suite_idx: u32) -> WitnessSummaryRef<'_> {
        match self.suites[suite_idx as usize] {
            SuiteRef::Builtin {
                source_idx,
                case_idx,
            } => {
                let case = &self.builtin_sources[source_idx as usize].cases[case_idx as usize];
                WitnessSummaryRef {
                    id: case.id.as_str(),
                    description: case.description.as_str(),
                    kind: "discovered",
                    status: "discovered",
                }
            }
            SuiteRef::Plugin {
                bucket_idx,
                case_idx,
            } => {
                let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                WitnessSummaryRef {
                    id: w.id.as_str(),
                    description: w.description.as_str(),
                    kind: "discovered",
                    status: "discovered",
                }
            }
        }
    }

    fn direct_suites_for(&self, node_id: &str, out: &mut Vec<u32>) {
        let start = self
            .direct_target_pairs
            .partition_point(|(k, _)| k.as_str() < node_id);
        for (k, suite_idx) in &self.direct_target_pairs[start..] {
            if k.as_str() != node_id {
                break;
            }
            if out.last().copied() != Some(*suite_idx) {
                out.push(*suite_idx);
            }
        }
    }

    fn collect_matching_suite_indices(
        &self,
        graph: &SemanticGraph,
        node: &SemanticNode,
        out: &mut Vec<u32>,
    ) {
        self.collect_matching_suite_indices_for_parts(
            graph,
            &node.id,
            &node.language,
            &node.name,
            &node.kind,
            out,
        );
    }

    fn collect_matching_suite_indices_for_parts(
        &self,
        graph: &SemanticGraph,
        node_id: &str,
        language: &str,
        name: &str,
        kind: &NodeKind,
        out: &mut Vec<u32>,
    ) {
        let mut direct_tmp: Vec<u32> = Vec::new();
        self.direct_suites_for(node_id, &mut direct_tmp);

        let ident_slice = WitnessLang::from_str(language)
            .and_then(|lang| {
                let ident_id = self.intern.get(name)?;
                Some(match lang {
                    WitnessLang::Rust => self.rs_postings.slice(ident_id),
                    WitnessLang::TypeScript => self.ts_postings.slice(ident_id),
                    WitnessLang::Python => self.py_postings.slice(ident_id),
                })
            })
            .unwrap_or(&[]);

        merge_sorted_u32(&direct_tmp, ident_slice, out);

        if language == "rs" && *kind == NodeKind::Statement {
            if let Some(stmt_cases) = self.rust_stmt_self_fallback.get(node_id) {
                let mut added_any = false;
                for &suite_idx in stmt_cases {
                    if self.rust_statement_targets_empty(graph, suite_idx) {
                        out.push(suite_idx);
                        added_any = true;
                    }
                }
                if added_any {
                    out.sort_unstable();
                    out.dedup();
                }
            }
        }
    }

    fn rust_statement_targets_empty(&self, graph: &SemanticGraph, suite_idx: u32) -> bool {
        let SuiteRef::Builtin {
            source_idx,
            case_idx,
        } = self.suites[suite_idx as usize]
        else {
            return false;
        };
        let case = &self.builtin_sources[source_idx as usize].cases[case_idx as usize];
        if !case.self_if_targets_empty || !case.resolved_direct_targets.is_empty() {
            return false;
        }
        for &ident_id in &case.unbound_idents {
            let ident = self.intern.resolve(ident_id);
            let mut found = false;
            graph.visit_node_metas_by_name(ident, |symbol| {
                if symbol.language == "rs" {
                    found = true;
                }
            });
            if found {
                return false;
            }
        }
        true
    }

    fn expand_suite(&self, graph: &SemanticGraph, suite_idx: u32) -> ExpandedWitnessSummary {
        match self.suites[suite_idx as usize] {
            SuiteRef::Builtin {
                source_idx,
                case_idx,
            } => {
                let src = &self.builtin_sources[source_idx as usize];
                let case = &src.cases[case_idx as usize];
                let lang_str = src.language.as_str();
                let mut targets: BTreeSet<NodeId> =
                    case.resolved_direct_targets.iter().cloned().collect();
                for &ident_id in &case.unbound_idents {
                    let ident = self.intern.resolve(ident_id);
                    graph.visit_node_metas_by_name(ident, |symbol| {
                        if symbol.language == lang_str {
                            targets.insert(symbol.id.clone());
                        }
                    });
                }
                if case.self_if_targets_empty && targets.is_empty() {
                    targets.insert(src.source_node_id.clone());
                }
                ExpandedWitnessSummary {
                    id: case.id.clone(),
                    description: case.description.clone(),
                    target_nodes: targets.into_iter().collect(),
                }
            }
            SuiteRef::Plugin {
                bucket_idx,
                case_idx,
            } => {
                let w = &self.plugin_buckets[bucket_idx as usize].witnesses[case_idx as usize];
                ExpandedWitnessSummary {
                    id: w.id.clone(),
                    description: w.description.clone(),
                    target_nodes: w.target_nodes.clone(),
                }
            }
        }
    }

    fn rebuild_derived(&mut self) {
        let builtin_cases: usize = self.builtin_sources.iter().map(|s| s.cases.len()).sum();
        let plugin_cases: usize = self.plugin_buckets.iter().map(|b| b.witnesses.len()).sum();
        let total_suites = builtin_cases + plugin_cases;

        let mut suites = Vec::with_capacity(total_suites);
        let mut direct_pairs: Vec<(NodeId, u32)> = Vec::with_capacity(total_suites * 2);
        let mut rust_stmt_self_fallback: HashMap<NodeId, Vec<u32>> = HashMap::new();

        let intern_len = self.intern.len();
        let mut rs_counts = vec![0u32; intern_len];
        let mut ts_counts = vec![0u32; intern_len];
        let mut py_counts = vec![0u32; intern_len];
        let mut rs_total = 0usize;
        let mut ts_total = 0usize;
        let mut py_total = 0usize;

        for (src_idx, src) in self.builtin_sources.iter().enumerate() {
            for (case_idx, case) in src.cases.iter().enumerate() {
                let suite_idx = suites.len() as u32;
                suites.push(SuiteRef::Builtin {
                    source_idx: src_idx as u32,
                    case_idx: case_idx as u32,
                });
                for target in &case.resolved_direct_targets {
                    direct_pairs.push((target.clone(), suite_idx));
                }
                if case.self_if_targets_empty {
                    rust_stmt_self_fallback
                        .entry(src.source_node_id.clone())
                        .or_default()
                        .push(suite_idx);
                }
                let (counts, total) = match src.language {
                    WitnessLang::Rust => (&mut rs_counts, &mut rs_total),
                    WitnessLang::TypeScript => (&mut ts_counts, &mut ts_total),
                    WitnessLang::Python => (&mut py_counts, &mut py_total),
                };
                for &ident_id in &case.unbound_idents {
                    counts[ident_id as usize] += 1;
                    *total += 1;
                }
            }
        }

        for (bucket_idx, bucket) in self.plugin_buckets.iter().enumerate() {
            for (case_idx, w) in bucket.witnesses.iter().enumerate() {
                let suite_idx = suites.len() as u32;
                suites.push(SuiteRef::Plugin {
                    bucket_idx: bucket_idx as u32,
                    case_idx: case_idx as u32,
                });
                for target in &w.target_nodes {
                    direct_pairs.push((target.clone(), suite_idx));
                }
            }
        }

        direct_pairs.sort_unstable();
        direct_pairs.dedup();

        let mut rs_postings = allocate_csr(&rs_counts, rs_total);
        let mut ts_postings = allocate_csr(&ts_counts, ts_total);
        let mut py_postings = allocate_csr(&py_counts, py_total);
        let mut rs_cursor = rs_postings.offsets.clone();
        let mut ts_cursor = ts_postings.offsets.clone();
        let mut py_cursor = py_postings.offsets.clone();

        let mut suite_idx = 0u32;
        for src in &self.builtin_sources {
            for case in &src.cases {
                let (postings, cursor) = match src.language {
                    WitnessLang::Rust => (&mut rs_postings.suites, &mut rs_cursor),
                    WitnessLang::TypeScript => (&mut ts_postings.suites, &mut ts_cursor),
                    WitnessLang::Python => (&mut py_postings.suites, &mut py_cursor),
                };
                if !postings.is_empty() {
                    for &ident_id in &case.unbound_idents {
                        let slot = &mut cursor[ident_id as usize];
                        postings[*slot as usize] = suite_idx;
                        *slot += 1;
                    }
                }
                suite_idx += 1;
            }
        }

        self.suites = suites;
        self.direct_target_pairs = direct_pairs;
        self.rs_postings = rs_postings;
        self.ts_postings = ts_postings;
        self.py_postings = py_postings;
        self.rust_stmt_self_fallback = rust_stmt_self_fallback;
    }

    fn ensure_watch_maps(&mut self) {
        if self.watch_maps.is_some() {
            return;
        }
        let EditMetaState::Loaded(ref edit) = self.edit_meta else {
            return;
        };
        let mut watch = WatchMaps::default();
        for (hot_src, edit_src) in self.builtin_sources.iter().zip(&edit.sources) {
            for dep in &edit_src.body_ref_deps {
                watch
                    .rust_sources_by_body_ref
                    .entry(dep.clone())
                    .or_default()
                    .push(hot_src.source_node_id.clone());
            }
            for case in &edit_src.cases {
                for imp in &case.ts_imports {
                    watch
                        .ts_sources_by_watch_module
                        .entry(imp.module.clone())
                        .or_default()
                        .push(hot_src.source_node_id.clone());
                    watch
                        .ts_sources_by_watch_module
                        .entry(format!("{}__index", imp.module))
                        .or_default()
                        .push(hot_src.source_node_id.clone());
                }
                for base in &case.ts_asset_bases {
                    for candidate in [
                        base.clone(),
                        format!("{base}.js"),
                        format!("{base}/index.js"),
                    ] {
                        watch
                            .ts_sources_by_asset_name
                            .entry(candidate)
                            .or_default()
                            .push(hot_src.source_node_id.clone());
                    }
                }
                for imp in &case.py_imports {
                    watch
                        .py_sources_by_watch_symbol
                        .entry((imp.module_dunder.clone(), imp.name.clone()))
                        .or_default()
                        .push(hot_src.source_node_id.clone());
                }
            }
        }
        for (bucket, deps) in self.plugin_buckets.iter().zip(&edit.plugin_ref_deps) {
            for dep in deps {
                watch
                    .plugin_langs_by_ref_dep
                    .entry(dep.clone())
                    .or_default()
                    .push(bucket.lang_id.clone());
            }
        }
        self.watch_maps = Some(watch);
    }
}

struct ParsedHeader {
    hot_comp_len: usize,
    hot_uncomp_len: usize,
    hot_sha512: [u8; 64],
    edit_comp_len: usize,
    edit_uncomp_len: usize,
    edit_sha512: [u8; 64],
}

fn parse_header(bytes: &[u8], file_len: u64) -> Result<ParsedHeader, String> {
    if bytes.len() < HEADER_LEN {
        return Err("Truncated witness index header".into());
    }
    if &bytes[..8] != MAGIC {
        return Err("Invalid witness index magic".into());
    }
    let format_version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if format_version != WITNESS_INDEX_FORMAT_VERSION_V2 {
        return Err(format!(
            "Unsupported witness index format version {format_version}"
        ));
    }
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if flags != FLAG_ZSTD {
        return Err(format!("Unsupported witness index flags {flags}"));
    }
    let hot_comp_len_u64 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let hot_uncomp_len_u64 = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let hot_sha512: [u8; 64] = bytes[32..96].try_into().unwrap();
    let edit_comp_len_u64 = u64::from_le_bytes(bytes[96..104].try_into().unwrap());
    let edit_uncomp_len_u64 = u64::from_le_bytes(bytes[104..112].try_into().unwrap());
    let edit_sha512: [u8; 64] = bytes[112..176].try_into().unwrap();

    let expected_total = (HEADER_LEN as u64)
        .checked_add(hot_comp_len_u64)
        .and_then(|v| v.checked_add(edit_comp_len_u64))
        .ok_or_else(|| "Witness index section length overflow".to_string())?;
    if expected_total != file_len {
        return Err("Witness index file length does not match header".into());
    }
    let hot_comp_len = usize::try_from(hot_comp_len_u64).map_err(|_| "length overflow")?;
    let hot_uncomp_len = usize::try_from(hot_uncomp_len_u64).map_err(|_| "length overflow")?;
    let edit_comp_len = usize::try_from(edit_comp_len_u64).map_err(|_| "length overflow")?;
    let edit_uncomp_len = usize::try_from(edit_uncomp_len_u64).map_err(|_| "length overflow")?;
    if hot_uncomp_len > MAX_UNCOMPRESSED_BYTES || edit_uncomp_len > MAX_UNCOMPRESSED_BYTES {
        return Err("Witness index uncompressed length exceeds limit".into());
    }

    Ok(ParsedHeader {
        hot_comp_len,
        hot_uncomp_len,
        hot_sha512,
        edit_comp_len,
        edit_uncomp_len,
        edit_sha512,
    })
}

fn decompress_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| format!("Invalid zstd stream: {e}"))?;
    let mut payload = Vec::with_capacity(expected_len.min(32 * 1024 * 1024));
    let mut limited = (&mut decoder).take((expected_len as u64).saturating_add(1));
    limited
        .read_to_end(&mut payload)
        .map_err(|e| format!("Witness index decompression failed: {e}"))?;
    if payload.len() != expected_len {
        return Err("Witness index decompressed length mismatch".into());
    }
    Ok(payload)
}

fn allocate_csr(counts: &[u32], total: usize) -> CsrPostings {
    if total == 0 {
        return CsrPostings::default();
    }
    let mut offsets = Vec::with_capacity(counts.len() + 1);
    let mut acc = 0u32;
    offsets.push(0);
    for &c in counts {
        acc += c;
        offsets.push(acc);
    }
    CsrPostings {
        offsets,
        suites: vec![0u32; total],
    }
}

fn merge_sorted_u32(a: &[u32], b: &[u32], out: &mut Vec<u32>) {
    out.reserve(a.len() + b.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
}

fn subtract_sorted_u32(all: &[u32], bound: &[u32]) -> Vec<u32> {
    if bound.is_empty() {
        return all.to_vec();
    }
    let mut out = Vec::with_capacity(all.len());
    let mut j = 0usize;
    for &a in all {
        while j < bound.len() && bound[j] < a {
            j += 1;
        }
        if j < bound.len() && bound[j] == a {
            j += 1;
            continue;
        }
        out.push(a);
    }
    out
}

fn is_potential_builtin_source(node: &SemanticNode) -> bool {
    let Some(path) = node.file_path.as_deref() else {
        return false;
    };
    if standalone_test(path) && node.kind == NodeKind::Asset {
        return true;
    }
    if node.language == "rs" {
        return match node.kind {
            NodeKind::Function => {
                node.leading_trivia
                    .as_deref()
                    .is_some_and(crate::rust_lang::has_test_attribute)
                    || node.body.contains("#[test]")
            }
            NodeKind::Statement => node.body.contains("#[test]"),
            _ => false,
        };
    }
    false
}

fn collect_body_ref_deps(node: &SemanticNode) -> Vec<NodeId> {
    let mut deps: BTreeSet<NodeId> = extract_node_refs(node).into_iter().collect();
    if node.is_span_indexed() {
        for span in &node.symbol_spans {
            if let SymbolRefTarget::Node { node_id } = &span.target {
                deps.insert(node_id.as_str().to_owned());
            }
        }
    }
    deps.into_iter().collect()
}

fn intern_code_idents(code: &str, intern: &mut InternTable) -> Vec<u32> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut ids: Vec<u32> = Vec::new();
    for ident in code
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .filter(|word| {
            !word.is_empty() && !word.as_bytes()[0].is_ascii_digit() && seen.insert(*word)
        })
    {
        ids.push(intern.intern(ident));
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn extract_rust_source_record(
    graph: &SemanticGraph,
    node: &SemanticNode,
    intern: &mut InternTable,
) -> Result<Option<(HotSourceRecord, EditSourceRecord)>, String> {
    let Some(path) = node.file_path.as_deref() else {
        return Ok(None);
    };
    let raw_cases = extract_rust_cases(graph, node)?;
    if raw_cases.is_empty() {
        return Ok(None);
    }
    let is_rust_statement = node.kind == NodeKind::Statement;
    let body_ref_deps = collect_body_ref_deps(node);
    let mut static_targets_set: BTreeSet<NodeId> = BTreeSet::new();
    if !is_rust_statement {
        static_targets_set.insert(node.id.clone());
    }
    if node.kind == NodeKind::Function {
        static_targets_set.extend(node.edges.iter().map(|e| e.to.as_str().to_owned()));
    }
    let static_direct_targets: Vec<NodeId> = static_targets_set.into_iter().collect();

    let mut hot_cases = Vec::with_capacity(raw_cases.len());
    let mut edit_cases = Vec::with_capacity(raw_cases.len());
    for (selector, code) in raw_cases {
        let all_idents = intern_code_idents(&code, intern);
        hot_cases.push(HotCaseRecord {
            id: format!("suite:{path}:{selector}"),
            description: selector,
            self_if_targets_empty: is_rust_statement,
            resolved_direct_targets: static_direct_targets.clone(),
            unbound_idents: all_idents,
        });
        edit_cases.push(EditCaseRecord {
            static_direct_targets: static_direct_targets.clone(),
            ts_imports: Vec::new(),
            ts_asset_bases: Vec::new(),
            py_imports: Vec::new(),
            bound_idents: Vec::new(),
        });
    }

    Ok(Some((
        HotSourceRecord {
            source_node_id: node.id.clone(),
            language: WitnessLang::Rust,
            path: path.to_owned(),
            is_rust_statement,
            cases: hot_cases,
        },
        EditSourceRecord {
            body_ref_deps,
            cases: edit_cases,
        },
    )))
}

struct ScopedModuleIndex<'a> {
    by_module: HashMap<&'a str, Vec<&'a SemanticNode>>,
    assets_by_name: HashMap<&'a str, &'a SemanticNode>,
}

impl<'a> ScopedModuleIndex<'a> {
    fn build(
        graph: &'a SemanticGraph,
        needed_modules: &HashSet<String>,
        need_assets: bool,
    ) -> Self {
        let mut by_module: HashMap<&'a str, Vec<&'a SemanticNode>> =
            HashMap::with_capacity(needed_modules.len());
        let mut assets_by_name: HashMap<&'a str, &'a SemanticNode> = HashMap::new();
        if needed_modules.is_empty() && !need_assets {
            return Self {
                by_module,
                assets_by_name,
            };
        }
        for node in graph.nodes.values() {
            if need_assets && node.module == "__assets__" {
                assets_by_name.entry(node.name.as_str()).or_insert(node);
            }
            if needed_modules.contains(node.module.as_str()) {
                by_module.entry(node.module.as_str()).or_default().push(node);
            }
        }
        Self {
            by_module,
            assets_by_name,
        }
    }
}

struct OwnedScopedSymbol {
    id: NodeId,
    name: String,
    language: ket_core::SharedStr,
    is_default_export: bool,
    exported: bool,
}

struct OwnedScopedModuleIndex {
    by_module: HashMap<String, Vec<OwnedScopedSymbol>>,
    assets_by_name: HashMap<String, NodeId>,
}

impl OwnedScopedModuleIndex {
    fn build(
        graph: &SemanticGraph,
        needed_modules: &HashSet<String>,
        need_assets: bool,
    ) -> Self {
        let mut by_module: HashMap<String, Vec<OwnedScopedSymbol>> =
            HashMap::with_capacity(needed_modules.len());
        let mut assets_by_name: HashMap<String, NodeId> = HashMap::new();
        if needed_modules.is_empty() && !need_assets {
            return Self {
                by_module,
                assets_by_name,
            };
        }
        graph.visit_all_node_metas(|m| {
            if needed_modules.contains(m.module.as_str()) {
                by_module
                    .entry(m.module.as_str().to_owned())
                    .or_default()
                    .push(OwnedScopedSymbol {
                        id: m.id.clone(),
                        name: m.name.clone(),
                        language: m.language.clone(),
                        is_default_export: m.is_default_export,
                        exported: m.exported,
                    });
            }
            if need_assets && m.module.as_str() == "__assets__" {
                assets_by_name
                    .entry(m.name.clone())
                    .or_insert_with(|| m.id.clone());
            }
        });
        Self {
            by_module,
            assets_by_name,
        }
    }
}

#[derive(Clone, Copy)]
enum ModuleLookup<'a> {
    Graph(&'a SemanticGraph),
    Scoped(&'a ScopedModuleIndex<'a>),
    ScopedOwned(&'a OwnedScopedModuleIndex),
}

impl<'a> ModuleLookup<'a> {
    fn visit_ts_symbols(
        self,
        module: &str,
        mut f: impl FnMut(&str, &str, &str, bool, bool),
    ) {
        match self {
            Self::Graph(graph) => {
                for node in graph.get_nodes_by_module(module) {
                    f(
                        node.id.as_str(),
                        node.name.as_str(),
                        node.language.as_str(),
                        node.is_default_export,
                        node.exported,
                    );
                }
            }
            Self::Scoped(scoped) => {
                if let Some(nodes) = scoped.by_module.get(module) {
                    for &node in nodes {
                        f(
                            node.id.as_str(),
                            node.name.as_str(),
                            node.language.as_str(),
                            node.is_default_export,
                            node.exported,
                        );
                    }
                }
            }
            Self::ScopedOwned(scoped) => {
                if let Some(nodes) = scoped.by_module.get(module) {
                    for node in nodes {
                        f(
                            node.id.as_str(),
                            node.name.as_str(),
                            node.language.as_str(),
                            node.is_default_export,
                            node.exported,
                        );
                    }
                }
            }
        }
    }

    fn module_has_nodes(self, module: &str) -> bool {
        match self {
            Self::Graph(graph) => !graph.get_nodes_by_module(module).is_empty(),
            Self::Scoped(scoped) => scoped
                .by_module
                .get(module)
                .is_some_and(|nodes| !nodes.is_empty()),
            Self::ScopedOwned(scoped) => scoped
                .by_module
                .get(module)
                .is_some_and(|nodes| !nodes.is_empty()),
        }
    }

    fn find_id_by_module_and_name(self, module: &str, name: &str) -> Option<&'a str> {
        match self {
            Self::Graph(graph) => graph
                .find_by_module_and_name(module, name)
                .map(|n| n.id.as_str()),
            Self::Scoped(scoped) => {
                if module == "__assets__" {
                    if let Some(&asset) = scoped.assets_by_name.get(name) {
                        return Some(asset.id.as_str());
                    }
                }
                scoped
                    .by_module
                    .get(module)?
                    .iter()
                    .copied()
                    .find(|n| n.name == name)
                    .map(|n| n.id.as_str())
            }
            Self::ScopedOwned(scoped) => {
                if module == "__assets__" {
                    if let Some(asset_id) = scoped.assets_by_name.get(name) {
                        return Some(asset_id.as_str());
                    }
                }
                scoped
                    .by_module
                    .get(module)?
                    .iter()
                    .find(|n| n.name == name)
                    .map(|n| n.id.as_str())
            }
        }
    }
}

fn build_ts_source_record(
    lookup: ModuleLookup<'_>,
    node: &SemanticNode,
    path: &str,
    source: &str,
    parsed_imports: &[crate::ts::ParsedTsImport],
    intern: &mut InternTable,
) -> (HotSourceRecord, EditSourceRecord) {
    build_ts_source_record_by_id(lookup, &node.id, path, source, parsed_imports, intern)
}

fn build_ts_source_record_by_id(
    lookup: ModuleLookup<'_>,
    node_id: &str,
    path: &str,
    source: &str,
    parsed_imports: &[crate::ts::ParsedTsImport],
    intern: &mut InternTable,
) -> (HotSourceRecord, EditSourceRecord) {
    let mut ts_imports = Vec::new();
    for imp in parsed_imports {
        let Some(file) = relative_file(path, &imp.specifier) else {
            continue;
        };
        let stem = file.strip_suffix(".js").unwrap_or(&file);
        let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
        ts_imports.push(CachedTsImport {
            module,
            imported_name: imp.imported_name.clone(),
            local_name: imp.local_name.clone(),
        });
    }

    let mut asset_bases_set: BTreeSet<String> = BTreeSet::new();
    for literal in source.split(['\'', '"']).skip(1).step_by(2) {
        if let Some(file) = relative_file(path, literal) {
            asset_bases_set.insert(file);
        }
    }
    let ts_asset_bases: Vec<String> = asset_bases_set.into_iter().collect();
    let all_idents = intern_code_idents(source, intern);
    let static_direct_targets = vec![node_id.to_owned()];

    let mut hot_case = HotCaseRecord {
        id: format!("suite:{path}"),
        description: format!("./{path}"),
        self_if_targets_empty: false,
        resolved_direct_targets: Vec::new(),
        unbound_idents: Vec::new(),
    };
    let mut edit_case = EditCaseRecord {
        static_direct_targets,
        ts_imports,
        ts_asset_bases,
        py_imports: Vec::new(),
        bound_idents: Vec::new(),
    };
    resolve_ts_case(&all_idents, &mut hot_case, &mut edit_case, lookup, intern);

    (
        HotSourceRecord {
            source_node_id: node_id.to_owned(),
            language: WitnessLang::TypeScript,
            path: path.to_owned(),
            is_rust_statement: false,
            cases: vec![hot_case],
        },
        EditSourceRecord {
            body_ref_deps: Vec::new(),
            cases: vec![edit_case],
        },
    )
}

fn build_py_source_record(
    lookup: ModuleLookup<'_>,
    node: &SemanticNode,
    path: &str,
    source: &str,
    parsed_imports: &BTreeMap<String, (String, String)>,
    intern: &mut InternTable,
) -> (HotSourceRecord, EditSourceRecord) {
    build_py_source_record_by_id(lookup, &node.id, path, source, parsed_imports, intern)
}

fn build_py_source_record_by_id(
    lookup: ModuleLookup<'_>,
    node_id: &str,
    path: &str,
    source: &str,
    parsed_imports: &BTreeMap<String, (String, String)>,
    intern: &mut InternTable,
) -> (HotSourceRecord, EditSourceRecord) {
    let py_imports: Vec<CachedPyImport> = parsed_imports
        .iter()
        .map(|(alias, (module, name))| CachedPyImport {
            alias: alias.clone(),
            module_dunder: module.replace('.', "__"),
            name: name.clone(),
        })
        .collect();
    let all_idents = intern_code_idents(source, intern);
    let static_direct_targets = vec![node_id.to_owned()];

    let mut hot_case = HotCaseRecord {
        id: format!("suite:{path}"),
        description: format!("./{path}"),
        self_if_targets_empty: false,
        resolved_direct_targets: Vec::new(),
        unbound_idents: Vec::new(),
    };
    let mut edit_case = EditCaseRecord {
        static_direct_targets,
        ts_imports: Vec::new(),
        ts_asset_bases: Vec::new(),
        py_imports,
        bound_idents: Vec::new(),
    };
    resolve_py_case(&all_idents, &mut hot_case, &mut edit_case, lookup, intern);

    (
        HotSourceRecord {
            source_node_id: node_id.to_owned(),
            language: WitnessLang::Python,
            path: path.to_owned(),
            is_rust_statement: false,
            cases: vec![hot_case],
        },
        EditSourceRecord {
            body_ref_deps: Vec::new(),
            cases: vec![edit_case],
        },
    )
}

fn resolve_ts_case(
    all_idents: &[u32],
    hot_case: &mut HotCaseRecord,
    edit_case: &mut EditCaseRecord,
    lookup: ModuleLookup<'_>,
    intern: &InternTable,
) {
    let mut direct: BTreeSet<NodeId> = edit_case.static_direct_targets.iter().cloned().collect();
    let mut bound: BTreeSet<&str> = BTreeSet::new();

    for imp in &edit_case.ts_imports {
        let index_mod;
        let module_key = if lookup.module_has_nodes(&imp.module) {
            imp.module.as_str()
        } else {
            index_mod = format!("{}__index", imp.module);
            index_mod.as_str()
        };
        lookup.visit_ts_symbols(
            module_key,
            |sym_id, sym_name, sym_lang, is_default_export, exported| {
                if sym_lang == "ts"
                    && match imp.imported_name.as_str() {
                        "default" => is_default_export,
                        "*" => exported,
                        name => name == sym_name,
                    }
                {
                    bound.insert(imp.imported_name.as_str());
                    bound.insert(imp.local_name.as_str());
                    direct.insert(sym_id.to_owned());
                }
            },
        );
    }

    for base in &edit_case.ts_asset_bases {
        for candidate in [
            base.as_str(),
            &format!("{base}.js"),
            &format!("{base}/index.js"),
        ] {
            if let Some(asset_id) = lookup.find_id_by_module_and_name("__assets__", candidate) {
                direct.insert(asset_id.to_owned());
            }
        }
    }

    let mut bound_ids = Vec::new();
    for b in bound {
        if let Some(id) = intern.get(b) {
            if all_idents.binary_search(&id).is_ok() {
                bound_ids.push(id);
            }
        }
    }
    bound_ids.sort_unstable();
    bound_ids.dedup();
    hot_case.resolved_direct_targets = direct.into_iter().collect();
    hot_case.unbound_idents = subtract_sorted_u32(all_idents, &bound_ids);
    edit_case.bound_idents = bound_ids;
}

fn resolve_py_case(
    all_idents: &[u32],
    hot_case: &mut HotCaseRecord,
    edit_case: &mut EditCaseRecord,
    lookup: ModuleLookup<'_>,
    intern: &InternTable,
) {
    let mut direct: BTreeSet<NodeId> = edit_case.static_direct_targets.iter().cloned().collect();
    let mut bound: BTreeSet<&str> = BTreeSet::new();

    for imp in &edit_case.py_imports {
        if let Some(sym_id) = lookup.find_id_by_module_and_name(&imp.module_dunder, &imp.name) {
            bound.insert(imp.name.as_str());
            bound.insert(imp.alias.as_str());
            direct.insert(sym_id.to_owned());
        }
    }

    let mut bound_ids = Vec::new();
    for b in bound {
        if let Some(id) = intern.get(b) {
            if all_idents.binary_search(&id).is_ok() {
                bound_ids.push(id);
            }
        }
    }
    bound_ids.sort_unstable();
    bound_ids.dedup();
    hot_case.resolved_direct_targets = direct.into_iter().collect();
    hot_case.unbound_idents = subtract_sorted_u32(all_idents, &bound_ids);
    edit_case.bound_idents = bound_ids;
}

fn reresolve_source_record(
    hot_src: &mut HotSourceRecord,
    edit_src: &mut EditSourceRecord,
    graph: &SemanticGraph,
    intern: &InternTable,
) -> bool {
    let mut changed = false;
    let lookup = ModuleLookup::Graph(graph);
    for (hot_case, edit_case) in hot_src.cases.iter_mut().zip(&mut edit_src.cases) {
        let mut all_idents =
            Vec::with_capacity(hot_case.unbound_idents.len() + edit_case.bound_idents.len());
        merge_sorted_u32(
            &hot_case.unbound_idents,
            &edit_case.bound_idents,
            &mut all_idents,
        );
        let prev_targets = hot_case.resolved_direct_targets.clone();
        let prev_bound = edit_case.bound_idents.clone();
        match hot_src.language {
            WitnessLang::TypeScript => {
                resolve_ts_case(&all_idents, hot_case, edit_case, lookup, intern);
            }
            WitnessLang::Python => {
                resolve_py_case(&all_idents, hot_case, edit_case, lookup, intern);
            }
            WitnessLang::Rust => {}
        }
        if hot_case.resolved_direct_targets != prev_targets || edit_case.bound_idents != prev_bound
        {
            changed = true;
        }
    }
    changed
}

fn discover_plugin_bucket(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    lang_id: &str,
) -> Result<Option<(PluginLangBucket, Vec<NodeId>)>, String> {
    let cases = registry.get_adapter(lang_id)?.discover_tests(graph)?;
    if cases.is_empty() {
        return Ok(None);
    }
    let mut ref_deps: BTreeSet<NodeId> = BTreeSet::new();
    if lang_id == "blood" {
        for case in &cases {
            if let Some(node) = graph.get_node(&case.node_id) {
                for edge in &node.edges {
                    ref_deps.insert(edge.to.as_str().to_owned());
                }
                for dep in collect_body_ref_deps(node) {
                    ref_deps.insert(dep);
                }
            }
        }
    }
    let witnesses = cases
        .into_iter()
        .map(|case| PluginWitnessRecord {
            id: case.witness.id,
            description: case.witness.description,
            target_nodes: case.witness.target_nodes,
        })
        .collect();
    Ok(Some((
        PluginLangBucket {
            lang_id: lang_id.to_owned(),
            witnesses,
        },
        ref_deps.into_iter().collect(),
    )))
}

fn validate_intern_table(bytes: &[u8], offsets: &[u32]) -> Result<(), String> {
    if offsets.is_empty() {
        if !bytes.is_empty() {
            return Err("Non-empty intern bytes with empty offsets".into());
        }
        return Ok(());
    }
    if offsets[0] != 0 || (*offsets.last().unwrap() as usize) != bytes.len() {
        return Err("Invalid intern table boundary offsets".into());
    }
    let mut prev_str: Option<&str> = None;
    for pair in offsets.windows(2) {
        let start = pair[0] as usize;
        let end = pair[1] as usize;
        if start > end || end > bytes.len() {
            return Err("Out-of-bounds intern table offset".into());
        }
        let s = std::str::from_utf8(&bytes[start..end])
            .map_err(|_| "Invalid UTF-8 in intern table".to_string())?;
        if let Some(prev) = prev_str {
            if prev >= s {
                return Err("Intern table entries are not strictly sorted".into());
            }
        }
        prev_str = Some(s);
    }
    Ok(())
}

fn write_u32(out: &mut Vec<u8>, value: usize) -> Result<(), String> {
    let v = u32::try_from(value).map_err(|_| "Witness index length exceeds u32".to_string())?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn write_varint_u32(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn write_str(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    write_varint_u32(
        out,
        u32::try_from(s.len()).map_err(|_| "Witness index string length exceeds u32")?,
    );
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

#[cfg(test)]
fn write_str_vec(out: &mut Vec<u8>, items: &[String]) -> Result<(), String> {
    write_varint_u32(
        out,
        u32::try_from(items.len()).map_err(|_| "Witness index vector length exceeds u32")?,
    );
    for s in items {
        write_str(out, s)?;
    }
    Ok(())
}

fn write_sorted_u32_deltas(out: &mut Vec<u8>, items: &[u32]) -> Result<(), String> {
    write_varint_u32(
        out,
        u32::try_from(items.len()).map_err(|_| "Witness index ident list exceeds u32")?,
    );
    let mut prev = 0u32;
    for (i, &v) in items.iter().enumerate() {
        let delta = if i == 0 {
            v
        } else {
            v.checked_sub(prev)
                .and_then(|d| d.checked_sub(1))
                .ok_or_else(|| "Unsorted identifier IDs during encoding".to_string())?
        };
        write_varint_u32(out, delta);
        prev = v;
    }
    Ok(())
}

fn read_varint_u32_slice(r: &mut Reader<'_>) -> Result<u32, String> {
    r.read_varint_u32()
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "Witness index integer overflow".to_string())?;
        if end > self.buf.len() {
            return Err("Unexpected EOF in witness index".into());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(format!("Invalid boolean tag {v} in witness index")),
        }
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn read_varint_u32(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            let low = u32::from(b & 0x7f);
            if shift == 28 && low > 0x0f {
                return Err("Varint u32 overflow in witness index".into());
            }
            value |= low << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err("Unterminated varint u32 in witness index".into())
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_varint_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Invalid UTF-8 string in witness index".to_string())
    }

    fn read_str_vec(&mut self) -> Result<Vec<String>, String> {
        let len = self.read_varint_u32()? as usize;
        let mut out = Vec::with_capacity(len.min(self.remaining()));
        for _ in 0..len {
            out.push(self.read_str()?);
        }
        Ok(out)
    }

    fn read_sorted_u32_deltas(&mut self, intern_count: u32) -> Result<Vec<u32>, String> {
        let len = self.read_varint_u32()? as usize;
        let mut out = Vec::with_capacity(len.min(self.remaining()));
        let mut prev = 0u32;
        for i in 0..len {
            let delta = self.read_varint_u32()?;
            let id = if i == 0 {
                delta
            } else {
                prev.checked_add(1)
                    .and_then(|v| v.checked_add(delta))
                    .ok_or_else(|| "Ident delta overflow in witness index".to_string())?
            };
            if id >= intern_count {
                return Err("Out-of-range interned identifier ID in witness index".into());
            }
            out.push(id);
            prev = id;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suites::all_witnesses;
    use crate::{asset_node, create_default_language_registry};
    use ket_core::{
        Contract, Edge, EdgeKind, SemanticGraph, SemanticNode, SpanBindingMode, SymbolSpanKind,
        SymbolSpanRef,
    };

    fn make_node(
        id: &str,
        module: &str,
        name: &str,
        kind: NodeKind,
        language: &str,
        file_path: &str,
        body: &str,
    ) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: module.into(),
            kind,
            name: name.to_string(),
            language: language.into(),
            file_path: Some(file_path.into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: name.to_string(),
                behavior_tags: Vec::new(),
                signature_spans: Vec::new(),
            },
            body: body.to_string(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: false,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn assert_exact_equivalence(
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        index: &WitnessIndex,
        label: &str,
    ) {
        let exhaustive = all_witnesses(registry, graph).expect("exhaustive all_witnesses");
        let expanded = index.expand_all(graph);
        let mut expected_tuples: Vec<(String, String, Vec<String>)> = exhaustive
            .iter()
            .map(|w| (w.id.clone(), w.description.clone(), w.target_nodes.clone()))
            .collect();
        let mut actual_tuples: Vec<(String, String, Vec<String>)> = expanded
            .iter()
            .map(|w| (w.id.clone(), w.description.clone(), w.target_nodes.clone()))
            .collect();
        expected_tuples.sort();
        actual_tuples.sort();
        assert_eq!(
            actual_tuples, expected_tuples,
            "expand_all diverged from all_witnesses at step '{label}'"
        );

        for node in graph.nodes.values() {
            let mut expected_for_node: Vec<(String, String)> = exhaustive
                .iter()
                .filter(|w| w.target_nodes.iter().any(|t| t == &node.id))
                .map(|w| (w.id.clone(), w.description.clone()))
                .collect();
            let mut actual_for_node: Vec<(String, String)> = index
                .witnesses_for_node_owned(graph, node)
                .expect("witnesses_for_node_owned")
                .into_iter()
                .map(|w| (w.id, w.description))
                .collect();
            expected_for_node.sort_unstable();
            actual_for_node.sort_unstable();
            assert_eq!(
                actual_for_node, expected_for_node,
                "witnesses_for_node_owned diverged for node '{}' at step '{label}'",
                node.id
            );
        }
    }

    #[test]
    fn witness_index_exact_equivalence_and_incremental_updates() {
        let registry = create_default_language_registry();
        let mut graph = SemanticGraph::new(Vec::new());

        graph.upsert_node(make_node(
            "rs_fn_compute",
            "math",
            "compute",
            NodeKind::Function,
            "rs",
            "src/math.rs",
            "pub fn compute(x: i32) -> i32 { x + 1 }",
        ));
        graph.upsert_node(make_node(
            "rs_fn_helper",
            "math",
            "helper",
            NodeKind::Function,
            "rs",
            "src/math.rs",
            "pub fn helper(x: i32) -> i32 { x * 2 }",
        ));
        let mut rs_test = make_node(
            "rs_fn_test_compute",
            "math",
            "test_compute",
            NodeKind::Function,
            "rs",
            "src/math.rs",
            "fn test_compute() { assert_eq!(compute(1), 2); }",
        );
        rs_test.leading_trivia = Some("#[test]".to_string());
        rs_test.span_indexed = true;
        rs_test.symbol_spans = vec![SymbolSpanRef {
            start: 31,
            end: 38,
            target: SymbolRefTarget::Node {
                node_id: "rs_fn_compute".into(),
            },
            kind: SymbolSpanKind::Reference,
            binding_mode: SpanBindingMode::Direct,
        }];
        rs_test.edges.push(Edge {
            to: "rs_fn_helper".into(),
            kind: EdgeKind::Calls,
        });
        graph.upsert_node(rs_test);

        graph.upsert_node(make_node(
            "rs_stmt_orphan",
            "math",
            "__stmt_1__",
            NodeKind::Statement,
            "rs",
            "src/math.rs",
            "mod orphan_tests { #[test] fn test_orphan_only() { ghost_symbol(); } }",
        ));

        graph.upsert_node(make_node(
            "ts_util_index_foo",
            "src__util__index",
            "sharedName",
            NodeKind::Function,
            "ts",
            "src/util/index.ts",
            "export function sharedName() { return 1; }",
        ));
        graph.upsert_node(make_node(
            "ts_other_foo",
            "src__other",
            "sharedName",
            NodeKind::Function,
            "ts",
            "src/other.ts",
            "export function sharedName() { return 2; }",
        ));
        graph.upsert_node(asset_node("src/fixture.js", b"module.exports = 1;"));
        graph.upsert_node(asset_node(
            "src/app.test.ts",
            b"import { sharedName } from './util';\nconst f = './fixture';\nsharedName();\n",
        ));

        graph.upsert_node(make_node(
            "py_mod_calc",
            "pkg__calc",
            "calc_fn",
            NodeKind::Function,
            "py",
            "pkg/calc.py",
            "def calc_fn(): return 1",
        ));
        graph.upsert_node(make_node(
            "py_other_calc",
            "pkg__other",
            "calc_fn",
            NodeKind::Function,
            "py",
            "pkg/other.py",
            "def calc_fn(): return 2",
        ));
        graph.upsert_node(asset_node(
            "tests/test_calc.py",
            b"from pkg.calc import calc_fn as c\nc()\n",
        ));

        let blood_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            blood_dir.path().join("calc.blood"),
            "namespace calc\nfn add(x: u64) -> u64 { x }\ntest \"add works\" { assert add(1) == 1 }\n",
        )
        .unwrap();
        let blood_ingested = registry
            .get_adapter("blood")
            .unwrap()
            .ingest(blood_dir.path())
            .unwrap();
        let mut blood_test_id = String::new();
        for node in blood_ingested.graph.nodes.values().cloned() {
            if node.name.starts_with("test ") {
                blood_test_id = node.id.clone();
            }
            graph.upsert_node(node);
        }
        assert!(!blood_test_id.is_empty());

        let mut index = WitnessIndex::build(&registry, &graph).expect("build witness index");
        assert_exact_equivalence(&registry, &graph, &index, "initial");

        let tmp_idx_dir = tempfile::tempdir().unwrap();
        let tmp_idx_path = tmp_idx_dir.path().join("witness-index.bin");
        let encoded = index.encode_binary().expect("encode witness index");
        std::fs::write(&tmp_idx_path, &encoded).unwrap();
        let mut decoded =
            WitnessIndex::decode_binary_file(&tmp_idx_path).expect("decode witness index file");
        assert!(decoded.is_file_backed());
        assert!(matches!(decoded.edit_meta, EditMetaState::Deferred(_)));
        assert_exact_equivalence(&registry, &graph, &decoded, "decoded_file_v3_backed");
        assert!(decoded.is_file_backed());
        assert!(matches!(decoded.edit_meta, EditMetaState::Deferred(_)));

        let v3_path = tmp_idx_dir.path().join("witness-index.v3.bin");
        let encoded_v3 = index.encode_binary_v3().expect("encode legacy v3");
        std::fs::write(&v3_path, &encoded_v3).unwrap();
        let decoded_v3 =
            WitnessIndex::decode_binary_file(&v3_path).expect("decode legacy v3 witness index");
        assert!(decoded_v3.is_file_backed());
        assert_exact_equivalence(&registry, &graph, &decoded_v3, "decoded_legacy_v3");
        assert!(
            encoded.len() < encoded_v3.len(),
            "v4 witness index ({} B) must be smaller than legacy v3 ({} B)",
            encoded.len(),
            encoded_v3.len()
        );

        let v2_path = tmp_idx_dir.path().join("witness-index.v2.bin");
        let encoded_v2 = index.encode_binary_v2().expect("encode legacy v2");
        std::fs::write(&v2_path, &encoded_v2).unwrap();
        let decoded_v2 =
            WitnessIndex::decode_binary_file(&v2_path).expect("decode legacy v2 witness index");
        assert!(!decoded_v2.is_file_backed());
        assert_exact_equivalence(&registry, &graph, &decoded_v2, "decoded_legacy_v2");

        let prev = graph.clone();
        let mut edited_helper = graph.get_node("rs_fn_helper").unwrap().clone();
        edited_helper.body = "pub fn helper(x: i32) -> i32 { x * 3 }".to_string();
        graph.upsert_node(edited_helper);
        let stats = decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_eq!(stats.reextracted_sources, 0);
        assert!(!stats.rebuilt_postings);
        assert_exact_equivalence(&registry, &graph, &decoded, "non_test_rust_edit");

        let prev = graph.clone();
        let mut renamed_compute = graph.get_node("rs_fn_compute").unwrap().clone();
        renamed_compute.name = "compute_v2".to_string();
        graph.upsert_node(renamed_compute);
        let stats = decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert!(stats.reextracted_sources >= 1);
        assert_exact_equivalence(&registry, &graph, &decoded, "rust_symbol_rename");

        let prev = graph.clone();
        graph.upsert_node(make_node(
            "rs_fn_ghost",
            "math",
            "ghost_symbol",
            NodeKind::Function,
            "rs",
            "src/math.rs",
            "pub fn ghost_symbol() {}",
        ));
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "rust_stmt_gains_target");

        let prev = graph.clone();
        graph.remove_node("rs_fn_ghost");
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "rust_stmt_loses_target");

        let prev = graph.clone();
        graph.upsert_node(make_node(
            "ts_util_direct_other",
            "src__util",
            "unrelatedExport",
            NodeKind::Function,
            "ts",
            "src/util.ts",
            "export function unrelatedExport() {}",
        ));
        let stats = decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_eq!(stats.reextracted_sources, 0);
        assert_eq!(stats.reresolved_sources, 1);
        assert_exact_equivalence(&registry, &graph, &decoded, "ts_shadow_index_module");

        let prev = graph.clone();
        graph.remove_node("ts_util_direct_other");
        graph.remove_node("ts_util_index_foo");
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "ts_import_deleted_unbound_fallback");

        let prev = graph.clone();
        let fixture_id = graph
            .find_by_module_and_name("__assets__", "src/fixture.js")
            .unwrap()
            .id
            .clone();
        graph.remove_node(&fixture_id);
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "ts_asset_removed");

        let prev = graph.clone();
        graph.remove_node("py_mod_calc");
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "py_import_deleted");

        let prev = graph.clone();
        let ts_test_id = graph
            .find_by_module_and_name("__assets__", "src/app.test.ts")
            .unwrap()
            .id
            .clone();
        let mut renamed_test = graph.get_node(&ts_test_id).unwrap().clone();
        renamed_test.file_path = Some("src/app.txt".into());
        graph.upsert_node(renamed_test);
        graph.remove_node(&blood_test_id);
        decoded.update_from_diff(&prev, &graph, &registry).unwrap();
        assert_exact_equivalence(&registry, &graph, &decoded, "test_renamed_and_blood_deleted");

        let reencoded = decoded.encode_binary().expect("re-encode after updates");
        let redecoded = WitnessIndex::decode_binary(&reencoded).expect("re-decode");
        assert_exact_equivalence(&registry, &graph, &redecoded, "final_redecoded");
    }

    #[test]
    fn witness_index_binary_codec_rejects_corrupt_inputs() {
        let registry = create_default_language_registry();
        let mut graph = SemanticGraph::new(Vec::new());
        let mut t = make_node(
            "rs_test_1",
            "lib",
            "test_one",
            NodeKind::Function,
            "rs",
            "src/lib.rs",
            "fn test_one() { assert!(true); }",
        );
        t.leading_trivia = Some("#[test]".to_string());
        graph.upsert_node(t);

        let mut idx = WitnessIndex::build(&registry, &graph).unwrap();
        let valid = idx.encode_binary().unwrap();
        let valid_v2 = idx.encode_binary_v2().unwrap();

        assert!(WitnessIndex::decode_binary(&[]).is_err());
        assert!(WitnessIndex::decode_binary(&valid[..40]).is_err());
        assert!(WitnessIndex::decode_binary(&valid[..valid.len() - 2]).is_err());

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xff;
        assert!(WitnessIndex::decode_binary(&bad_magic).is_err());

        let mut bad_ver = valid.clone();
        bad_ver[8..12].copy_from_slice(&999u32.to_le_bytes());
        assert!(WitnessIndex::decode_binary(&bad_ver).is_err());

        let mut bad_flags = valid.clone();
        bad_flags[12..16].copy_from_slice(&7u32.to_le_bytes());
        assert!(WitnessIndex::decode_binary(&bad_flags).is_err());

        let mut bad_hdr_checksum = valid.clone();
        bad_hdr_checksum[44] ^= 0x01;
        assert!(WitnessIndex::decode_binary(&bad_hdr_checksum).is_err());

        let mut bad_payload = valid;
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0x55;
        assert!(WitnessIndex::decode_binary(&bad_payload).is_err());

        assert!(WitnessIndex::decode_binary(&valid_v2[..HEADER_LEN - 1]).is_err());
        let mut bad_v2_hot = valid_v2.clone();
        bad_v2_hot[40] ^= 0x01;
        assert!(WitnessIndex::decode_binary(&bad_v2_hot).is_err());
        let mut bad_v2_edit = valid_v2;
        bad_v2_edit[120] ^= 0x01;
        assert!(WitnessIndex::decode_binary(&bad_v2_edit).is_err());
    }
}
