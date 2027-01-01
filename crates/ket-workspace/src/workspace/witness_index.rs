//! Versioned disk persistence, incremental maintenance, and snapshot lookup for discovered
//! test witnesses.
//!
//! Isolated from semantic search (`discovery.rs`) so witness caching evolves independently.
//! The persisted file `.ket/witness-index.bin` is a derived, non-authoritative acceleration
//! structure protected by magic bytes, format/semantics versions, bounded `zstd` decompression,
//! and a `SHA-512` checksum. Missing, stale, symlinked, or corrupted files safely fall back
//! to incremental catch-up from a known frontier snapshot or full rebuild.

use ket_core::{
    CacheMetricsSnapshot, CacheSlotId, FrontierId, SemanticGraph, SemanticNodeMeta,
    SharedBoundedCache, WorkspaceCacheBudgets, WorkspaceCachePool,
};
use ket_crypto::persistence::write_atomic;
use ket_lang::suites::{
    ExpandedWitnessSummary, WitnessIndex, WitnessIndexUpdateStats, WitnessSummaryOwned,
};
use ket_lang::LanguageRegistry;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Derived persisted witness index file stored directly under `.ket/`.
pub(crate) const WITNESS_INDEX_FILE: &str = "witness-index.bin";
const MAX_PERSISTED_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Compact, factored witness index used when assembling `ket_read`, `ket_status`, and
/// `ket_explore` responses.
#[derive(Debug, Clone, Default)]
pub struct DiscoveredWitnessIndex {
    inner: WitnessIndex,
}

impl DiscoveredWitnessIndex {
    pub(crate) const fn from_index(inner: WitnessIndex) -> Self {
        Self { inner }
    }

    pub(crate) const fn inner(&self) -> &WitnessIndex {
        &self.inner
    }

    /// Return the total number of discovered witness suites in `O(1)` without materializing a
    /// file-backed witness index.
    pub fn suite_count(&self) -> usize {
        self.inner.suite_count()
    }

    pub(crate) fn witnesses_for_node_meta_owned(
        &self,
        graph: &SemanticGraph,
        meta: &SemanticNodeMeta,
    ) -> Result<Vec<WitnessSummaryOwned>, String> {
        self.inner.witnesses_for_node_meta_owned(graph, meta)
    }

    pub(crate) fn expanded_witnesses_for_node_metas(
        &self,
        graph: &SemanticGraph,
        metas: &[&SemanticNodeMeta],
    ) -> Vec<ExpandedWitnessSummary> {
        self.inner.expanded_witnesses_for_node_metas(graph, metas)
    }

    pub fn expand_status_json(&self, graph: &SemanticGraph) -> Vec<Value> {
        self.inner
            .expand_all(graph)
            .into_iter()
            .map(|w| json!({ "id": w.id, "targetNodes": w.target_nodes }))
            .collect()
    }

    pub(crate) fn count_visible_suites_meta<P>(
        &self,
        graph: &SemanticGraph,
        matching_metas: Option<&[&SemanticNodeMeta]>,
        is_denied: Option<P>,
    ) -> (usize, bool)
    where
        P: Fn(&SemanticNodeMeta) -> bool,
    {
        self.inner
            .count_visible_suites_meta(graph, matching_metas, is_denied)
    }
}

/// In-memory cached witness index paired with its structurally-shared `SemanticGraph` snapshot
/// Key identifying a cached historical witness snapshot by merkle root and registry fingerprints.
pub(crate) type WitnessSnapshotCacheKey = (String, BTreeMap<String, String>);

/// Byte-budgeted cache of derived historical witness snapshots.
pub(crate) type WitnessSnapshotCache =
    Arc<SharedBoundedCache<WitnessSnapshotCacheKey, DiscoveredWitnessIndex>>;

/// and a byte-budgeted LRU cache for pinned historical snapshot reads.
#[derive(Debug)]
pub struct CachedWitnessState {
    pub(crate) merkle_root: String,
    pub(crate) registry_fingerprints: BTreeMap<String, String>,
    pub(crate) base_graph: SemanticGraph,
    pub(crate) index: Arc<DiscoveredWitnessIndex>,
    pub(crate) persisted_merkle_root: Option<String>,
    pub(crate) snapshot_cache: WitnessSnapshotCache,
}

impl CachedWitnessState {
    pub(crate) fn attach_cache_pool(&self, pool: &Arc<WorkspaceCachePool>) {
        self.index.inner().attach_cache_pool(pool);
        self.snapshot_cache.attach_pool(pool);
    }

    pub(crate) fn invalidate_caches(&self) {
        self.index.inner().invalidate_caches();
        self.snapshot_cache.invalidate_all();
    }

    pub(crate) fn cache_metrics(&self, budgets: &WorkspaceCacheBudgets) -> Vec<CacheMetricsSnapshot> {
        let mut out = Vec::new();
        if let Some(m) = self.index.inner().cache_metrics() {
            out.push(m);
        } else {
            out.push(CacheMetricsSnapshot {
                name: "witness_blocks".into(),
                budget_bytes: budgets.witness_block_bytes as u64,
                shared_holders: Arc::strong_count(&self.index),
                ..CacheMetricsSnapshot::default()
            });
        }
        out.push(
            self.snapshot_cache
                .snapshot("witness_snapshots", Arc::strong_count(&self.snapshot_cache)),
        );
        out
    }

    pub(crate) fn directory_bytes(&self) -> u64 {
        self.index.inner().directory_bytes()
    }
}

/// Return the path to `.ket/witness-index.bin` for `store_root`.
pub(crate) fn witness_index_path(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join(WITNESS_INDEX_FILE)
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Safely load and validate `.ket/witness-index.bin`, returning `None` on missing, symlinked,
/// oversized, truncated, incompatible, or corrupted files.
pub(crate) fn load_persisted(store_root: &Path) -> Option<WitnessIndex> {
    let ket_dir = store_root.join(".ket");
    let path = witness_index_path(store_root);
    if is_symlink_path(&ket_dir) || is_symlink_path(&path) {
        return None;
    }
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PERSISTED_FILE_BYTES {
        return None;
    }
    let index = WitnessIndex::decode_binary_file_with_hasher(&path, ket_crypto::fast_sha512).ok()?;
    if index.has_uncacheable_plugin() {
        return None;
    }
    Some(index)
}

/// Best-effort atomic write of `.ket/witness-index.bin`.
///
/// Never fails reads or writes on read-only stores or symlinks; the file is strictly a derived
/// acceleration cache. Returns `true` if persisted to disk.
pub(crate) fn persist_best_effort(store_root: &Path, index: &mut WitnessIndex) -> bool {
    if index.has_uncacheable_plugin() {
        return false;
    }
    let ket_dir = store_root.join(".ket");
    let path = witness_index_path(store_root);
    if !ket_dir.is_dir() || is_symlink_path(&ket_dir) || is_symlink_path(&path) {
        return false;
    }
    let Ok(bytes) = index.encode_binary_with_hasher(ket_crypto::fast_sha512) else {
        return false;
    };
    if write_atomic(&path, &bytes).is_ok() {
        index.defer_edit_metadata_to_file_with_hasher(&path, &bytes, ket_crypto::fast_sha512);
        true
    } else {
        false
    }
}

/// Build and durably persist `.ket/witness-index.bin` during genesis publication,
/// propagating storage/disk-exhaustion write failures so publication never commits partially.
pub(crate) fn build_and_persist_genesis_strict(
    store_root: &Path,
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
) -> Result<(), String> {
    let t_build = std::time::Instant::now();
    let Ok(mut idx) = WitnessIndex::build(registry, graph) else {
        return Ok(());
    };
    ket_core::startup_profile_span("witness.build", t_build, "");
    let t_persist = std::time::Instant::now();
    if !idx.has_uncacheable_plugin() {
        let ket_dir = store_root.join(".ket");
        let path = witness_index_path(store_root);
        if ket_dir.is_dir() && !is_symlink_path(&ket_dir) && !is_symlink_path(&path) {
            let bytes = idx.encode_binary_with_hasher(ket_crypto::fast_sha512)?;
            write_atomic(&path, &bytes)?;
        }
    }
    ket_core::startup_profile_span("witness.encode_write_sync", t_persist, "");
    Ok(())
}

/// Build and durably persist `.ket/witness-index.bin` by streaming nodes sequentially from
/// a verified `.kpack` archive while resolving symbol metadata against a file-backed graph.
pub(crate) fn build_and_persist_genesis_streaming_strict(
    store_root: &Path,
    registry: &LanguageRegistry,
    file_backed_graph: &SemanticGraph,
    pack_path: &Path,
    pack_id: &str,
    max_workers: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), String> {
    let t_build = std::time::Instant::now();
    let built = WitnessIndex::build_from_streaming_nodes(
        registry,
        file_backed_graph,
        max_workers,
        |on_node| {
            crate::object_pack::stream_kpack_blocks_wave_parallel(
                pack_path,
                pack_id,
                max_workers,
                cancel,
                |nodes| {
                    let mut candidates = Vec::new();
                    for node in nodes {
                        let plugin_candidate = !node.kind.is_secret()
                            && !node.is_opaque_scope()
                            && registry.may_discover_plugin_tests(&node.language);
                        let is_candidate = if plugin_candidate {
                            true
                        } else if node.file_path.is_none() {
                            false
                        } else if node.kind == ket_core::NodeKind::Asset {
                            node.file_path.as_deref().is_some_and(|p| {
                                Path::new(p)
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .is_some_and(|ext| {
                                        ext.eq_ignore_ascii_case("ts")
                                            || ext.eq_ignore_ascii_case("tsx")
                                            || ext.eq_ignore_ascii_case("js")
                                            || ext.eq_ignore_ascii_case("jsx")
                                            || ext.eq_ignore_ascii_case("mjs")
                                            || ext.eq_ignore_ascii_case("cjs")
                                            || ext.eq_ignore_ascii_case("py")
                                    })
                            })
                        } else {
                            node.language == "rs"
                                && match node.kind {
                                    ket_core::NodeKind::Function => {
                                        node.leading_trivia
                                            .as_deref()
                                            .is_some_and(ket_lang::rust_lang::has_test_attribute)
                                            || node.body.contains("#[test]")
                                    }
                                    ket_core::NodeKind::Statement => node.body.contains("#[test]"),
                                    _ => false,
                                }
                        };
                        if is_candidate {
                            candidates.push(node.clone());
                        }
                    }
                    Ok(candidates)
                },
                |candidates| {
                    for node in candidates {
                        on_node(node)?;
                    }
                    Ok(())
                },
            )
        },
    );
    let mut idx = match built {
        Ok(idx) => idx,
        Err(err) => {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(err);
            }
            return Ok(());
        }
    };
    ket_core::startup_profile_span("witness.build_streaming", t_build, "");
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err("Genesis cancelled before witness index persistence".into());
    }
    let t_persist = std::time::Instant::now();
    if !idx.has_uncacheable_plugin() {
        let ket_dir = store_root.join(".ket");
        let path = witness_index_path(store_root);
        if ket_dir.is_dir() && !is_symlink_path(&ket_dir) && !is_symlink_path(&path) {
            let bytes = idx.encode_binary_with_hasher(ket_crypto::fast_sha512)?;
            write_atomic(&path, &bytes)?;
        }
    }
    ket_core::startup_profile_span("witness.encode_write_sync", t_persist, "");
    Ok(())
}

fn find_matching_snapshot<'a>(
    frontier_snapshots: &'a BTreeMap<FrontierId, SemanticGraph>,
    genesis_graph: &'a SemanticGraph,
    target_merkle_root: &str,
) -> Option<&'a SemanticGraph> {
    if genesis_graph.merkle_root_hex() == target_merkle_root {
        return Some(genesis_graph);
    }
    frontier_snapshots
        .values()
        .find(|g| g.merkle_root_hex() == target_merkle_root)
}

/// Resolve the up-to-date witness index for `current_graph`, reusing:
/// 1. In-memory warm cache (`O(1)` when Merkle root and registry fingerprints match).
/// 2. In-memory incremental diff update (`O(|diff| + |affected|)`) on post-edit reads.
/// 3. Persisted `.ket/witness-index.bin` (exact hit or incremental catch-up from a known
///    frontier snapshot such as `genesis`).
/// 4. Clean rebuild + atomic persist on missing, stale, or corrupted caches.
pub fn resolve_live_index(
    slot: &mut Option<CachedWitnessState>,
    store_root: &Path,
    registry: &LanguageRegistry,
    current_graph: &SemanticGraph,
    genesis_graph: &SemanticGraph,
    frontier_snapshots: &BTreeMap<FrontierId, SemanticGraph>,
) -> Result<(Arc<DiscoveredWitnessIndex>, Option<WitnessIndexUpdateStats>), String> {
    let current_root = current_graph.merkle_root_hex();
    let current_fps = registry.witness_registry_fingerprints()?;

    if let Some(cached) = slot.as_ref() {
        if cached.merkle_root == current_root
            && cached.registry_fingerprints == current_fps
            && !cached.index.inner().has_uncacheable_plugin()
        {
            return Ok((Arc::clone(&cached.index), None));
        }
    }

    if let Some(cached) = slot.take() {
        let mut next_index = cached.index.inner().clone();
        let stats = next_index.update_from_diff(&cached.base_graph, current_graph, registry)?;
        let arc = Arc::new(DiscoveredWitnessIndex::from_index(next_index));
        *slot = Some(CachedWitnessState {
            merkle_root: current_root,
            registry_fingerprints: current_fps,
            base_graph: current_graph.clone(),
            index: Arc::clone(&arc),
            persisted_merkle_root: cached.persisted_merkle_root,
            snapshot_cache: cached.snapshot_cache,
        });
        return Ok((arc, Some(stats)));
    }

    let budgets = WorkspaceCacheBudgets::from_env();
    if let Some(mut disk_index) = load_persisted(store_root) {
        disk_index.apply_cache_budgets(&budgets);
        if disk_index.matches_exact(&current_root, &current_fps) {
            if !disk_index.is_file_backed() || !disk_index.has_suite_targets() {
                let _ = persist_best_effort(store_root, &mut disk_index);
            }
            let arc = Arc::new(DiscoveredWitnessIndex::from_index(disk_index));
            *slot = Some(CachedWitnessState {
                merkle_root: current_root.clone(),
                registry_fingerprints: current_fps,
                base_graph: current_graph.clone(),
                index: Arc::clone(&arc),
                persisted_merkle_root: Some(current_root),
                snapshot_cache: Arc::new(SharedBoundedCache::new(
                    CacheSlotId::WitnessSnapshots,
                    budgets.witness_snapshot_bytes,
                )),
            });
            return Ok((arc, None));
        }
        if disk_index.builtin_parsers_compatible(&current_fps) {
            if let Some(base_snap) = find_matching_snapshot(
                frontier_snapshots,
                genesis_graph,
                disk_index.graph_merkle_root(),
            ) {
                let stats = disk_index.update_from_diff(base_snap, current_graph, registry)?;
                let persisted = persist_best_effort(store_root, &mut disk_index);
                let arc = Arc::new(DiscoveredWitnessIndex::from_index(disk_index));
                *slot = Some(CachedWitnessState {
                    merkle_root: current_root.clone(),
                    registry_fingerprints: current_fps,
                    base_graph: current_graph.clone(),
                    index: Arc::clone(&arc),
                    persisted_merkle_root: persisted.then_some(current_root),
                    snapshot_cache: Arc::new(SharedBoundedCache::new(
                        CacheSlotId::WitnessSnapshots,
                        budgets.witness_snapshot_bytes,
                    )),
                });
                return Ok((arc, Some(stats)));
            }
        }
    }

    let mut built = WitnessIndex::build(registry, current_graph)?;
    let persisted = persist_best_effort(store_root, &mut built);
    let arc = Arc::new(DiscoveredWitnessIndex::from_index(built));
    *slot = Some(CachedWitnessState {
        merkle_root: current_root.clone(),
        registry_fingerprints: current_fps,
        base_graph: current_graph.clone(),
        index: Arc::clone(&arc),
        persisted_merkle_root: persisted.then_some(current_root),
        snapshot_cache: Arc::new(SharedBoundedCache::new(
            CacheSlotId::WitnessSnapshots,
            budgets.witness_snapshot_bytes,
        )),
    });
    Ok((arc, None))
}

/// Resolve the exact witness index for an arbitrary `target_graph` (live or pinned historical
/// snapshot), deriving historical snapshots incrementally from the live index in `O(|diff|)`.
pub(crate) fn resolve_for_graph(
    slot: &mut Option<CachedWitnessState>,
    store_root: &Path,
    registry: &LanguageRegistry,
    live_graph: &SemanticGraph,
    target_graph: &SemanticGraph,
    genesis_graph: &SemanticGraph,
    frontier_snapshots: &BTreeMap<FrontierId, SemanticGraph>,
) -> Result<Arc<DiscoveredWitnessIndex>, String> {
    let target_root = target_graph.merkle_root_hex();
    let live_root = live_graph.merkle_root_hex();
    let (live_index, _) = resolve_live_index(
        slot,
        store_root,
        registry,
        live_graph,
        genesis_graph,
        frontier_snapshots,
    )?;
    if target_root == live_root {
        return Ok(live_index);
    }

    let current_fps = registry.witness_registry_fingerprints()?;
    let cacheable = !live_index.inner().has_uncacheable_plugin();
    let cache_key = (target_root, current_fps);
    if cacheable {
        if let Some(cached) = slot.as_ref() {
            if let Some(hit) = cached.snapshot_cache.get(&cache_key) {
                return Ok(hit);
            }
        }
    }

    let reservation = if cacheable {
        slot.as_ref().and_then(|cached| {
            let est = live_index.inner().approx_in_memory_bytes().min(8 * 1024 * 1024) as usize;
            cached.snapshot_cache.reserve_in_flight(est)
        })
    } else {
        None
    };
    let t0 = Instant::now();
    let mut derived = live_index.inner().clone();
    derived.update_from_diff(live_graph, target_graph, registry)?;
    let approx_bytes = derived.approx_in_memory_bytes() as usize;
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let arc = Arc::new(DiscoveredWitnessIndex::from_index(derived));

    if cacheable {
        if let Some(cached) = slot.as_ref() {
            cached.snapshot_cache.record_miss_and_insert(
                cache_key,
                Arc::clone(&arc),
                approx_bytes,
                approx_bytes as u64,
                elapsed_us,
                reservation,
            );
        }
    }
    Ok(arc)
}

/// Derive a historical snapshot witness index incrementally from a captured HTTP `Snapshot`
/// live index, caching derived snapshots under a byte-budgeted LRU.
pub fn derive_snapshot_index(
    snapshot_cache: &SharedBoundedCache<String, DiscoveredWitnessIndex>,
    live_graph: &SemanticGraph,
    live_index: &Arc<DiscoveredWitnessIndex>,
    target_graph: &SemanticGraph,
    registry: &LanguageRegistry,
) -> Result<Arc<DiscoveredWitnessIndex>, String> {
    let target_root = target_graph.merkle_root_hex();
    if target_root == live_graph.merkle_root_hex() {
        return Ok(Arc::clone(live_index));
    }
    let cacheable = !live_index.inner().has_uncacheable_plugin();
    if cacheable {
        if let Some(idx) = snapshot_cache.get(&target_root) {
            return Ok(idx);
        }
    }
    let reservation = if cacheable {
        let est = live_index.inner().approx_in_memory_bytes().min(8 * 1024 * 1024) as usize;
        snapshot_cache.reserve_in_flight(est)
    } else {
        None
    };
    let t0 = Instant::now();
    let mut derived = live_index.inner().clone();
    derived.update_from_diff(live_graph, target_graph, registry)?;
    let approx_bytes = derived.approx_in_memory_bytes() as usize;
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let arc = Arc::new(DiscoveredWitnessIndex::from_index(derived));
    if cacheable {
        snapshot_cache.record_miss_and_insert(
            target_root,
            Arc::clone(&arc),
            approx_bytes,
            approx_bytes as u64,
            elapsed_us,
            reservation,
        );
    }
    Ok(arc)
}

/// Persist an already-loaded in-memory witness index during checkpoint publication when its
/// graph has advanced past the last persisted root.
pub(crate) fn sync_loaded_index_on_checkpoint(
    slot: &mut Option<CachedWitnessState>,
    store_root: &Path,
    registry: &LanguageRegistry,
    current_graph: &SemanticGraph,
) {
    let Some(cached) = slot.as_mut() else {
        return;
    };
    let current_root = current_graph.merkle_root_hex();
    let Ok(current_fps) = registry.witness_registry_fingerprints() else {
        return;
    };
    if cached.merkle_root != current_root || cached.registry_fingerprints != current_fps {
        let mut next_index = cached.index.inner().clone();
        if next_index
            .update_from_diff(&cached.base_graph, current_graph, registry)
            .is_ok()
        {
            let persisted = persist_best_effort(store_root, &mut next_index);
            cached.merkle_root.clone_from(&current_root);
            cached.registry_fingerprints = current_fps;
            cached.base_graph = current_graph.clone();
            cached.index = Arc::new(DiscoveredWitnessIndex::from_index(next_index));
            if persisted {
                cached.persisted_merkle_root = Some(current_root);
            }
        }
    } else if cached.persisted_merkle_root.as_deref() != Some(current_root.as_str()) {
        let mut copy = cached.index.inner().clone();
        if persist_best_effort(store_root, &mut copy) {
            cached.persisted_merkle_root = Some(current_root);
        }
    }
}
