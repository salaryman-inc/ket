//! Configurable byte-budgeted evictable caches, pinned-reader accounting, and
//! baseline-vs-cache memory attribution primitives shared across Ket crates.
//!
//! All metrics emitted by this module are strictly structural and numeric: cache
//! keys, source bodies, symbol names, file paths, and query terms are never logged
//! or included in telemetry snapshots.

use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};

/// Default byte budget for decoded `SemanticNode` bodies in `FileBackedGraphStore`.
pub const DEFAULT_GRAPH_NODE_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for decompressed `.kpack` blocks in `FileBackedGraphStore`.
pub const DEFAULT_GRAPH_KPACK_BLOCK_CACHE_BYTES: usize = 4 * 1024 * 1024;
/// Default byte budget for decoded `SemanticNodeMeta` blocks in `FileBackedGraphStore`.
pub const DEFAULT_GRAPH_META_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for secondary graph index blocks and module/file lists.
pub const DEFAULT_GRAPH_INDEX_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for decoded v3 search document blocks.
pub const DEFAULT_SEARCH_DOC_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for decoded v3 search trigram posting blocks.
pub const DEFAULT_SEARCH_TRIGRAM_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for lazily loaded search module/file filter buckets.
pub const DEFAULT_SEARCH_BUCKET_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for decoded v3 witness index blocks.
pub const DEFAULT_WITNESS_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for derived historical witness snapshots.
pub const DEFAULT_WITNESS_SNAPSHOT_CACHE_BYTES: usize = 4 * 1024 * 1024;
/// Default byte budget for evictable historical frontier graph snapshots.
pub const DEFAULT_FRONTIER_SNAPSHOT_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for evictable HTTP/daemon snapshot JSON views.
pub const DEFAULT_SNAPSHOT_VIEW_CACHE_BYTES: usize = 4 * 1024 * 1024;
/// Default byte budget for loaded `.kpack` index catalogs.
pub const DEFAULT_PACK_CATALOG_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default byte budget for the local verification cache (64 MiB).
pub const DEFAULT_VERIFICATION_CACHE_BYTES: u64 = 64 * 1024 * 1024;
/// Default aggregate byte budget for hosted multi-tenant repository tip caches.
pub const DEFAULT_HOSTED_TIP_CACHE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default per-tenant byte cap for hosted repository tip caches.
pub const DEFAULT_HOSTED_TIP_CACHE_PER_TENANT_BYTES: usize = 16 * 1024 * 1024;

const MAX_EVICTED_KEY_HISTORY: usize = 1024;

/// Configurable per-cache byte budgets for a Ket workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCacheBudgets {
    pub graph_node_bytes: usize,
    pub graph_kpack_block_bytes: usize,
    pub graph_meta_block_bytes: usize,
    pub graph_index_bytes: usize,
    pub search_doc_block_bytes: usize,
    pub search_trigram_block_bytes: usize,
    pub search_bucket_bytes: usize,
    pub witness_block_bytes: usize,
    pub witness_snapshot_bytes: usize,
    pub frontier_snapshot_bytes: usize,
    pub snapshot_view_bytes: usize,
    pub pack_catalog_bytes: usize,
    pub verification_cache_bytes: u64,
}

impl Default for WorkspaceCacheBudgets {
    fn default() -> Self {
        Self {
            graph_node_bytes: DEFAULT_GRAPH_NODE_CACHE_BYTES,
            graph_kpack_block_bytes: DEFAULT_GRAPH_KPACK_BLOCK_CACHE_BYTES,
            graph_meta_block_bytes: DEFAULT_GRAPH_META_BLOCK_CACHE_BYTES,
            graph_index_bytes: DEFAULT_GRAPH_INDEX_CACHE_BYTES,
            search_doc_block_bytes: DEFAULT_SEARCH_DOC_BLOCK_CACHE_BYTES,
            search_trigram_block_bytes: DEFAULT_SEARCH_TRIGRAM_BLOCK_CACHE_BYTES,
            search_bucket_bytes: DEFAULT_SEARCH_BUCKET_CACHE_BYTES,
            witness_block_bytes: DEFAULT_WITNESS_BLOCK_CACHE_BYTES,
            witness_snapshot_bytes: DEFAULT_WITNESS_SNAPSHOT_CACHE_BYTES,
            frontier_snapshot_bytes: DEFAULT_FRONTIER_SNAPSHOT_CACHE_BYTES,
            snapshot_view_bytes: DEFAULT_SNAPSHOT_VIEW_CACHE_BYTES,
            pack_catalog_bytes: DEFAULT_PACK_CATALOG_CACHE_BYTES,
            verification_cache_bytes: DEFAULT_VERIFICATION_CACHE_BYTES,
        }
    }
}

impl WorkspaceCacheBudgets {
    /// Sum of all in-memory evictable cache budgets for one workspace.
    pub const fn total_memory_budget_bytes(&self) -> usize {
        self.graph_node_bytes
            .saturating_add(self.graph_kpack_block_bytes)
            .saturating_add(self.graph_meta_block_bytes)
            .saturating_add(self.graph_index_bytes)
            .saturating_add(self.search_doc_block_bytes)
            .saturating_add(self.search_trigram_block_bytes)
            .saturating_add(self.search_bucket_bytes)
            .saturating_add(self.witness_block_bytes)
            .saturating_add(self.witness_snapshot_bytes)
            .saturating_add(self.frontier_snapshot_bytes)
            .saturating_add(self.snapshot_view_bytes)
            .saturating_add(self.pack_catalog_bytes)
    }

    /// Proportionally allocate `total_bytes` across all in-memory evictable caches.
    ///
    /// A `0`-byte budget places every cache in pass-through mode where lookups still
    /// succeed via direct reloads while reporting oversized bypasses and zero resident bytes.
    pub fn from_total_memory_bytes(total_bytes: usize) -> Self {
        if total_bytes == 0 {
            return Self {
                graph_node_bytes: 0,
                graph_kpack_block_bytes: 0,
                graph_meta_block_bytes: 0,
                graph_index_bytes: 0,
                search_doc_block_bytes: 0,
                search_trigram_block_bytes: 0,
                search_bucket_bytes: 0,
                witness_block_bytes: 0,
                witness_snapshot_bytes: 0,
                frontier_snapshot_bytes: 0,
                snapshot_view_bytes: 0,
                pack_catalog_bytes: 0,
                verification_cache_bytes: DEFAULT_VERIFICATION_CACHE_BYTES,
            };
        }
        let defaults = Self::default();
        let base_total = defaults.total_memory_budget_bytes() as u128;
        let target = total_bytes as u128;
        let scale = |default_val: usize| -> usize {
            ((default_val as u128).saturating_mul(target) / base_total) as usize
        };
        let mut scaled = Self {
            graph_node_bytes: scale(defaults.graph_node_bytes),
            graph_kpack_block_bytes: scale(defaults.graph_kpack_block_bytes),
            graph_meta_block_bytes: scale(defaults.graph_meta_block_bytes),
            graph_index_bytes: scale(defaults.graph_index_bytes),
            search_doc_block_bytes: scale(defaults.search_doc_block_bytes),
            search_trigram_block_bytes: scale(defaults.search_trigram_block_bytes),
            search_bucket_bytes: scale(defaults.search_bucket_bytes),
            witness_block_bytes: scale(defaults.witness_block_bytes),
            witness_snapshot_bytes: scale(defaults.witness_snapshot_bytes),
            frontier_snapshot_bytes: scale(defaults.frontier_snapshot_bytes),
            snapshot_view_bytes: scale(defaults.snapshot_view_bytes),
            pack_catalog_bytes: scale(defaults.pack_catalog_bytes),
            verification_cache_bytes: defaults.verification_cache_bytes,
        };
        let assigned = scaled.total_memory_budget_bytes();
        if total_bytes > assigned {
            scaled.graph_node_bytes = scaled
                .graph_node_bytes
                .saturating_add(total_bytes - assigned);
        }
        scaled
    }

    /// Resolve workspace cache budgets from environment variables, falling back to defaults.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Resolve workspace cache budgets from an injected lookup function.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut cfg = parse_env_usize(&get, "KET_WORKSPACE_CACHE_BUDGET_BYTES")
            .map_or_else(Self::default, Self::from_total_memory_bytes);
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_GRAPH_NODE_BYTES") {
            cfg.graph_node_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_GRAPH_KPACK_BLOCK_BYTES") {
            cfg.graph_kpack_block_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_GRAPH_META_BLOCK_BYTES") {
            cfg.graph_meta_block_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_GRAPH_INDEX_BYTES") {
            cfg.graph_index_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_SEARCH_DOC_BLOCK_BYTES") {
            cfg.search_doc_block_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_SEARCH_TRIGRAM_BLOCK_BYTES") {
            cfg.search_trigram_block_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_SEARCH_BUCKET_BYTES") {
            cfg.search_bucket_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_WITNESS_BLOCK_BYTES") {
            cfg.witness_block_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_WITNESS_SNAPSHOT_BYTES") {
            cfg.witness_snapshot_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_FRONTIER_SNAPSHOT_BYTES") {
            cfg.frontier_snapshot_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_SNAPSHOT_VIEW_BYTES") {
            cfg.snapshot_view_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_CACHE_PACK_CATALOG_BYTES") {
            cfg.pack_catalog_bytes = v;
        }
        if let Some(v) = parse_env_u64(&get, "KET_CACHE_VERIFICATION_BYTES") {
            cfg.verification_cache_bytes = v;
        }
        cfg
    }
}

/// Configurable cache budgets for hosted multi-tenant `ket-server` caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedCacheBudgets {
    pub tip_cache_total_bytes: usize,
    pub tip_cache_per_tenant_bytes: usize,
}

impl Default for HostedCacheBudgets {
    fn default() -> Self {
        Self {
            tip_cache_total_bytes: DEFAULT_HOSTED_TIP_CACHE_TOTAL_BYTES,
            tip_cache_per_tenant_bytes: DEFAULT_HOSTED_TIP_CACHE_PER_TENANT_BYTES,
        }
    }
}

impl HostedCacheBudgets {
    /// Resolve hosted cache budgets from environment variables.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Resolve hosted cache budgets from an injected lookup function.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut cfg = Self::default();
        if let Some(v) = parse_env_usize(&get, "KET_SERVER_TIP_CACHE_BYTES") {
            cfg.tip_cache_total_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_SERVER_TIP_CACHE_PER_TENANT_BYTES") {
            cfg.tip_cache_per_tenant_bytes = v;
        }
        if cfg.tip_cache_per_tenant_bytes > cfg.tip_cache_total_bytes {
            cfg.tip_cache_per_tenant_bytes = cfg.tip_cache_total_bytes;
        }
        cfg
    }
}

fn parse_env_usize(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<usize> {
    let raw = get(name)?;
    parse_byte_size_str(&raw).and_then(|v| usize::try_from(v).ok())
}

fn parse_env_u64(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<u64> {
    let raw = get(name)?;
    parse_byte_size_str(&raw)
}

/// Parse an unsigned byte count, accepting plain integers or binary/decimal suffixes
/// (`K`/`KiB`, `M`/`MiB`, `G`/`GiB`).
pub fn parse_byte_size_str(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, mult) = if let Some(s) = lower.strip_suffix("gib") {
        (s, 1024_u64 * 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix("mib") {
        (s, 1024_u64 * 1024)
    } else if let Some(s) = lower.strip_suffix("kib") {
        (s, 1024_u64)
    } else if let Some(s) = lower.strip_suffix("gb") {
        (s, 1_000_000_000_u64)
    } else if let Some(s) = lower.strip_suffix("mb") {
        (s, 1_000_000_u64)
    } else if let Some(s) = lower.strip_suffix("kb") {
        (s, 1_000_u64)
    } else if let Some(s) = lower.strip_suffix('g') {
        (s, 1024_u64 * 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix('m') {
        (s, 1024_u64 * 1024)
    } else if let Some(s) = lower.strip_suffix('k') {
        (s, 1024_u64)
    } else if let Some(s) = lower.strip_suffix('b') {
        (s, 1_u64)
    } else {
        (lower.as_str(), 1_u64)
    };
    let value = num_str.trim().parse::<u64>().ok()?;
    value.checked_mul(mult)
}

/// Point-in-time usage, efficiency, eviction, and pressure snapshot for one evictable cache.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheMetricsSnapshot {
    pub name: String,
    pub budget_bytes: u64,
    pub resident_bytes: u64,
    pub pinned_resident_bytes: u64,
    pub pinned_evicted_bytes: u64,
    pub effective_live_bytes: u64,
    pub entry_count: usize,
    pub pinned_entry_count: usize,
    pub shared_holders: usize,
    pub hits: u64,
    pub misses: u64,
    pub hit_rate: f64,
    pub evictions: u64,
    pub pinned_evictions: u64,
    pub oversized_bypasses: u64,
    pub over_budget_events: u64,
    pub is_over_budget: bool,
    pub reloads: u64,
    pub reload_bytes: u64,
    pub reload_us_sum: u64,
    pub invalidations: u64,
}

impl CacheMetricsSnapshot {
    /// Merge another snapshot into `self` for aggregate cache reporting.
    pub fn accumulate(&mut self, other: &Self) {
        self.budget_bytes = self.budget_bytes.saturating_add(other.budget_bytes);
        self.resident_bytes = self.resident_bytes.saturating_add(other.resident_bytes);
        self.pinned_resident_bytes = self
            .pinned_resident_bytes
            .saturating_add(other.pinned_resident_bytes);
        self.pinned_evicted_bytes = self
            .pinned_evicted_bytes
            .saturating_add(other.pinned_evicted_bytes);
        self.effective_live_bytes = self
            .effective_live_bytes
            .saturating_add(other.effective_live_bytes);
        self.entry_count = self.entry_count.saturating_add(other.entry_count);
        self.pinned_entry_count = self
            .pinned_entry_count
            .saturating_add(other.pinned_entry_count);
        self.shared_holders = self.shared_holders.max(other.shared_holders);
        self.hits = self.hits.saturating_add(other.hits);
        self.misses = self.misses.saturating_add(other.misses);
        let total = self.hits.saturating_add(self.misses);
        self.hit_rate = if total > 0 {
            self.hits as f64 / total as f64
        } else {
            0.0
        };
        self.evictions = self.evictions.saturating_add(other.evictions);
        self.pinned_evictions = self.pinned_evictions.saturating_add(other.pinned_evictions);
        self.oversized_bypasses = self
            .oversized_bypasses
            .saturating_add(other.oversized_bypasses);
        self.over_budget_events = self
            .over_budget_events
            .saturating_add(other.over_budget_events);
        self.is_over_budget =
            self.is_over_budget || self.effective_live_bytes > self.budget_bytes;
        self.reloads = self.reloads.saturating_add(other.reloads);
        self.reload_bytes = self.reload_bytes.saturating_add(other.reload_bytes);
        self.reload_us_sum = self.reload_us_sum.saturating_add(other.reload_us_sum);
        self.invalidations = self.invalidations.saturating_add(other.invalidations);
    }
}

/// Non-evictable authoritative and structural baseline memory attribution for one workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineMemoryBreakdown {
    pub graph_backing_directory_bytes: u64,
    pub graph_overlay_bytes: u64,
    pub search_directory_bytes: u64,
    pub witness_directory_bytes: u64,
    pub audit_log_and_dag_bytes: u64,
    pub workspace_state_bytes: u64,
    pub total_baseline_bytes: u64,
}

/// Structural, numeric I/O and cache telemetry for file-backed search index lookups.
///
/// Tracks partitioned file/module block reads, overflow posting reads, bytes read
/// from disk and decoded, reloads, and oversized cache bypasses without ever emitting
/// file paths, module names, or query text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchReadTelemetry {
    pub file_block_hits: u64,
    pub file_blocks_read: u64,
    pub file_disk_bytes_read: u64,
    pub file_decoded_bytes_read: u64,
    pub module_block_hits: u64,
    pub module_blocks_read: u64,
    pub module_disk_bytes_read: u64,
    pub module_decoded_bytes_read: u64,
    pub overflow_posting_hits: u64,
    pub overflow_postings_read: u64,
    pub overflow_disk_bytes_read: u64,
    pub overflow_decoded_bytes_read: u64,
    pub doc_blocks_read: u64,
    pub doc_disk_bytes_read: u64,
    pub trigram_blocks_read: u64,
    pub trigram_disk_bytes_read: u64,
    pub bucket_reloads: u64,
    pub bucket_oversized_bypasses: u64,
}

impl SearchReadTelemetry {
    /// Compute the per-operation delta between `before` and `self`.
    pub const fn delta_since(&self, before: &Self) -> Self {
        Self {
            file_block_hits: self.file_block_hits.saturating_sub(before.file_block_hits),
            file_blocks_read: self.file_blocks_read.saturating_sub(before.file_blocks_read),
            file_disk_bytes_read: self
                .file_disk_bytes_read
                .saturating_sub(before.file_disk_bytes_read),
            file_decoded_bytes_read: self
                .file_decoded_bytes_read
                .saturating_sub(before.file_decoded_bytes_read),
            module_block_hits: self
                .module_block_hits
                .saturating_sub(before.module_block_hits),
            module_blocks_read: self
                .module_blocks_read
                .saturating_sub(before.module_blocks_read),
            module_disk_bytes_read: self
                .module_disk_bytes_read
                .saturating_sub(before.module_disk_bytes_read),
            module_decoded_bytes_read: self
                .module_decoded_bytes_read
                .saturating_sub(before.module_decoded_bytes_read),
            overflow_posting_hits: self
                .overflow_posting_hits
                .saturating_sub(before.overflow_posting_hits),
            overflow_postings_read: self
                .overflow_postings_read
                .saturating_sub(before.overflow_postings_read),
            overflow_disk_bytes_read: self
                .overflow_disk_bytes_read
                .saturating_sub(before.overflow_disk_bytes_read),
            overflow_decoded_bytes_read: self
                .overflow_decoded_bytes_read
                .saturating_sub(before.overflow_decoded_bytes_read),
            doc_blocks_read: self.doc_blocks_read.saturating_sub(before.doc_blocks_read),
            doc_disk_bytes_read: self
                .doc_disk_bytes_read
                .saturating_sub(before.doc_disk_bytes_read),
            trigram_blocks_read: self
                .trigram_blocks_read
                .saturating_sub(before.trigram_blocks_read),
            trigram_disk_bytes_read: self
                .trigram_disk_bytes_read
                .saturating_sub(before.trigram_disk_bytes_read),
            bucket_reloads: self.bucket_reloads.saturating_sub(before.bucket_reloads),
            bucket_oversized_bypasses: self
                .bucket_oversized_bypasses
                .saturating_sub(before.bucket_oversized_bypasses),
        }
    }

    /// Total file, module, and overflow bucket blocks read from disk.
    pub const fn total_bucket_blocks_read(&self) -> u64 {
        self.file_blocks_read
            .saturating_add(self.module_blocks_read)
            .saturating_add(self.overflow_postings_read)
    }

    /// Total compressed disk bytes read for file, module, and overflow bucket blocks.
    pub const fn total_bucket_disk_bytes_read(&self) -> u64 {
        self.file_disk_bytes_read
            .saturating_add(self.module_disk_bytes_read)
            .saturating_add(self.overflow_disk_bytes_read)
    }

    /// Total decoded uncompressed bytes read for file, module, and overflow bucket blocks.
    pub const fn total_bucket_decoded_bytes_read(&self) -> u64 {
        self.file_decoded_bytes_read
            .saturating_add(self.module_decoded_bytes_read)
            .saturating_add(self.overflow_decoded_bytes_read)
    }

    /// Returns `true` when every telemetry counter is zero.
    pub const fn is_empty(&self) -> bool {
        self.file_block_hits == 0
            && self.file_blocks_read == 0
            && self.file_disk_bytes_read == 0
            && self.file_decoded_bytes_read == 0
            && self.module_block_hits == 0
            && self.module_blocks_read == 0
            && self.module_disk_bytes_read == 0
            && self.module_decoded_bytes_read == 0
            && self.overflow_posting_hits == 0
            && self.overflow_postings_read == 0
            && self.overflow_disk_bytes_read == 0
            && self.overflow_decoded_bytes_read == 0
            && self.doc_blocks_read == 0
            && self.doc_disk_bytes_read == 0
            && self.trigram_blocks_read == 0
            && self.trigram_disk_bytes_read == 0
            && self.bucket_reloads == 0
            && self.bucket_oversized_bypasses == 0
    }

    /// Accumulate another telemetry sample into this aggregate.
    pub const fn add_assign(&mut self, other: &Self) {
        self.file_block_hits = self.file_block_hits.saturating_add(other.file_block_hits);
        self.file_blocks_read = self.file_blocks_read.saturating_add(other.file_blocks_read);
        self.file_disk_bytes_read = self
            .file_disk_bytes_read
            .saturating_add(other.file_disk_bytes_read);
        self.file_decoded_bytes_read = self
            .file_decoded_bytes_read
            .saturating_add(other.file_decoded_bytes_read);
        self.module_block_hits = self
            .module_block_hits
            .saturating_add(other.module_block_hits);
        self.module_blocks_read = self
            .module_blocks_read
            .saturating_add(other.module_blocks_read);
        self.module_disk_bytes_read = self
            .module_disk_bytes_read
            .saturating_add(other.module_disk_bytes_read);
        self.module_decoded_bytes_read = self
            .module_decoded_bytes_read
            .saturating_add(other.module_decoded_bytes_read);
        self.overflow_posting_hits = self
            .overflow_posting_hits
            .saturating_add(other.overflow_posting_hits);
        self.overflow_postings_read = self
            .overflow_postings_read
            .saturating_add(other.overflow_postings_read);
        self.overflow_disk_bytes_read = self
            .overflow_disk_bytes_read
            .saturating_add(other.overflow_disk_bytes_read);
        self.overflow_decoded_bytes_read = self
            .overflow_decoded_bytes_read
            .saturating_add(other.overflow_decoded_bytes_read);
        self.doc_blocks_read = self.doc_blocks_read.saturating_add(other.doc_blocks_read);
        self.doc_disk_bytes_read = self
            .doc_disk_bytes_read
            .saturating_add(other.doc_disk_bytes_read);
        self.trigram_blocks_read = self
            .trigram_blocks_read
            .saturating_add(other.trigram_blocks_read);
        self.trigram_disk_bytes_read = self
            .trigram_disk_bytes_read
            .saturating_add(other.trigram_disk_bytes_read);
        self.bucket_reloads = self.bucket_reloads.saturating_add(other.bucket_reloads);
        self.bucket_oversized_bypasses = self
            .bucket_oversized_bypasses
            .saturating_add(other.bucket_oversized_bypasses);
    }
}

impl BaselineMemoryBreakdown {
    /// Recompute `total_baseline_bytes` from all component categories.
    pub const fn recompute_total(&mut self) {
        self.total_baseline_bytes = self
            .graph_backing_directory_bytes
            .saturating_add(self.graph_overlay_bytes)
            .saturating_add(self.search_directory_bytes)
            .saturating_add(self.witness_directory_bytes)
            .saturating_add(self.audit_log_and_dag_bytes)
            .saturating_add(self.workspace_state_bytes);
    }
}

/// Complete workspace memory attribution separating non-evictable baseline state from
/// bounded evictable caches.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMemoryReport {
    pub budgets: WorkspaceCacheBudgets,
    pub baseline: BaselineMemoryBreakdown,
    pub caches: Vec<CacheMetricsSnapshot>,
    pub total_cache_budget_bytes: u64,
    pub total_cache_resident_bytes: u64,
    pub total_cache_pinned_bytes: u64,
    pub total_cache_effective_live_bytes: u64,
    pub total_attributed_live_bytes: u64,
    pub any_over_budget: bool,
    pub over_budget_caches: Vec<String>,
    pub total_hits: u64,
    pub total_misses: u64,
    pub overall_hit_rate: f64,
    pub total_evictions: u64,
    pub total_pinned_evictions: u64,
    pub total_oversized_bypasses: u64,
    pub total_over_budget_events: u64,
    pub total_reloads: u64,
    pub total_reload_bytes: u64,
    pub total_reload_us: u64,
    pub total_invalidations: u64,
}

impl WorkspaceMemoryReport {
    /// Assemble a report from baseline breakdown and per-cache snapshots.
    pub fn build(
        budgets: WorkspaceCacheBudgets,
        mut baseline: BaselineMemoryBreakdown,
        mut caches: Vec<CacheMetricsSnapshot>,
    ) -> Self {
        baseline.recompute_total();
        caches.sort_by(|a, b| a.name.cmp(&b.name));
        let mut total_cache_budget_bytes = 0u64;
        let mut total_cache_resident_bytes = 0u64;
        let mut total_cache_pinned_bytes = 0u64;
        let mut total_cache_effective_live_bytes = 0u64;
        let mut over_budget_caches = Vec::new();
        let mut total_hits = 0u64;
        let mut total_misses = 0u64;
        let mut total_evictions = 0u64;
        let mut total_pinned_evictions = 0u64;
        let mut total_oversized_bypasses = 0u64;
        let mut total_over_budget_events = 0u64;
        let mut total_reloads = 0u64;
        let mut total_reload_bytes = 0u64;
        let mut total_reload_us = 0u64;
        let mut total_invalidations = 0u64;

        for c in &caches {
            total_cache_budget_bytes = total_cache_budget_bytes.saturating_add(c.budget_bytes);
            total_cache_resident_bytes =
                total_cache_resident_bytes.saturating_add(c.resident_bytes);
            total_cache_pinned_bytes = total_cache_pinned_bytes
                .saturating_add(c.pinned_resident_bytes)
                .saturating_add(c.pinned_evicted_bytes);
            total_cache_effective_live_bytes =
                total_cache_effective_live_bytes.saturating_add(c.effective_live_bytes);
            if c.is_over_budget {
                over_budget_caches.push(c.name.clone());
            }
            total_hits = total_hits.saturating_add(c.hits);
            total_misses = total_misses.saturating_add(c.misses);
            total_evictions = total_evictions.saturating_add(c.evictions);
            total_pinned_evictions = total_pinned_evictions.saturating_add(c.pinned_evictions);
            total_oversized_bypasses =
                total_oversized_bypasses.saturating_add(c.oversized_bypasses);
            total_over_budget_events =
                total_over_budget_events.saturating_add(c.over_budget_events);
            total_reloads = total_reloads.saturating_add(c.reloads);
            total_reload_bytes = total_reload_bytes.saturating_add(c.reload_bytes);
            total_reload_us = total_reload_us.saturating_add(c.reload_us_sum);
            total_invalidations = total_invalidations.saturating_add(c.invalidations);
        }

        let lookups = total_hits.saturating_add(total_misses);
        let overall_hit_rate = if lookups > 0 {
            total_hits as f64 / lookups as f64
        } else {
            0.0
        };
        let total_attributed_live_bytes = baseline
            .total_baseline_bytes
            .saturating_add(total_cache_effective_live_bytes);
        Self {
            budgets,
            baseline,
            caches,
            total_cache_budget_bytes,
            total_cache_resident_bytes,
            total_cache_pinned_bytes,
            total_cache_effective_live_bytes,
            total_attributed_live_bytes,
            any_over_budget: !over_budget_caches.is_empty(),
            over_budget_caches,
            total_hits,
            total_misses,
            overall_hit_rate,
            total_evictions,
            total_pinned_evictions,
            total_oversized_bypasses,
            total_over_budget_events,
            total_reloads,
            total_reload_bytes,
            total_reload_us,
            total_invalidations,
        }
    }

    /// Render workspace memory and cache metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_workspace_baseline_bytes Non-evictable authoritative and directory baseline bytes."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_baseline_bytes gauge");
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"graph_backing_directory\"}} {}",
            self.baseline.graph_backing_directory_bytes
        );
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"graph_overlay\"}} {}",
            self.baseline.graph_overlay_bytes
        );
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"search_directory\"}} {}",
            self.baseline.search_directory_bytes
        );
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"witness_directory\"}} {}",
            self.baseline.witness_directory_bytes
        );
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"audit_log_and_dag\"}} {}",
            self.baseline.audit_log_and_dag_bytes
        );
        let _ = writeln!(
            out,
            "ket_workspace_baseline_bytes{{category=\"workspace_state\"}} {}",
            self.baseline.workspace_state_bytes
        );
        let _ = writeln!(
            out,
            "# HELP ket_cache_budget_bytes Configured byte budget per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_budget_bytes gauge");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(out, "ket_cache_budget_bytes{{cache=\"{name}\"}} {}", c.budget_bytes);
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_resident_bytes Resident indexed bytes per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_resident_bytes gauge");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_resident_bytes{{cache=\"{name}\"}} {}",
                c.resident_bytes
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_effective_live_bytes Live resident plus pinned-evicted bytes per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_effective_live_bytes gauge");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_effective_live_bytes{{cache=\"{name}\"}} {}",
                c.effective_live_bytes
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_pinned_bytes Bytes currently pinned by external readers per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_pinned_bytes gauge");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let pinned = c.pinned_resident_bytes.saturating_add(c.pinned_evicted_bytes);
            let _ = writeln!(out, "ket_cache_pinned_bytes{{cache=\"{name}\"}} {pinned}");
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_hits_total Total cache hits per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_hits_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(out, "ket_cache_hits_total{{cache=\"{name}\"}} {}", c.hits);
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_misses_total Total cache misses per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_misses_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(out, "ket_cache_misses_total{{cache=\"{name}\"}} {}", c.misses);
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_evictions_total Total cache evictions per evictable cache."
        );
        let _ = writeln!(out, "# TYPE ket_cache_evictions_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_evictions_total{{cache=\"{name}\"}} {}",
                c.evictions
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_over_budget Current over-budget state (1 = over budget, 0 = within budget)."
        );
        let _ = writeln!(out, "# TYPE ket_cache_over_budget gauge");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_over_budget{{cache=\"{name}\"}} {}",
                u8::from(c.is_over_budget)
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_over_budget_events_total Total over-budget or oversized-bypass events."
        );
        let _ = writeln!(out, "# TYPE ket_cache_over_budget_events_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_over_budget_events_total{{cache=\"{name}\"}} {}",
                c.over_budget_events
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_reloads_total Total reloads of previously evicted entries."
        );
        let _ = writeln!(out, "# TYPE ket_cache_reloads_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_reloads_total{{cache=\"{name}\"}} {}",
                c.reloads
            );
        }
        let _ = writeln!(
            out,
            "# HELP ket_cache_invalidations_total Total explicit cache invalidations."
        );
        let _ = writeln!(out, "# TYPE ket_cache_invalidations_total counter");
        for c in &self.caches {
            let name = escape_prom_label(&c.name);
            let _ = writeln!(
                out,
                "ket_cache_invalidations_total{{cache=\"{name}\"}} {}",
                c.invalidations
            );
        }
        out
    }
}

fn escape_prom_label(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn hash_key<K: Hash>(key: &K) -> u64 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

/// Bounded byte-budget LRU cache for `Arc<T>` entries.
///
/// Provides deterministic unpinned-first eviction, weak-reference tracking of
/// reader-pinned evicted entries, reload accounting, and zero `unsafe` code.
#[derive(Debug)]
pub struct BoundedArcLru<K, T> {
    max_bytes: usize,
    cur_bytes: usize,
    clock: u64,
    entries: HashMap<K, (Arc<T>, usize, u64)>,
    order: BTreeSet<(u64, K)>,
    pinned_evicted: Vec<(Weak<T>, usize)>,
    evicted_hash_order: VecDeque<u64>,
    evicted_hashes: HashSet<u64>,
    hits: u64,
    misses: u64,
    evictions: u64,
    pinned_evictions: u64,
    oversized_bypasses: u64,
    over_budget_events: u64,
    reloads: u64,
    reload_bytes: u64,
    reload_us_sum: u64,
    invalidations: u64,
}

impl<K, T> BoundedArcLru<K, T>
where
    K: Eq + Hash + Ord + Clone,
{
    /// Create a new bounded LRU cache enforcing `max_bytes` (`0` = pass-through mode).
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            clock: 0,
            entries: HashMap::new(),
            order: BTreeSet::new(),
            pinned_evicted: Vec::new(),
            evicted_hash_order: VecDeque::new(),
            evicted_hashes: HashSet::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            pinned_evictions: 0,
            oversized_bypasses: 0,
            over_budget_events: 0,
            reloads: 0,
            reload_bytes: 0,
            reload_us_sum: 0,
            invalidations: 0,
        }
    }

    /// Return the configured maximum byte budget.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Return current resident indexed bytes.
    pub const fn resident_bytes(&self) -> usize {
        self.cur_bytes
    }

    /// Return current indexed entry count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return total reloads of previously evicted entries.
    pub const fn reloads(&self) -> u64 {
        self.reloads
    }

    /// Return total oversized bypasses recorded by this cache.
    pub const fn oversized_bypasses(&self) -> u64 {
        self.oversized_bypasses
    }

    /// Return whether no entries are currently resident.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return whether `key` is currently resident without mutating recency or hit counters.
    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// Dynamically update the byte budget and immediately evict down to `new_max_bytes`.
    pub fn set_max_bytes(&mut self, new_max_bytes: usize) {
        self.max_bytes = new_max_bytes;
        self.prune_dead_pinned();
        self.evict_to_fit(0);
    }

    /// Lookup `key`, updating recency and hit/miss counters.
    pub fn get(&mut self, key: &K) -> Option<Arc<T>> {
        let hit = {
            let entry = self.entries.get_mut(key)?;
            let old_tick = entry.2;
            self.clock = self.clock.wrapping_add(1);
            entry.2 = self.clock;
            (Arc::clone(&entry.0), old_tick)
        };
        self.order.remove(&(hit.1, key.clone()));
        self.order.insert((self.clock, key.clone()));
        self.hits = self.hits.saturating_add(1);
        Some(hit.0)
    }

    /// Record a cache miss without mutating entries (used when caller checks `get` and loads outside lock).
    pub fn record_miss(&mut self, key: &K, loaded_bytes: u64, elapsed_us: u64) {
        self.misses = self.misses.saturating_add(1);
        self.reload_bytes = self.reload_bytes.saturating_add(loaded_bytes);
        self.reload_us_sum = self.reload_us_sum.saturating_add(elapsed_us);
        let kh = hash_key(key);
        if self.evicted_hashes.contains(&kh) {
            self.reloads = self.reloads.saturating_add(1);
        }
    }

    /// Lookup `key` and record a miss if absent.
    pub fn get_or_record_miss(&mut self, key: &K) -> Option<Arc<T>> {
        if let Some(hit) = self.get(key) {
            return Some(hit);
        }
        self.misses = self.misses.saturating_add(1);
        let kh = hash_key(key);
        if self.evicted_hashes.contains(&kh) {
            self.reloads = self.reloads.saturating_add(1);
        }
        None
    }

    /// Record bytes and elapsed microseconds spent reloading a missed entry.
    pub const fn record_reload_cost(&mut self, loaded_bytes: u64, elapsed_us: u64) {
        self.reload_bytes = self.reload_bytes.saturating_add(loaded_bytes);
        self.reload_us_sum = self.reload_us_sum.saturating_add(elapsed_us);
    }

    /// Insert `value` with estimated `byte_cost`.
    ///
    /// - If `byte_cost > max_bytes`, the entry bypasses residency so the map stays within
    ///   budget while tracking its live `Weak` reference until external readers drop it,
    ///   incrementing `oversized_bypasses` and `over_budget_events`.
    /// - Otherwise, evicts unpinned LRU entries first so heap memory is released immediately,
    ///   falling back to evicting pinned LRU entries into weak-tracked `pinned_evicted` if
    ///   all resident entries are pinned by active readers.
    pub fn insert(&mut self, key: K, value: Arc<T>, byte_cost: usize) {
        self.prune_dead_pinned();
        let cost = byte_cost.max(64);
        if self.max_bytes == 0 || cost > self.max_bytes {
            self.oversized_bypasses = self.oversized_bypasses.saturating_add(1);
            self.over_budget_events = self.over_budget_events.saturating_add(1);
            if Arc::strong_count(&value) > 1 {
                self.pinned_evicted.push((Arc::downgrade(&value), cost));
            }
            if self.max_bytes == 0 {
                self.evict_to_fit(0);
            }
            return;
        }
        if let Some((old_arc, old_cost, old_tick)) = self.entries.remove(&key) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old_cost);
            self.order.remove(&(old_tick, key.clone()));
            if Arc::strong_count(&old_arc) > 1 {
                self.pinned_evicted.push((Arc::downgrade(&old_arc), old_cost));
            }
        }
        self.evict_to_fit(cost);
        self.clock = self.clock.wrapping_add(1);
        self.cur_bytes = self.cur_bytes.saturating_add(cost);
        self.order.insert((self.clock, key.clone()));
        self.entries.insert(key, (value, cost, self.clock));
        if self.cur_bytes.saturating_add(self.pinned_evicted_bytes()) > self.max_bytes {
            self.over_budget_events = self.over_budget_events.saturating_add(1);
        }
    }

    /// Remove a single key if present, keeping live accounting accurate if readers pin it.
    pub fn remove(&mut self, key: &K) -> bool {
        self.prune_dead_pinned();
        let Some((arc, cost, tick)) = self.entries.remove(key) else {
            return false;
        };
        self.cur_bytes = self.cur_bytes.saturating_sub(cost);
        self.order.remove(&(tick, key.clone()));
        if Arc::strong_count(&arc) > 1 {
            self.pinned_evicted.push((Arc::downgrade(&arc), cost));
        }
        self.invalidations = self.invalidations.saturating_add(1);
        true
    }

    /// Invalidate all resident entries, preserving weak tracking for any reader-pinned handles.
    pub fn invalidate_all(&mut self) {
        self.prune_dead_pinned();
        let had_entries = !self.entries.is_empty();
        for (_, (arc, cost, _)) in self.entries.drain() {
            if Arc::strong_count(&arc) > 1 {
                self.pinned_evicted.push((Arc::downgrade(&arc), cost));
            }
        }
        self.order.clear();
        self.cur_bytes = 0;
        if had_entries {
            self.invalidations = self.invalidations.saturating_add(1);
        }
    }

    /// Capture a numeric [`CacheMetricsSnapshot`] without exposing any key or payload content.
    pub fn snapshot(&mut self, name: impl Into<String>, shared_holders: usize) -> CacheMetricsSnapshot {
        self.prune_dead_pinned();
        let mut pinned_resident_bytes = 0u64;
        let mut pinned_entry_count = 0usize;
        for (arc, cost, _) in self.entries.values() {
            if Arc::strong_count(arc) > 1 {
                pinned_resident_bytes = pinned_resident_bytes.saturating_add(*cost as u64);
                pinned_entry_count += 1;
            }
        }
        let mut pinned_evicted_bytes = 0u64;
        for (weak, cost) in &self.pinned_evicted {
            if weak.strong_count() > 0 {
                pinned_evicted_bytes = pinned_evicted_bytes.saturating_add(*cost as u64);
                pinned_entry_count += 1;
            }
        }
        let resident_bytes = self.cur_bytes as u64;
        let effective_live_bytes = resident_bytes.saturating_add(pinned_evicted_bytes);
        let budget_bytes = self.max_bytes as u64;
        let lookups = self.hits.saturating_add(self.misses);
        let hit_rate = if lookups > 0 {
            self.hits as f64 / lookups as f64
        } else {
            0.0
        };
        CacheMetricsSnapshot {
            name: name.into(),
            budget_bytes,
            resident_bytes,
            pinned_resident_bytes,
            pinned_evicted_bytes,
            effective_live_bytes,
            entry_count: self.entries.len(),
            pinned_entry_count,
            shared_holders: shared_holders.max(1),
            hits: self.hits,
            misses: self.misses,
            hit_rate,
            evictions: self.evictions,
            pinned_evictions: self.pinned_evictions,
            oversized_bypasses: self.oversized_bypasses,
            over_budget_events: self.over_budget_events,
            is_over_budget: effective_live_bytes > budget_bytes,
            reloads: self.reloads,
            reload_bytes: self.reload_bytes,
            reload_us_sum: self.reload_us_sum,
            invalidations: self.invalidations,
        }
    }

    fn prune_dead_pinned(&mut self) {
        self.pinned_evicted.retain(|(w, _)| w.strong_count() > 0);
    }

    fn pinned_evicted_bytes(&self) -> usize {
        self.pinned_evicted
            .iter()
            .filter(|(w, _)| w.strong_count() > 0)
            .map(|(_, c)| *c)
            .fold(0usize, usize::saturating_add)
    }

    fn record_evicted_key_hash(&mut self, key: &K) {
        let kh = hash_key(key);
        if self.evicted_hashes.insert(kh) {
            self.evicted_hash_order.push_back(kh);
            while self.evicted_hash_order.len() > MAX_EVICTED_KEY_HISTORY {
                if let Some(old) = self.evicted_hash_order.pop_front() {
                    self.evicted_hashes.remove(&old);
                }
            }
        }
    }

    fn evict_to_fit(&mut self, incoming_cost: usize) {
        if self.cur_bytes.saturating_add(incoming_cost) <= self.max_bytes {
            return;
        }
        let mut deferred_pinned: Vec<(u64, K)> = Vec::new();
        while self.cur_bytes.saturating_add(incoming_cost) > self.max_bytes {
            let Some((evict_tick, evict_key)) = self.order.pop_first() else {
                break;
            };
            let is_match = self
                .entries
                .get(&evict_key)
                .is_some_and(|(_, _, tick)| *tick == evict_tick);
            if !is_match {
                continue;
            }
            let is_pinned = self
                .entries
                .get(&evict_key)
                .is_some_and(|(arc, _, _)| Arc::strong_count(arc) > 1);
            if is_pinned {
                deferred_pinned.push((evict_tick, evict_key));
                continue;
            }
            if let Some((_, evict_cost, _)) = self.entries.remove(&evict_key) {
                self.cur_bytes = self.cur_bytes.saturating_sub(evict_cost);
                self.evictions = self.evictions.saturating_add(1);
                self.record_evicted_key_hash(&evict_key);
            }
        }

        let mut remaining_pinned = deferred_pinned.into_iter();
        while self.cur_bytes.saturating_add(incoming_cost) > self.max_bytes {
            let Some((evict_tick, evict_key)) = remaining_pinned.next() else {
                break;
            };
            if let Some((arc, evict_cost, tick)) = self.entries.remove(&evict_key) {
                if tick == evict_tick {
                    self.cur_bytes = self.cur_bytes.saturating_sub(evict_cost);
                    self.evictions = self.evictions.saturating_add(1);
                    self.record_evicted_key_hash(&evict_key);
                    if Arc::strong_count(&arc) > 1 {
                        self.pinned_evictions = self.pinned_evictions.saturating_add(1);
                        self.pinned_evicted.push((Arc::downgrade(&arc), evict_cost));
                    }
                }
            }
        }
        for pair in remaining_pinned {
            self.order.insert(pair);
        }
    }
}

/// Multi-tenant byte-budgeted LRU cache with global and per-tenant caps.
///
/// Isolates tenant working sets so one noisy tenant cannot evict another
/// tenant beyond fair capacity or breach per-tenant limits.
#[derive(Debug)]
pub struct TenantBoundedArcLru<T> {
    budgets: HostedCacheBudgets,
    cur_bytes: usize,
    clock: u64,
    entries: HashMap<String, (Arc<T>, usize, u64)>,
    order: BTreeSet<(u64, String)>,
    pinned_evicted: Vec<(Weak<T>, usize)>,
    evicted_hash_order: VecDeque<u64>,
    evicted_hashes: HashSet<u64>,
    per_tenant_bytes: BTreeMap<String, usize>,
    hits: u64,
    misses: u64,
    evictions: u64,
    pinned_evictions: u64,
    oversized_bypasses: u64,
    over_budget_events: u64,
    reloads: u64,
    reload_bytes: u64,
    reload_us_sum: u64,
    invalidations: u64,
}

impl<T> TenantBoundedArcLru<T> {
    /// Construct a new multi-tenant bounded cache enforcing `budgets`.
    pub fn new(budgets: HostedCacheBudgets) -> Self {
        Self {
            budgets,
            cur_bytes: 0,
            clock: 0,
            entries: HashMap::new(),
            order: BTreeSet::new(),
            pinned_evicted: Vec::new(),
            evicted_hash_order: VecDeque::new(),
            evicted_hashes: HashSet::new(),
            per_tenant_bytes: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            pinned_evictions: 0,
            oversized_bypasses: 0,
            over_budget_events: 0,
            reloads: 0,
            reload_bytes: 0,
            reload_us_sum: 0,
            invalidations: 0,
        }
    }

    /// Return active budgets.
    pub const fn budgets(&self) -> HostedCacheBudgets {
        self.budgets
    }

    /// Update budgets dynamically and immediately evict any entries exceeding new limits.
    pub fn set_budgets(&mut self, mut budgets: HostedCacheBudgets) {
        if budgets.tip_cache_per_tenant_bytes > budgets.tip_cache_total_bytes {
            budgets.tip_cache_per_tenant_bytes = budgets.tip_cache_total_bytes;
        }
        self.budgets = budgets;
        self.prune_dead_pinned();
        let oversized_tenants: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (_, cost, _))| *cost > self.budgets.tip_cache_per_tenant_bytes)
            .map(|(ns, _)| ns.clone())
            .collect();
        for ns in oversized_tenants {
            self.evict_tenant(&ns);
        }
        self.evict_global_to_fit(0);
    }

    /// Lookup cached entry for tenant namespace `ns` (exact namespace isolation).
    pub fn get(&mut self, ns: &str) -> Option<Arc<T>> {
        let hit = {
            let entry = self.entries.get_mut(ns)?;
            let old_tick = entry.2;
            self.clock = self.clock.wrapping_add(1);
            entry.2 = self.clock;
            (Arc::clone(&entry.0), old_tick)
        };
        self.order.remove(&(hit.1, ns.to_owned()));
        self.order.insert((self.clock, ns.to_owned()));
        self.hits = self.hits.saturating_add(1);
        Some(hit.0)
    }

    /// Record a cache miss and optional reload latency/bytes for tenant `ns`.
    pub fn record_miss(&mut self, ns: &str, loaded_bytes: u64, elapsed_us: u64) {
        self.misses = self.misses.saturating_add(1);
        self.reload_bytes = self.reload_bytes.saturating_add(loaded_bytes);
        self.reload_us_sum = self.reload_us_sum.saturating_add(elapsed_us);
        let kh = hash_key(&ns);
        if self.evicted_hashes.contains(&kh) {
            self.reloads = self.reloads.saturating_add(1);
        }
    }

    /// Insert or replace the cached entry for tenant `ns` while respecting per-tenant and global caps.
    pub fn insert(&mut self, ns: String, value: Arc<T>, byte_cost: usize) {
        self.prune_dead_pinned();
        let cost = byte_cost.max(64);
        if self.budgets.tip_cache_total_bytes == 0
            || self.budgets.tip_cache_per_tenant_bytes == 0
            || cost > self.budgets.tip_cache_per_tenant_bytes
            || cost > self.budgets.tip_cache_total_bytes
        {
            self.remove_internal(&ns, false);
            self.oversized_bypasses = self.oversized_bypasses.saturating_add(1);
            self.over_budget_events = self.over_budget_events.saturating_add(1);
            if Arc::strong_count(&value) > 1 {
                self.pinned_evicted.push((Arc::downgrade(&value), cost));
            }
            return;
        }
        self.remove_internal(&ns, false);
        self.evict_global_to_fit(cost);
        self.clock = self.clock.wrapping_add(1);
        self.cur_bytes = self.cur_bytes.saturating_add(cost);
        self.per_tenant_bytes.insert(ns.clone(), cost);
        self.order.insert((self.clock, ns.clone()));
        self.entries.insert(ns, (value, cost, self.clock));
        if self.cur_bytes.saturating_add(self.pinned_evicted_bytes())
            > self.budgets.tip_cache_total_bytes
        {
            self.over_budget_events = self.over_budget_events.saturating_add(1);
        }
    }

    /// Explicitly invalidate one tenant's cached entry (e.g. on rights/policy/shredding change).
    pub fn invalidate_tenant(&mut self, ns: &str) -> bool {
        self.remove_internal(ns, true)
    }

    /// Explicitly invalidate all tenants belonging to `org` (prefix `"{org}/"`).
    pub fn invalidate_org(&mut self, org: &str) -> usize {
        let prefix = format!("{org}/");
        let keys: Vec<String> = self
            .entries
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let mut count = 0usize;
        for k in keys {
            if self.remove_internal(&k, true) {
                count += 1;
            }
        }
        count
    }

    /// Clear all cached tenant entries.
    pub fn clear(&mut self) {
        self.prune_dead_pinned();
        let had = !self.entries.is_empty();
        for (_, (arc, cost, _)) in self.entries.drain() {
            if Arc::strong_count(&arc) > 1 {
                self.pinned_evicted.push((Arc::downgrade(&arc), cost));
            }
        }
        self.order.clear();
        self.per_tenant_bytes.clear();
        self.cur_bytes = 0;
        if had {
            self.invalidations = self.invalidations.saturating_add(1);
        }
    }

    /// Resident bytes currently attributed to tenant namespace `ns`.
    pub fn tenant_resident_bytes(&self, ns: &str) -> usize {
        self.per_tenant_bytes.get(ns).copied().unwrap_or(0)
    }

    /// Capture an aggregate numeric [`CacheMetricsSnapshot`] without exposing tenant source content.
    pub fn snapshot(&mut self, name: impl Into<String>) -> CacheMetricsSnapshot {
        self.prune_dead_pinned();
        let mut pinned_resident_bytes = 0u64;
        let mut pinned_entry_count = 0usize;
        for (arc, cost, _) in self.entries.values() {
            if Arc::strong_count(arc) > 1 {
                pinned_resident_bytes = pinned_resident_bytes.saturating_add(*cost as u64);
                pinned_entry_count += 1;
            }
        }
        let mut pinned_evicted_bytes = 0u64;
        for (weak, cost) in &self.pinned_evicted {
            if weak.strong_count() > 0 {
                pinned_evicted_bytes = pinned_evicted_bytes.saturating_add(*cost as u64);
                pinned_entry_count += 1;
            }
        }
        let resident_bytes = self.cur_bytes as u64;
        let effective_live_bytes = resident_bytes.saturating_add(pinned_evicted_bytes);
        let budget_bytes = self.budgets.tip_cache_total_bytes as u64;
        let lookups = self.hits.saturating_add(self.misses);
        let hit_rate = if lookups > 0 {
            self.hits as f64 / lookups as f64
        } else {
            0.0
        };
        CacheMetricsSnapshot {
            name: name.into(),
            budget_bytes,
            resident_bytes,
            pinned_resident_bytes,
            pinned_evicted_bytes,
            effective_live_bytes,
            entry_count: self.entries.len(),
            pinned_entry_count,
            shared_holders: 1,
            hits: self.hits,
            misses: self.misses,
            hit_rate,
            evictions: self.evictions,
            pinned_evictions: self.pinned_evictions,
            oversized_bypasses: self.oversized_bypasses,
            over_budget_events: self.over_budget_events,
            is_over_budget: effective_live_bytes > budget_bytes,
            reloads: self.reloads,
            reload_bytes: self.reload_bytes,
            reload_us_sum: self.reload_us_sum,
            invalidations: self.invalidations,
        }
    }

    fn prune_dead_pinned(&mut self) {
        self.pinned_evicted.retain(|(w, _)| w.strong_count() > 0);
    }

    fn pinned_evicted_bytes(&self) -> usize {
        self.pinned_evicted
            .iter()
            .filter(|(w, _)| w.strong_count() > 0)
            .map(|(_, c)| *c)
            .fold(0usize, usize::saturating_add)
    }

    fn record_evicted_hash(&mut self, ns: &str) {
        let kh = hash_key(&ns);
        if self.evicted_hashes.insert(kh) {
            self.evicted_hash_order.push_back(kh);
            while self.evicted_hash_order.len() > MAX_EVICTED_KEY_HISTORY {
                if let Some(old) = self.evicted_hash_order.pop_front() {
                    self.evicted_hashes.remove(&old);
                }
            }
        }
    }

    fn remove_internal(&mut self, ns: &str, count_invalidation: bool) -> bool {
        let Some((arc, cost, tick)) = self.entries.remove(ns) else {
            return false;
        };
        self.cur_bytes = self.cur_bytes.saturating_sub(cost);
        self.per_tenant_bytes.remove(ns);
        self.order.remove(&(tick, ns.to_owned()));
        if Arc::strong_count(&arc) > 1 {
            self.pinned_evicted.push((Arc::downgrade(&arc), cost));
        }
        if count_invalidation {
            self.invalidations = self.invalidations.saturating_add(1);
        }
        true
    }

    fn evict_tenant(&mut self, ns: &str) {
        if let Some((arc, cost, tick)) = self.entries.remove(ns) {
            self.cur_bytes = self.cur_bytes.saturating_sub(cost);
            self.per_tenant_bytes.remove(ns);
            self.order.remove(&(tick, ns.to_owned()));
            self.evictions = self.evictions.saturating_add(1);
            self.record_evicted_hash(ns);
            if Arc::strong_count(&arc) > 1 {
                self.pinned_evictions = self.pinned_evictions.saturating_add(1);
                self.pinned_evicted.push((Arc::downgrade(&arc), cost));
            }
        }
    }

    fn evict_global_to_fit(&mut self, incoming_cost: usize) {
        let cap = self.budgets.tip_cache_total_bytes;
        if self.cur_bytes.saturating_add(incoming_cost) <= cap {
            return;
        }
        let mut deferred_pinned: Vec<(u64, String)> = Vec::new();
        while self.cur_bytes.saturating_add(incoming_cost) > cap {
            let Some((tick, key)) = self.order.pop_first() else {
                break;
            };
            let is_match = self
                .entries
                .get(&key)
                .is_some_and(|(_, _, t)| *t == tick);
            if !is_match {
                continue;
            }
            let is_pinned = self
                .entries
                .get(&key)
                .is_some_and(|(arc, _, _)| Arc::strong_count(arc) > 1);
            if is_pinned {
                deferred_pinned.push((tick, key));
                continue;
            }
            if let Some((_, cost, _)) = self.entries.remove(&key) {
                self.cur_bytes = self.cur_bytes.saturating_sub(cost);
                self.per_tenant_bytes.remove(&key);
                self.evictions = self.evictions.saturating_add(1);
                self.record_evicted_hash(&key);
            }
        }
        let mut rem = deferred_pinned.into_iter();
        while self.cur_bytes.saturating_add(incoming_cost) > cap {
            let Some((tick, key)) = rem.next() else {
                break;
            };
            if let Some((arc, cost, t)) = self.entries.remove(&key) {
                if t == tick {
                    self.cur_bytes = self.cur_bytes.saturating_sub(cost);
                    self.per_tenant_bytes.remove(&key);
                    self.evictions = self.evictions.saturating_add(1);
                    self.record_evicted_hash(&key);
                    if Arc::strong_count(&arc) > 1 {
                        self.pinned_evictions = self.pinned_evictions.saturating_add(1);
                        self.pinned_evicted.push((Arc::downgrade(&arc), cost));
                    }
                }
            }
        }
        for pair in rem {
            self.order.insert(pair);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_arc_lru_evicts_unpinned_before_pinned_and_tracks_live_bytes() {
        let mut cache: BoundedArcLru<u32, Vec<u8>> = BoundedArcLru::new(1024);
        let a = Arc::new(vec![1u8; 512]);
        let b = Arc::new(vec![2u8; 512]);
        cache.insert(1, Arc::clone(&a), 512);
        cache.insert(2, Arc::clone(&b), 512);
        drop(b);
        let c = Arc::new(vec![3u8; 512]);
        cache.insert(3, Arc::clone(&c), 512);
        drop(c);

        assert!(cache.get(&1).is_some(), "pinned entry 1 should survive while unpinned 2 is evicted");
        assert!(cache.get(&2).is_none(), "unpinned entry 2 should be evicted first");
        assert!(cache.get(&3).is_some());

        let d = Arc::new(vec![4u8; 700]);
        cache.insert(4, Arc::clone(&d), 700);
        drop(d);
        let snap = cache.snapshot("test_cache", 1);
        assert!(snap.pinned_evictions >= 1);
        assert!(snap.pinned_evicted_bytes >= 512);
        assert!(snap.is_over_budget);
        assert!(snap.effective_live_bytes > snap.budget_bytes);

        drop(a);
        let snap_after = cache.snapshot("test_cache", 1);
        assert_eq!(snap_after.pinned_evicted_bytes, 0);
        assert!(!snap_after.is_over_budget);
        assert!(snap_after.resident_bytes <= snap_after.budget_bytes);
    }

    #[test]
    fn bounded_arc_lru_accounts_oversized_bypass_and_reloads() {
        let mut cache: BoundedArcLru<u32, Vec<u8>> = BoundedArcLru::new(512);
        let big = Arc::new(vec![9u8; 1024]);
        cache.insert(1, Arc::clone(&big), 1024);
        let snap_pinned = cache.snapshot("test_big", 2);
        assert_eq!(snap_pinned.oversized_bypasses, 1);
        assert_eq!(snap_pinned.over_budget_events, 1);
        assert_eq!(snap_pinned.resident_bytes, 0);
        assert_eq!(snap_pinned.pinned_evicted_bytes, 1024);
        assert!(snap_pinned.is_over_budget);
        assert_eq!(snap_pinned.shared_holders, 2);
        drop(big);
        let snap_dropped = cache.snapshot("test_big", 1);
        assert_eq!(snap_dropped.pinned_evicted_bytes, 0);
        assert!(!snap_dropped.is_over_budget);

        let e1 = Arc::new(vec![1u8; 300]);
        let e2 = Arc::new(vec![2u8; 300]);
        cache.insert(10, e1, 300);
        cache.insert(11, e2, 300);
        assert!(cache.get_or_record_miss(&10).is_none());
        let snap_reload = cache.snapshot("test_big", 1);
        assert_eq!(snap_reload.reloads, 1);
    }

    #[test]
    fn tenant_bounded_lru_enforces_per_tenant_and_global_isolation() {
        let mut cache: TenantBoundedArcLru<Vec<u8>> = TenantBoundedArcLru::new(HostedCacheBudgets {
            tip_cache_total_bytes: 1024,
            tip_cache_per_tenant_bytes: 512,
        });
        cache.insert("org/a".into(), Arc::new(vec![1u8; 500]), 500);
        cache.insert("org/b".into(), Arc::new(vec![2u8; 500]), 500);
        cache.insert("org/noisy".into(), Arc::new(vec![3u8; 900]), 900);
        assert!(cache.get("org/a").is_some());
        assert!(cache.get("org/b").is_some());
        assert!(cache.get("org/noisy").is_none());
        let snap = cache.snapshot("hosted_tips");
        assert_eq!(snap.oversized_bypasses, 1);
        assert_eq!(snap.resident_bytes, 1000);
        assert_eq!(cache.invalidate_org("org"), 2);
    }

    #[test]
    fn byte_size_parser_and_env_budget_scaling() {
        assert_eq!(parse_byte_size_str("16MiB"), Some(16 * 1024 * 1024));
        assert_eq!(parse_byte_size_str("4m"), Some(4 * 1024 * 1024));
        assert_eq!(parse_byte_size_str("512KiB"), Some(512 * 1024));
        assert_eq!(parse_byte_size_str("0"), Some(0));
        let scaled = WorkspaceCacheBudgets::from_total_memory_bytes(16 * 1024 * 1024);
        assert_eq!(scaled.total_memory_budget_bytes(), 16 * 1024 * 1024);
        let zero = WorkspaceCacheBudgets::from_total_memory_bytes(0);
        assert_eq!(zero.total_memory_budget_bytes(), 0);
    }
}
