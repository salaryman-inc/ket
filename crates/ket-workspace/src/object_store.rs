//! Content-addressed on-disk object store and packed Frontier checkpoints.
//!
//! Deduplicates `SemanticNode` blobs by `SHA-384` under `.ket/objects/`, writes compact
//! `FrontierCheckpoint` manifests plus single-file sequential `.pack` snapshots under
//! `.ket/checkpoints/`, supports demand-driven `O(k)` single-node blob reads via
//! `hydrate_subset`, and hydrates full checkpoints in one sequential read (`O(1)` file opens)
//! without replaying the audit log from genesis.

use crate::checkpoint_codec::{
    check_compact_checkpoint_schema, encode_compact_checkpoint,
    encode_compact_checkpoint_from_nodes, is_compact_checkpoint_bytes,
    read_compact_checkpoint_meta_fast, try_read_compact_checkpoint_full, CompactHeaderInput,
};
use crate::object_pack::{
    build_and_write_object_pack, decode_sha384_hex, is_valid_sha384_hex,
    read_all_nodes_from_pack_parallel, read_and_build_graph_from_pack_parallel, KpackDirectLayout,
    PackCatalog, PackHeaderMode, PackedNodeHashes, PACK_OBJECT_THRESHOLD,
};
use ket_core::{
    hash_contract, prehash_semantic_node, CausalDag, CausalPatch, GraphAuxMeta, ModuleName, NodeId,
    NodeKind, PatchId, PrehashedMerkleEntry, ScopedNodeInterner, SemanticGraph, SemanticNode,
    Witness, WitnessIndex,
};
use ket_crypto::persistence::{
    ensure_directory, sweep_stale_staging_dirs, write_atomic, write_atomic_batch, WorkspaceLock,
};
use ket_crypto::{fast_sha512, schema};
use ket_lang::{
    asset_bytes, asset_bytes_with_store, encode_legacy_binary_asset_body,
    legacy_binary_asset_digest, ChunkStore, StorageCodecRegistry,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};

const STREAM_READ_BUFFER_BYTES: usize = 256 * 1024;
const FAST_META_MIN_FILE_BYTES: u64 = 64 * 1024;
const FAST_META_PREFIX_BYTES: usize = 64 * 1024;
const FAST_META_SUFFIX_BYTES: u64 = 1024;
const LEGACY_PACK_BATCH_BYTES: usize = 1024 * 1024;

/// Maximum delta packs chained onto a base checkpoint pack before automatic compaction.
pub const DEFAULT_MAX_DELTA_CHAIN_LEN: usize = 32;

/// Compact indexed header stored inside a [`FrontierCheckpoint`] so tooling can resolve
/// symbol names, modules, and contract hashes without hydrating full node bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeHeader {
    pub id: NodeId,
    pub module: ModuleName,
    pub name: String,
    pub kind: NodeKind,
    pub language: String,
    pub contract_hash: String,
    pub blob_hash: String,
}

/// Persisted Frontier checkpoint mapping node IDs to content-addressed `SHA-384` blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontierCheckpoint {
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    /// Binds this cache to the exact log prefix and excision set that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_hash: Option<String>,
    /// Binds this checkpoint to the verified historical prefix cache stored in `latest.prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_cache_sha512: Option<String>,
    /// Optional base checkpoint label when this manifest stores a delta over a full base pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_checkpoint: Option<String>,
    /// Ordered delta pack labels to apply on top of `base_checkpoint`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delta_packs: Vec<String>,
    /// Node IDs removed since `base_checkpoint` when stored in compact delta manifest form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_node_ids: Vec<NodeId>,
    pub node_headers: BTreeMap<NodeId, NodeHeader>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Verified, reusable metadata for a checkpointed historical log prefix.
///
/// Captures the exact byte span and `SHA-512` digest of the checkpointed prefix in
/// `log.jsonl` (plus optional sealed `.ket/log.klog` metadata) alongside the materialized
/// causal DAG, per-node head writer references (indexed into the verified log rather than
/// duplicating signed patches), and registered behavioral witnesses so cold startup can
/// skip re-parsing and re-hashing historical log lines while strictly falling back on any
/// mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointPrefixCache {
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub sealed_log_entry_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_log_sha512: Option<String>,
    pub log_byte_len: usize,
    pub log_prefix_sha512: String,
    pub log_tip_hash: String,
    pub history_hash: String,
    pub parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub writer_patches: BTreeMap<PatchId, CausalPatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub writer_patch_indices: BTreeMap<PatchId, usize>,
    pub last_body_writer_by_node: BTreeMap<NodeId, PatchId>,
    pub last_name_writer_by_node: BTreeMap<NodeId, PatchId>,
    pub last_module_writer_by_node: BTreeMap<NodeId, PatchId>,
    pub last_writer_by_node: BTreeMap<NodeId, PatchId>,
    pub registered_witnesses: Vec<Witness>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointPrefixCacheWire {
    #[serde(
        rename = "schemaVersion",
        default,
        deserialize_with = "ket_crypto::schema::check_version"
    )]
    _schema_version: bool,
    frontier_id: String,
    frontier_index: usize,
    merkle_root_hex: String,
    log_entry_count: usize,
    #[serde(default)]
    sealed_log_entry_count: usize,
    #[serde(default)]
    sealed_log_sha512: Option<String>,
    log_byte_len: usize,
    log_prefix_sha512: String,
    log_tip_hash: String,
    history_hash: String,
    parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
    #[serde(default)]
    writer_patches: BTreeMap<PatchId, CausalPatch>,
    #[serde(default)]
    writer_patch_indices: BTreeMap<PatchId, usize>,
    last_body_writer_by_node: BTreeMap<NodeId, PatchId>,
    last_name_writer_by_node: BTreeMap<NodeId, PatchId>,
    last_module_writer_by_node: BTreeMap<NodeId, PatchId>,
    last_writer_by_node: BTreeMap<NodeId, PatchId>,
    registered_witnesses: Vec<Witness>,
}

impl From<CheckpointPrefixCacheWire> for CheckpointPrefixCache {
    fn from(wire: CheckpointPrefixCacheWire) -> Self {
        Self {
            frontier_id: wire.frontier_id,
            frontier_index: wire.frontier_index,
            merkle_root_hex: wire.merkle_root_hex,
            log_entry_count: wire.log_entry_count,
            sealed_log_entry_count: wire.sealed_log_entry_count,
            sealed_log_sha512: wire.sealed_log_sha512,
            log_byte_len: wire.log_byte_len,
            log_prefix_sha512: wire.log_prefix_sha512,
            log_tip_hash: wire.log_tip_hash,
            history_hash: wire.history_hash,
            parents_by_patch: wire.parents_by_patch,
            writer_patches: wire.writer_patches,
            writer_patch_indices: wire.writer_patch_indices,
            last_body_writer_by_node: wire.last_body_writer_by_node,
            last_name_writer_by_node: wire.last_name_writer_by_node,
            last_module_writer_by_node: wire.last_module_writer_by_node,
            last_writer_by_node: wire.last_writer_by_node,
            registered_witnesses: wire.registered_witnesses,
        }
    }
}

impl CheckpointPrefixCache {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_state_with_indices<F>(
        frontier_id: String,
        frontier_index: usize,
        merkle_root_hex: String,
        log_entry_count: usize,
        sealed_log_entry_count: usize,
        sealed_log_sha512: Option<String>,
        log_byte_len: usize,
        log_prefix_sha512: String,
        log_tip_hash: String,
        history_hash: String,
        dag: &CausalDag,
        last_writer_by_node: &BTreeMap<NodeId, CausalPatch>,
        registered_witnesses: &WitnessIndex,
        index_of: F,
    ) -> Self
    where
        F: Fn(&str) -> Option<usize>,
    {
        let mut writer_patches = BTreeMap::new();
        let mut writer_patch_indices = BTreeMap::new();
        let mut record_map = |map: &BTreeMap<NodeId, CausalPatch>| -> BTreeMap<NodeId, PatchId> {
            let mut ids = BTreeMap::new();
            for (node_id, patch) in map {
                if !writer_patch_indices.contains_key(&patch.id)
                    && !writer_patches.contains_key(&patch.id)
                {
                    if let Some(idx) = index_of(&patch.id) {
                        if idx < log_entry_count {
                            writer_patch_indices.insert(patch.id.clone(), idx);
                        } else {
                            writer_patches.insert(patch.id.clone(), patch.clone());
                        }
                    } else {
                        writer_patches.insert(patch.id.clone(), patch.clone());
                    }
                }
                ids.insert(node_id.clone(), patch.id.clone());
            }
            ids
        };
        let last_body_writer_by_node = record_map(&dag.last_body_writer_by_node);
        let last_name_writer_by_node = record_map(&dag.last_name_writer_by_node);
        let last_module_writer_by_node = record_map(&dag.last_module_writer_by_node);
        let last_writer_ids = record_map(last_writer_by_node);

        Self {
            frontier_id,
            frontier_index,
            merkle_root_hex,
            log_entry_count,
            sealed_log_entry_count,
            sealed_log_sha512,
            log_byte_len,
            log_prefix_sha512,
            log_tip_hash,
            history_hash,
            parents_by_patch: dag.parents_by_patch.clone(),
            writer_patches,
            writer_patch_indices,
            last_body_writer_by_node,
            last_name_writer_by_node,
            last_module_writer_by_node,
            last_writer_by_node: last_writer_ids,
            registered_witnesses: registered_witnesses.to_vec(),
        }
    }

    pub(crate) fn restore_repo_state_with_patches(
        self,
        resolved_by_index: &BTreeMap<usize, CausalPatch>,
    ) -> Option<(CausalDag, BTreeMap<NodeId, CausalPatch>, WitnessIndex)> {
        let lookup = |patch_id: &str| -> Option<CausalPatch> {
            if let Some(patch) = self.writer_patches.get(patch_id) {
                return Some(patch.clone());
            }
            let idx = self.writer_patch_indices.get(patch_id)?;
            let patch = resolved_by_index.get(idx)?;
            (patch.id == patch_id).then(|| patch.clone())
        };
        let resolve = |ids: &BTreeMap<NodeId, PatchId>| -> Option<BTreeMap<NodeId, CausalPatch>> {
            let mut out = BTreeMap::new();
            for (node_id, patch_id) in ids {
                out.insert(node_id.clone(), lookup(patch_id)?);
            }
            Some(out)
        };
        let dag = CausalDag::from_restored(
            self.parents_by_patch,
            resolve(&self.last_body_writer_by_node)?,
            resolve(&self.last_name_writer_by_node)?,
            resolve(&self.last_module_writer_by_node)?,
        );
        let last_writer_by_node = resolve(&self.last_writer_by_node)?;
        Some((
            dag,
            last_writer_by_node,
            WitnessIndex::from_witnesses(self.registered_witnesses),
        ))
    }
}

/// Compact single-file sequential snapshot pack avoiding `O(N)` per-blob file opens on hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointPack {
    pub merkle_root_hex: String,
    pub nodes: Vec<SemanticNode>,
}

/// Append-only incremental delta pack storing only the `k` upserted and removed nodes
/// between `base_merkle_root_hex` and `merkle_root_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointDeltaPack {
    pub base_merkle_root_hex: String,
    pub merkle_root_hex: String,
    pub upserted: Vec<SemanticNode>,
    pub removed: Vec<NodeId>,
}

/// Compact checkpoint pack manifest referencing content-addressed object pack(s) under
/// `.ket/objects/packs/` instead of duplicating node JSON bytes into `.ket/checkpoints/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckpointPackRef {
    pub(crate) merkle_root_hex: String,
    pub(crate) object_packs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) extra_nodes: Vec<SemanticNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadedCheckpointPack {
    pub(crate) merkle_root_hex: String,
    pub(crate) nodes: Vec<Arc<SemanticNode>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoredCheckpointPack {
    Full(LoadedCheckpointPack),
    Delta(CheckpointDeltaPack),
    PackRef(CheckpointPackRef),
}

pub(crate) fn compact_node(node: &mut SemanticNode) {
    node.compact();
}

struct CompactNodeArcVec(Vec<Arc<SemanticNode>>);

impl<'de> serde::Deserialize<'de> for CompactNodeArcVec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor;
        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = Vec<Arc<SemanticNode>>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of SemanticNode objects")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut nodes = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(mut node) = seq.next_element::<SemanticNode>()? {
                    compact_node(&mut node);
                    nodes.push(Arc::new(node));
                }
                nodes.shrink_to_fit();
                Ok(nodes)
            }
        }
        deserializer.deserialize_seq(SeqVisitor).map(Self)
    }
}

struct CompactNodeVec(Vec<SemanticNode>);

impl<'de> serde::Deserialize<'de> for CompactNodeVec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor;
        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = Vec<SemanticNode>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of SemanticNode objects")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut nodes = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(mut node) = seq.next_element::<SemanticNode>()? {
                    compact_node(&mut node);
                    nodes.push(node);
                }
                nodes.shrink_to_fit();
                Ok(nodes)
            }
        }
        deserializer.deserialize_seq(SeqVisitor).map(Self)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn try_read_canonical_base_checkpoint_meta_fast(path: &Path) -> Option<FrontierCheckpoint> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len < FAST_META_MIN_FILE_BYTES {
        return None;
    }

    let prefix_len = usize::try_from(file_len.min(FAST_META_PREFIX_BYTES as u64)).ok()?;
    let mut prefix = vec![0u8; prefix_len];
    file.read_exact(&mut prefix).ok()?;

    let expected_prefix = format!(r#"{{"schemaVersion":{},"#, schema::VERSION);
    if !prefix.starts_with(expected_prefix.as_bytes()) {
        return None;
    }
    let headers_key = br#","nodeHeaders":{"#;
    let headers_pos = find_subslice(&prefix, headers_key)?;
    let before_headers = &prefix[..headers_pos];
    if find_subslice(&before_headers[expected_prefix.len()..], br#""schemaVersion""#).is_some()
        || find_subslice(before_headers, br#""nodeHeaders""#).is_some()
        || find_subslice(before_headers, br#""baseCheckpoint""#).is_some()
    {
        return None;
    }

    let mut meta_json = Vec::with_capacity(headers_pos + headers_key.len() + 2);
    meta_json.extend_from_slice(before_headers);
    meta_json.extend_from_slice(br#","nodeHeaders":{}}"#);
    let cp: FrontierCheckpoint = serde_json::from_slice(&meta_json).ok()?;
    if cp.base_checkpoint.is_some() {
        return None;
    }

    let tail_start = file_len.saturating_sub(FAST_META_SUFFIX_BYTES);
    file.seek(SeekFrom::Start(tail_start)).ok()?;
    let mut tail_buf = Vec::with_capacity(FAST_META_SUFFIX_BYTES as usize);
    file.read_to_end(&mut tail_buf).ok()?;
    let trimmed = tail_buf.trim_ascii_end();
    let suffix_ok = if let Some(before_close) = trimmed.strip_suffix(br#""}}}"#) {
        before_close.len() >= 96 + 13
            && before_close[before_close.len() - 96..]
                .iter()
                .all(u8::is_ascii_hexdigit)
            && &before_close[before_close.len() - 96 - 13..before_close.len() - 96]
                == br#","blobHash":""#
    } else {
        false
    };
    if !suffix_ok {
        return None;
    }
    Some(cp)
}

struct LegacyNodeBatch {
    bytes: Vec<u8>,
    ranges: Vec<(usize, usize)>,
}

fn try_hydrate_canonical_full_pack_fast<F>(
    path: &Path,
    expected_merkle_root: &str,
    store_root: &Path,
    hydrate_asset: F,
) -> Option<SemanticGraph>
where
    F: Fn(SemanticNode) -> Result<SemanticNode, String> + Sync,
{
    type WorkerOut = ([Vec<PrehashedMerkleEntry<SemanticNode>>; 16], GraphAuxMeta);

    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(STREAM_READ_BUFFER_BYTES, file);
    let expected_prefix = format!(r#"{{"schemaVersion":{},"merkleRootHex":""#, schema::VERSION);
    let prefix_bytes = expected_prefix.as_bytes();
    let buf = reader.fill_buf().ok()?;
    if buf.len() < prefix_bytes.len() || &buf[..prefix_bytes.len()] != prefix_bytes {
        return None;
    }
    let after_prefix = &buf[prefix_bytes.len()..];
    let quote_pos = after_prefix.iter().position(|&b| b == b'"')?;
    let merkle_slice = &after_prefix[..quote_pos];
    if merkle_slice.iter().any(|&b| b == b'\\' || b < 0x20) {
        return None;
    }
    let merkle_root_hex = std::str::from_utf8(merkle_slice).ok()?;
    if merkle_root_hex != expected_merkle_root {
        return None;
    }
    let nodes_key = br#"","nodes":["#;
    let rest = &after_prefix[quote_pos..];
    if rest.len() < nodes_key.len() || &rest[..nodes_key.len()] != nodes_key {
        return None;
    }
    let consume_len = prefix_bytes.len() + quote_pos + nodes_key.len();
    reader.consume(consume_len);

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16);
    let hydrate_ref = &hydrate_asset;

    let (tx, rx) = mpsc::sync_channel::<LegacyNodeBatch>(workers.max(2));
    let shared_rx = Mutex::new(rx);
    let failed = AtomicBool::new(false);

    let (scan_ok, partials) = std::thread::scope(|scope| {
        let rx_ref = &shared_rx;
        let failed_ref = &failed;
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(move || -> Option<WorkerOut> {
                    let mut local_buckets: [Vec<PrehashedMerkleEntry<SemanticNode>>; 16] =
                        std::array::from_fn(|_| Vec::new());
                    let mut local_aux = GraphAuxMeta::default();
                    let mut interner = ScopedNodeInterner::new();
                    let mut scratch = Vec::with_capacity(8192);
                    loop {
                        let batch = {
                            let guard = rx_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.recv()
                        };
                        let Ok(batch) = batch else {
                            break;
                        };
                        if failed_ref.load(Ordering::Relaxed) {
                            continue;
                        }
                        for &(s, e) in &batch.ranges {
                            let Ok(mut node) =
                                serde_json::from_slice::<SemanticNode>(&batch.bytes[s..e])
                            else {
                                failed_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            compact_node(&mut node);
                            interner.intern_node(&mut node);
                            let Ok(node) = hydrate_ref(node) else {
                                failed_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            let (nibble, entry) =
                                prehash_semantic_node(Arc::new(node), &mut scratch, fast_sha512);
                            local_aux.record_node(&entry.key, &entry.value);
                            local_buckets[nibble].push(entry);
                        }
                    }
                    (!failed_ref.load(Ordering::Relaxed)).then_some((local_buckets, local_aux))
                })
            })
            .collect();

        let scan_res = (|| -> Option<()> {
            let mut cur_bytes = Vec::with_capacity(LEGACY_PACK_BATCH_BYTES + 64 * 1024);
            let mut cur_ranges: Vec<(usize, usize)> = Vec::with_capacity(512);
            let mut node_start = 0usize;
            let mut depth = 0usize;
            let mut in_string = false;
            let mut escaped = false;
            let mut expecting_value_or_end = true;
            let mut saw_any_node = false;
            let mut finished_array = false;

            loop {
                if failed_ref.load(Ordering::Relaxed) {
                    return None;
                }
                let chunk = reader.fill_buf().ok()?;
                if chunk.is_empty() {
                    return None;
                }
                let mut idx = 0usize;
                while idx < chunk.len() {
                    if depth == 0 {
                        let b = chunk[idx];
                        if b.is_ascii_whitespace() {
                            idx += 1;
                            continue;
                        }
                        if expecting_value_or_end {
                            if b == b']' && !saw_any_node {
                                idx += 1;
                                finished_array = true;
                                break;
                            }
                            if b != b'{' {
                                return None;
                            }
                            node_start = cur_bytes.len();
                            cur_bytes.push(b'{');
                            depth = 1;
                            expecting_value_or_end = false;
                            saw_any_node = true;
                            idx += 1;
                        } else if b == b',' {
                            expecting_value_or_end = true;
                            idx += 1;
                        } else if b == b']' {
                            idx += 1;
                            finished_array = true;
                            break;
                        } else {
                            return None;
                        }
                    } else {
                        let start = idx;
                        while idx < chunk.len() && depth > 0 {
                            let b = chunk[idx];
                            idx += 1;
                            if in_string {
                                if escaped {
                                    escaped = false;
                                } else if b == b'\\' {
                                    escaped = true;
                                } else if b == b'"' {
                                    in_string = false;
                                }
                            } else if b == b'"' {
                                in_string = true;
                            } else if b == b'{' {
                                depth += 1;
                            } else if b == b'}' {
                                depth -= 1;
                            }
                        }
                        cur_bytes.extend_from_slice(&chunk[start..idx]);
                        if depth == 0 {
                            cur_ranges.push((node_start, cur_bytes.len()));
                            if cur_bytes.len() >= LEGACY_PACK_BATCH_BYTES {
                                let bytes = std::mem::replace(
                                    &mut cur_bytes,
                                    Vec::with_capacity(LEGACY_PACK_BATCH_BYTES + 64 * 1024),
                                );
                                let ranges =
                                    std::mem::replace(&mut cur_ranges, Vec::with_capacity(512));
                                tx.send(LegacyNodeBatch { bytes, ranges }).ok()?;
                            }
                        }
                    }
                }
                reader.consume(idx);
                if finished_array {
                    break;
                }
            }

            if !cur_ranges.is_empty() {
                tx.send(LegacyNodeBatch {
                    bytes: cur_bytes,
                    ranges: cur_ranges,
                })
                .ok()?;
            }
            drop(tx);

            let mut saw_close_brace = false;
            loop {
                let chunk = reader.fill_buf().ok()?;
                if chunk.is_empty() {
                    break;
                }
                for &b in chunk {
                    if b.is_ascii_whitespace() {
                        continue;
                    }
                    if b == b'}' && !saw_close_brace {
                        saw_close_brace = true;
                    } else {
                        return None;
                    }
                }
                let n = chunk.len();
                reader.consume(n);
            }
            saw_close_brace.then_some(())
        })();

        let mut parts = Vec::with_capacity(handles.len());
        let mut all_ok = scan_res.is_some();
        for handle in handles {
            match handle.join().ok().flatten() {
                Some(part) => parts.push(part),
                None => all_ok = false,
            }
        }
        (all_ok, parts)
    });

    if !scan_ok {
        return None;
    }

    let mut shards: [Vec<Vec<PrehashedMerkleEntry<SemanticNode>>>; 16] =
        std::array::from_fn(|_| Vec::new());
    let mut aux_meta = GraphAuxMeta::default();
    for (local_buckets, local_aux) in partials {
        aux_meta.merge(local_aux);
        for (dst, src) in shards.iter_mut().zip(local_buckets) {
            if !src.is_empty() {
                dst.push(src);
            }
        }
    }

    Some(
        SemanticGraph::from_prehashed_shards(shards, aux_meta, fast_sha512)
            .with_store_root(store_root),
    )
}

fn try_read_canonical_full_pack_fast(path: &Path) -> Option<LoadedCheckpointPack> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(STREAM_READ_BUFFER_BYTES, file);
    let expected_prefix = format!(r#"{{"schemaVersion":{},"merkleRootHex":""#, schema::VERSION);
    let prefix_bytes = expected_prefix.as_bytes();
    let buf = reader.fill_buf().ok()?;
    if buf.len() < prefix_bytes.len() || &buf[..prefix_bytes.len()] != prefix_bytes {
        return None;
    }
    let after_prefix = &buf[prefix_bytes.len()..];
    let quote_pos = after_prefix.iter().position(|&b| b == b'"')?;
    let merkle_slice = &after_prefix[..quote_pos];
    if merkle_slice.iter().any(|&b| b == b'\\' || b < 0x20) {
        return None;
    }
    let merkle_root_hex = std::str::from_utf8(merkle_slice).ok()?.to_owned();
    let nodes_key = br#"","nodes":["#;
    let rest = &after_prefix[quote_pos..];
    if rest.len() < nodes_key.len() || &rest[..nodes_key.len()] != nodes_key {
        return None;
    }
    let consume_len = prefix_bytes.len() + quote_pos + nodes_key.len();
    reader.consume(consume_len);

    let mut nodes: Vec<Arc<SemanticNode>> = Vec::new();
    let mut node_buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut expecting_value_or_end = true;
    let mut finished_array = false;

    loop {
        let chunk = reader.fill_buf().ok()?;
        if chunk.is_empty() {
            return None;
        }
        let mut idx = 0usize;
        while idx < chunk.len() {
            if depth == 0 {
                let b = chunk[idx];
                if b.is_ascii_whitespace() {
                    idx += 1;
                    continue;
                }
                if expecting_value_or_end {
                    if b == b']' && nodes.is_empty() {
                        idx += 1;
                        finished_array = true;
                        break;
                    }
                    if b != b'{' {
                        return None;
                    }
                    node_buf.clear();
                    node_buf.push(b'{');
                    depth = 1;
                    expecting_value_or_end = false;
                    idx += 1;
                } else if b == b',' {
                    expecting_value_or_end = true;
                    idx += 1;
                } else if b == b']' {
                    idx += 1;
                    finished_array = true;
                    break;
                } else {
                    return None;
                }
            } else {
                let start = idx;
                while idx < chunk.len() && depth > 0 {
                    let b = chunk[idx];
                    idx += 1;
                    if in_string {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_string = false;
                        }
                    } else if b == b'"' {
                        in_string = true;
                    } else if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                    }
                }
                node_buf.extend_from_slice(&chunk[start..idx]);
                if depth == 0 {
                    let mut node: SemanticNode = serde_json::from_slice(&node_buf).ok()?;
                    compact_node(&mut node);
                    nodes.push(Arc::new(node));
                }
            }
        }
        reader.consume(idx);
        if finished_array {
            break;
        }
    }

    let mut saw_close_brace = false;
    loop {
        let chunk = reader.fill_buf().ok()?;
        if chunk.is_empty() {
            break;
        }
        for &b in chunk {
            if b.is_ascii_whitespace() {
                continue;
            }
            if b == b'}' && !saw_close_brace {
                saw_close_brace = true;
            } else {
                return None;
            }
        }
        let n = chunk.len();
        reader.consume(n);
    }
    if !saw_close_brace {
        return None;
    }
    nodes.shrink_to_fit();
    Some(LoadedCheckpointPack {
        merkle_root_hex,
        nodes,
    })
}

fn parse_schema_version_field<'de, A: serde::de::MapAccess<'de>>(
    map: &mut A,
    saw_schema_version: &mut bool,
    schema_err: &mut Option<String>,
) -> Result<(), A::Error> {
    if *saw_schema_version {
        let msg = "duplicate field `schemaVersion`".to_string();
        *schema_err = Some(msg.clone());
        return Err(serde::de::Error::custom(msg));
    }
    *saw_schema_version = true;
    let version = map.next_value::<serde_json::Value>()?;
    if version.as_u64() != Some(u64::from(schema::VERSION)) {
        let msg = format!(
            "Unsupported schemaVersion {version}. Upgrade ket before opening this store (supported: {}).",
            schema::VERSION
        );
        *schema_err = Some(msg.clone());
        return Err(serde::de::Error::custom(msg));
    }
    Ok(())
}

fn read_stored_pack_streaming(path: &Path) -> Result<Option<StoredCheckpointPack>, String> {
    struct StoredPackVisitor<'a> {
        schema_err: &'a mut Option<String>,
    }

    impl<'de> serde::de::Visitor<'de> for StoredPackVisitor<'_> {
        type Value = StoredCheckpointPack;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a checkpoint pack JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut saw_schema_version = false;
            let mut merkle_root_hex: Option<String> = None;
            let mut base_merkle_root_hex: Option<String> = None;
            let mut nodes: Option<Vec<Arc<SemanticNode>>> = None;
            let mut upserted: Option<Vec<SemanticNode>> = None;
            let mut object_packs: Option<Vec<String>> = None;
            let mut extra_nodes = None;
            let mut removed: Option<Vec<NodeId>> = None;

            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                match key.as_ref() {
                    "schemaVersion" => {
                        parse_schema_version_field(&mut map, &mut saw_schema_version, self.schema_err)?;
                    }
                    "merkleRootHex" => {
                        if merkle_root_hex.is_some() {
                            return Err(serde::de::Error::duplicate_field("merkleRootHex"));
                        }
                        merkle_root_hex = Some(map.next_value()?);
                    }
                    "baseMerkleRootHex" => {
                        if base_merkle_root_hex.is_some() {
                            return Err(serde::de::Error::duplicate_field("baseMerkleRootHex"));
                        }
                        base_merkle_root_hex = Some(map.next_value()?);
                    }
                    "nodes" => {
                        if nodes.is_some() {
                            return Err(serde::de::Error::duplicate_field("nodes"));
                        }
                        nodes = Some(map.next_value::<CompactNodeArcVec>()?.0);
                    }
                    "objectPacks" => {
                        if object_packs.is_some() {
                            return Err(serde::de::Error::duplicate_field("objectPacks"));
                        }
                        object_packs = Some(map.next_value()?);
                    }
                    "extraNodes" => {
                        if extra_nodes.is_some() {
                            return Err(serde::de::Error::duplicate_field("extraNodes"));
                        }
                        extra_nodes = Some(map.next_value::<CompactNodeVec>()?.0);
                    }
                    "upserted" => {
                        if upserted.is_some() {
                            return Err(serde::de::Error::duplicate_field("upserted"));
                        }
                        upserted = Some(map.next_value::<CompactNodeVec>()?.0);
                    }
                    "removed" => {
                        if removed.is_some() {
                            return Err(serde::de::Error::duplicate_field("removed"));
                        }
                        removed = Some(map.next_value()?);
                    }
                    _ => {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
            }

            if let Some(packs) = object_packs {
                if nodes.is_some() || base_merkle_root_hex.is_some() || upserted.is_some() || removed.is_some() {
                    return Err(serde::de::Error::custom("ambiguous checkpoint pack"));
                }
                return Ok(StoredCheckpointPack::PackRef(CheckpointPackRef {
                    merkle_root_hex: merkle_root_hex.ok_or_else(|| serde::de::Error::missing_field("merkleRootHex"))?,
                    object_packs: packs,
                    extra_nodes: extra_nodes.unwrap_or_default(),
                }));
            }
            if let (Some(merkle), Some(full_nodes)) = (merkle_root_hex.as_ref(), nodes) {
                if base_merkle_root_hex.is_none() && upserted.is_none() && removed.is_none() {
                    return Ok(StoredCheckpointPack::Full(LoadedCheckpointPack {
                        merkle_root_hex: merkle.clone(),
                        nodes: full_nodes,
                    }));
                }
            }
            if let (Some(base), Some(merkle), Some(upserted_nodes), Some(removed_ids)) =
                (base_merkle_root_hex, merkle_root_hex, upserted, removed)
            {
                return Ok(StoredCheckpointPack::Delta(CheckpointDeltaPack {
                    base_merkle_root_hex: base,
                    merkle_root_hex: merkle,
                    upserted: upserted_nodes,
                    removed: removed_ids,
                }));
            }
            Err(serde::de::Error::custom(
                "data did not match any checkpoint pack variant",
            ))
        }
    }

    if let Some(fast) = try_read_canonical_full_pack_fast(path) {
        return Ok(Some(StoredCheckpointPack::Full(fast)));
    }
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(STREAM_READ_BUFFER_BYTES, file);
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let mut schema_err: Option<String> = None;
    let parsed = serde::Deserializer::deserialize_map(
        &mut deserializer,
        StoredPackVisitor {
            schema_err: &mut schema_err,
        },
    );
    if let Some(err) = schema_err {
        return Err(format!("{}: {err}", path.display()));
    }
    match parsed {
        Ok(pack) => {
            if deserializer.end().is_ok() {
                Ok(Some(pack))
            } else {
                Ok(None)
            }
        }
        Err(_) => Ok(None),
    }
}

fn read_checkpoint_streaming(
    path: &Path,
    skip_base_headers: bool,
) -> Result<(FrontierCheckpoint, bool), String> {
    struct CheckpointVisitor<'a> {
        skip_base_headers: bool,
        schema_err: &'a mut Option<String>,
        skipped_headers: &'a mut bool,
    }

    impl<'de> serde::de::Visitor<'de> for CheckpointVisitor<'_> {
        type Value = FrontierCheckpoint;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a FrontierCheckpoint JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut saw_schema_version = false;
            let mut frontier_id: Option<String> = None;
            let mut frontier_index: Option<usize> = None;
            let mut merkle_root_hex: Option<String> = None;
            let mut log_entry_count: Option<usize> = None;
            let mut history_hash: Option<Option<String>> = None;
            let mut prefix_cache_sha512: Option<Option<String>> = None;
            let mut base_checkpoint: Option<Option<String>> = None;
            let mut delta_packs: Option<Vec<String>> = None;
            let mut removed_node_ids: Option<Vec<NodeId>> = None;
            let mut node_headers: Option<BTreeMap<NodeId, NodeHeader>> = None;

            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                match key.as_ref() {
                    "schemaVersion" => {
                        parse_schema_version_field(&mut map, &mut saw_schema_version, self.schema_err)?;
                    }
                    "frontierId" => {
                        if frontier_id.is_some() {
                            return Err(serde::de::Error::duplicate_field("frontierId"));
                        }
                        frontier_id = Some(map.next_value()?);
                    }
                    "frontierIndex" => {
                        if frontier_index.is_some() {
                            return Err(serde::de::Error::duplicate_field("frontierIndex"));
                        }
                        frontier_index = Some(map.next_value()?);
                    }
                    "merkleRootHex" => {
                        if merkle_root_hex.is_some() {
                            return Err(serde::de::Error::duplicate_field("merkleRootHex"));
                        }
                        merkle_root_hex = Some(map.next_value()?);
                    }
                    "logEntryCount" => {
                        if log_entry_count.is_some() {
                            return Err(serde::de::Error::duplicate_field("logEntryCount"));
                        }
                        log_entry_count = Some(map.next_value()?);
                    }
                    "historyHash" => {
                        if history_hash.is_some() {
                            return Err(serde::de::Error::duplicate_field("historyHash"));
                        }
                        history_hash = Some(map.next_value()?);
                    }
                    "prefixCacheSha512" => {
                        if prefix_cache_sha512.is_some() {
                            return Err(serde::de::Error::duplicate_field("prefixCacheSha512"));
                        }
                        prefix_cache_sha512 = Some(map.next_value()?);
                    }
                    "baseCheckpoint" => {
                        if base_checkpoint.is_some() {
                            return Err(serde::de::Error::duplicate_field("baseCheckpoint"));
                        }
                        base_checkpoint = Some(map.next_value()?);
                    }
                    "deltaPacks" => {
                        if delta_packs.is_some() {
                            return Err(serde::de::Error::duplicate_field("deltaPacks"));
                        }
                        delta_packs = Some(map.next_value()?);
                    }
                    "removedNodeIds" => {
                        if removed_node_ids.is_some() {
                            return Err(serde::de::Error::duplicate_field("removedNodeIds"));
                        }
                        removed_node_ids = Some(map.next_value()?);
                    }
                    "nodeHeaders" => {
                        if node_headers.is_some() || *self.skipped_headers {
                            return Err(serde::de::Error::duplicate_field("nodeHeaders"));
                        }
                        let is_delta = base_checkpoint.as_ref().is_some_and(Option::is_some);
                        if self.skip_base_headers && !is_delta {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                            *self.skipped_headers = true;
                            node_headers = Some(BTreeMap::new());
                        } else {
                            node_headers = Some(map.next_value()?);
                        }
                    }
                    _ => {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
            }

            Ok(FrontierCheckpoint {
                frontier_id: frontier_id
                    .ok_or_else(|| serde::de::Error::missing_field("frontierId"))?,
                frontier_index: frontier_index
                    .ok_or_else(|| serde::de::Error::missing_field("frontierIndex"))?,
                merkle_root_hex: merkle_root_hex
                    .ok_or_else(|| serde::de::Error::missing_field("merkleRootHex"))?,
                log_entry_count: log_entry_count
                    .ok_or_else(|| serde::de::Error::missing_field("logEntryCount"))?,
                history_hash: history_hash.flatten(),
                prefix_cache_sha512: prefix_cache_sha512.flatten(),
                base_checkpoint: base_checkpoint.flatten(),
                delta_packs: delta_packs.unwrap_or_default(),
                removed_node_ids: removed_node_ids.unwrap_or_default(),
                node_headers: node_headers
                    .ok_or_else(|| serde::de::Error::missing_field("nodeHeaders"))?,
            })
        }
    }

    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(STREAM_READ_BUFFER_BYTES, file);
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let mut schema_err: Option<String> = None;
    let mut skipped_headers = false;
    let parsed = serde::Deserializer::deserialize_map(
        &mut deserializer,
        CheckpointVisitor {
            skip_base_headers,
            schema_err: &mut schema_err,
            skipped_headers: &mut skipped_headers,
        },
    );
    if let Some(err) = schema_err {
        return Err(format!("{}: {err}", path.display()));
    }
    let cp = parsed.map_err(|e| format!("{}: {e}", path.display()))?;
    deserializer
        .end()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((cp, skipped_headers))
}

/// Statistics returned after writing a Frontier checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointWriteStats {
    pub total_nodes: usize,
    pub new_blobs_written: usize,
    pub deduplicated_blobs: usize,
    pub merkle_root_hex: String,
    #[serde(default)]
    pub is_delta: bool,
    #[serde(default)]
    pub delta_chain_len: usize,
    #[serde(default)]
    pub bytes_written: usize,
}

pub(crate) fn validate_checkpoint_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Invalid checkpoint name".into());
    }
    Ok(())
}

/// Content-addressed `.ket/objects/` and `.ket/checkpoints/` store.
#[derive(Debug, Clone)]
pub struct ContentObjectStore {
    store_root: PathBuf,
    root: PathBuf,
    objects_dir: PathBuf,
    packs_dir: PathBuf,
    checkpoints_dir: PathBuf,
    chunks: ChunkStore,
    pack_catalog: Arc<RwLock<PackCatalog>>,
    read_only: bool,
}

type ComputedNodeBlob = (usize, [u8; 48], NodeHeader, Option<Vec<u8>>);

struct NodeBlobBatchResult {
    headers: Vec<NodeHeader>,
    compact_hashes: Vec<PackedNodeHashes>,
    serialized_nodes: Vec<Vec<u8>>,
    pack_ref: Option<CheckpointPackRef>,
    direct_pack_layout: Option<KpackDirectLayout>,
    new_blobs_written: usize,
    deduplicated_blobs: usize,
    bytes_written: usize,
}

/// Staged genesis checkpoint artifacts ready for final atomic manifest publication.
#[derive(Debug)]
pub(crate) struct StagedGenesisCheckpoint {
    pub(crate) checkpoint: FrontierCheckpoint,
    encoded_manifest: Vec<u8>,
    pub(crate) backed_graph: Option<SemanticGraph>,
}

/// Staged `.kpack` and deferred `genesis.json` manifest built directly from a streaming spool.
#[derive(Debug)]
pub(crate) struct StreamedGenesisPackStage {
    pub(crate) checkpoint: FrontierCheckpoint,
    pub(crate) encoded_manifest: Vec<u8>,
    pub(crate) pack_id: String,
    pub(crate) pack_path: PathBuf,
    pub(crate) merkle_root_hex: String,
    pub(crate) doc_order: Vec<(ket_core::SharedStr, String, String)>,
}

impl StreamedGenesisPackStage {
    pub(crate) fn into_staged_checkpoint(
        self,
        backed_graph: Option<SemanticGraph>,
    ) -> StagedGenesisCheckpoint {
        StagedGenesisCheckpoint {
            checkpoint: self.checkpoint,
            encoded_manifest: self.encoded_manifest,
            backed_graph,
        }
    }
}

struct CheckpointDeltaWriteOutput {
    stats: CheckpointWriteStats,
    checkpoint: FrontierCheckpoint,
    backed_graph: Option<SemanticGraph>,
    deferred_manifest: Option<Vec<u8>>,
}

impl ContentObjectStore {
    pub fn open(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let store_root_buf = store_root.as_ref().to_path_buf();
        let ket_dir = store_root_buf.join(".ket");
        let objects_dir = ket_dir.join("objects");
        let packs_dir = objects_dir.join("packs");
        let checkpoints_dir = ket_dir.join("checkpoints");
        let new_store = !objects_dir.try_exists().map_err(|e| e.to_string())?;
        ensure_directory(&objects_dir)?;
        let schema_path = objects_dir.join("schema.json");
        if new_store {
            write_atomic(&schema_path, Self::object_schema()?.as_bytes())?;
        } else if schema_path.try_exists().map_err(|e| e.to_string())? {
            schema::read::<serde_json::Value>(&schema_path)?;
        }
        ensure_directory(&checkpoints_dir)?;
        let chunks = ChunkStore::open(&store_root_buf)?;
        Ok(Self {
            store_root: store_root_buf,
            root: ket_dir,
            objects_dir,
            packs_dir,
            checkpoints_dir,
            chunks,
            pack_catalog: Arc::new(RwLock::new(PackCatalog::default())),
            read_only: false,
        })
    }

    /// Open an existing `.ket/objects` and `.ket/checkpoints` store strictly read-only.
    /// Never creates directories, never writes `schema.json`, and never acquires `.ket/lock`.
    pub fn open_readonly(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let store_root_buf = store_root.as_ref().to_path_buf();
        let ket_dir = store_root_buf.join(".ket");
        let objects_dir = ket_dir.join("objects");
        let packs_dir = objects_dir.join("packs");
        let checkpoints_dir = ket_dir.join("checkpoints");
        let schema_path = objects_dir.join("schema.json");
        if schema_path.try_exists().map_err(|e| e.to_string())? {
            schema::read::<serde_json::Value>(&schema_path)?;
        }
        let chunks = ChunkStore::open_readonly(&store_root_buf);
        Ok(Self {
            store_root: store_root_buf,
            root: ket_dir,
            objects_dir,
            packs_dir,
            checkpoints_dir,
            chunks,
            pack_catalog: Arc::new(RwLock::new(PackCatalog::default())),
            read_only: true,
        })
    }

    pub(crate) fn packs_dir(&self) -> &Path {
        &self.packs_dir
    }

    pub(crate) fn pack_path(&self, pack_id: &str) -> PathBuf {
        self.packs_dir.join(format!("{pack_id}.kpack"))
    }

    /// Workspace root containing `.ket/`.
    pub fn store_root(&self) -> &Path {
        &self.store_root
    }

    /// Update the byte budget for the loaded `.kpack` index catalog.
    pub fn set_pack_catalog_budget_bytes(&self, max_bytes: usize) {
        self.pack_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_max_bytes(max_bytes);
    }

    /// Attach a shared workspace cache pool to the `.kpack` index catalog.
    pub fn attach_cache_pool(&self, pool: &Arc<ket_core::WorkspaceCachePool>) {
        self.pack_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attach_cache_pool(pool);
    }

    /// Return evictable cache metrics for the `.kpack` index catalog.
    pub fn pack_catalog_cache_metrics(&self) -> ket_core::CacheMetricsSnapshot {
        self.pack_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cache_metrics(Arc::strong_count(&self.pack_catalog))
    }

    /// Invalidate the in-memory `.kpack` index catalog.
    pub fn invalidate_pack_catalog(&self) {
        self.pack_catalog
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate();
    }

    /// Content-addressed `SHA-512` chunk and manifest store under `.ket/objects/chunks/`.
    pub const fn chunk_store(&self) -> &ChunkStore {
        &self.chunks
    }

    /// Read bytes for any asset node (inline text, pointer-only [`ket_core::BlobRef`],
    /// or legacy `\0ket-blob:sha384:` asset).
    pub fn read_asset_bytes(&self, node: &SemanticNode) -> Result<Vec<u8>, String> {
        self.read_asset_bytes_with_registry(node, &StorageCodecRegistry::default())
    }

    /// Read bytes for any asset node using an explicit [`StorageCodecRegistry`].
    pub fn read_asset_bytes_with_registry(
        &self,
        node: &SemanticNode,
        registry: &StorageCodecRegistry,
    ) -> Result<Vec<u8>, String> {
        asset_bytes_with_store(node, Some(&self.chunks), registry)
    }

    /// Both native sync and the checkpoint index use the SHA-384 of the exact raw
    /// bytes. Version the namespace so neither node nor binary addresses change.
    pub(crate) fn object_schema() -> Result<String, String> {
        schema::encode(&serde_json::json!({"algorithm":"SHA-384","formats":["json","bin"]}))
    }

    pub fn blob_path(&self, hash: &str) -> PathBuf {
        let prefix = &hash[..2.min(hash.len())];
        self.objects_dir.join(prefix).join(format!("{hash}.json"))
    }

    pub fn stored_node(node: &SemanticNode) -> SemanticNode {
        let mut stored = node.clone();
        if legacy_binary_asset_digest(node).is_some() {
            if let Some(index) = stored.body.rfind(':') {
                stored.body.truncate(index);
            }
        }
        stored
    }

    fn hydrate_asset(&self, mut node: SemanticNode) -> Result<SemanticNode, String> {
        if let Some(ref blob_ref) = node.blob_ref {
            blob_ref.validate()?;
            return Ok(node);
        }
        if let Some(hash) = legacy_binary_asset_digest(&node) {
            if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Invalid binary digest for {}", node.name));
            }
            let path = self.blob_path(hash).with_extension("bin");
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if hex::encode(Sha384::digest(&bytes)) != hash {
                return Err(format!("Corrupt binary asset {}", node.name));
            }
            node.body = encode_legacy_binary_asset_body(&bytes);
        }
        Ok(node)
    }

    /// Persist a single `SemanticNode` blob if not already stored, returning `(blob_hash, was_new)`.
    pub fn put_node_blob(&self, node: &SemanticNode) -> Result<(String, bool), String> {
        let _lock = WorkspaceLock::acquire(&self.root)?;
        self.put_node_blob_locked(node)
    }

    pub(crate) fn put_node_blob_locked(
        &self,
        node: &SemanticNode,
    ) -> Result<(String, bool), String> {
        let (hash, is_new, _) = self.put_node_blob_with_bytes_locked(node)?;
        Ok((hash, is_new))
    }

    fn serialize_stored_node(node: &SemanticNode) -> Result<Vec<u8>, String> {
        if legacy_binary_asset_digest(node).is_some() {
            serde_json::to_vec(&Self::stored_node(node)).map_err(|e| e.to_string())
        } else {
            serde_json::to_vec(node).map_err(|e| e.to_string())
        }
    }

    fn encode_checkpoint_pack_from_blobs(
        merkle_root_hex: &str,
        serialized_nodes: &[Vec<u8>],
    ) -> Result<String, String> {
        let total_node_bytes: usize = serialized_nodes.iter().map(Vec::len).sum();
        let mut out = Vec::with_capacity(
            96 + merkle_root_hex.len() + total_node_bytes + serialized_nodes.len(),
        );
        out.extend_from_slice(
            format!(
                r#"{{"schemaVersion":{},"merkleRootHex":"#,
                schema::VERSION
            )
            .as_bytes(),
        );
        serde_json::to_writer(&mut out, merkle_root_hex).map_err(|e| e.to_string())?;
        out.extend_from_slice(br#","nodes":["#);
        for (idx, raw) in serialized_nodes.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.extend_from_slice(raw);
        }
        out.extend_from_slice(b"]}");
        String::from_utf8(out).map_err(|e| e.to_string())
    }

    fn put_node_blob_with_bytes_locked(
        &self,
        node: &SemanticNode,
    ) -> Result<(String, bool, usize), String> {
        let mut bytes_written = 0usize;
        if let Some(ref blob_ref) = node.blob_ref {
            blob_ref.validate()?;
        } else if let Some(hash) = legacy_binary_asset_digest(node) {
            let bytes = asset_bytes(node)?;
            let path = self.blob_path(hash).with_extension("bin");
            if !path.exists() {
                write_atomic(&path, &bytes)?;
                bytes_written += bytes.len();
            }
        }
        let bytes = Self::serialize_stored_node(node)?;
        let mut h = Sha384::new();
        h.update(&bytes);
        let hash = hex::encode(h.finalize());
        let path = self.blob_path(&hash);
        if path.exists() {
            return Ok((hash, false, bytes_written));
        }
        write_atomic(&path, &bytes)?;
        bytes_written += bytes.len();
        Ok((hash, true, bytes_written))
    }

    fn has_existing_node_objects(&self) -> Result<bool, String> {
        if !self.objects_dir.try_exists().map_err(|e| e.to_string())? {
            return Ok(false);
        }
        let chunks_name = std::ffi::OsStr::new("chunks");
        let schema_name = std::ffi::OsStr::new("schema.json");
        for entry in fs::read_dir(&self.objects_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            if name == chunks_name || name == schema_name {
                continue;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn encode_checkpoint_manifest_parallel(
        checkpoint: &FrontierCheckpoint,
        sorted_headers: &[NodeHeader],
    ) -> Result<String, String> {
        if sorted_headers.len() < PACK_OBJECT_THRESHOLD {
            return schema::encode(checkpoint);
        }
        let empty_cp = FrontierCheckpoint {
            frontier_id: checkpoint.frontier_id.clone(),
            frontier_index: checkpoint.frontier_index,
            merkle_root_hex: checkpoint.merkle_root_hex.clone(),
            log_entry_count: checkpoint.log_entry_count,
            history_hash: checkpoint.history_hash.clone(),
            prefix_cache_sha512: checkpoint.prefix_cache_sha512.clone(),
            base_checkpoint: checkpoint.base_checkpoint.clone(),
            delta_packs: checkpoint.delta_packs.clone(),
            removed_node_ids: checkpoint.removed_node_ids.clone(),
            node_headers: BTreeMap::new(),
        };
        let shell = schema::encode(&empty_cp)?;
        let prefix = shell
            .strip_suffix("}}")
            .ok_or_else(|| "Unexpected FrontierCheckpoint JSON envelope".to_string())?;

        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(sorted_headers.len());
        let chunk_size = sorted_headers.len().div_ceil(workers);
        let parts: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let handles: Vec<_> = sorted_headers
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        let mut buf = Vec::with_capacity(chunk.len() * 320);
                        for (idx, header) in chunk.iter().enumerate() {
                            if idx > 0 {
                                buf.push(b',');
                            }
                            serde_json::to_writer(&mut buf, &header.id)
                                .map_err(|e| e.to_string())?;
                            buf.push(b':');
                            serde_json::to_writer(&mut buf, header)
                                .map_err(|e| e.to_string())?;
                        }
                        Ok::<_, String>(buf)
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Checkpoint manifest encoder thread panicked".to_string())??;
                out.push(part);
            }
            Ok::<_, String>(out)
        })?;

        let total_parts_len: usize = parts.iter().map(Vec::len).sum();
        let mut out = Vec::with_capacity(prefix.len() + total_parts_len + parts.len() + 2);
        out.extend_from_slice(prefix.as_bytes());
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 && !part.is_empty() {
                out.push(b',');
            }
            out.extend_from_slice(part);
        }
        out.extend_from_slice(b"}}");
        String::from_utf8(out).map_err(|e| e.to_string())
    }

    fn put_node_blobs_batch_locked(
        &self,
        nodes: &[&SemanticNode],
        retain_serialized: bool,
        merkle_root_hex: Option<&str>,
        prefer_compact_headers: bool,
    ) -> Result<NodeBlobBatchResult, String> {
        sweep_stale_staging_dirs(&self.root);

        let mut pending_bins: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let mut queued_bin_paths: HashSet<PathBuf> = HashSet::new();
        let mut bin_bytes_written = 0usize;

        let empty_store = !self.has_existing_node_objects()?;

        for &node in nodes {
            if let Some(ref blob_ref) = node.blob_ref {
                blob_ref.validate()?;
            } else if let Some(hash) = legacy_binary_asset_digest(node) {
                let bin_bytes = asset_bytes(node)?;
                let bin_path = self.blob_path(hash).with_extension("bin");
                if !queued_bin_paths.contains(&bin_path) && (empty_store || !bin_path.exists()) {
                    bin_bytes_written += bin_bytes.len();
                    queued_bin_paths.insert(bin_path.clone());
                    pending_bins.push((bin_path, bin_bytes));
                }
            }
        }

        if empty_store {
            let mut public_nodes = Vec::with_capacity(nodes.len());
            let mut loose_only_nodes = Vec::new();
            for &node in nodes {
                if node.is_confidential() || node.kind.is_secret() {
                    loose_only_nodes.push(node);
                } else {
                    public_nodes.push(node);
                }
            }
            if public_nodes.len() >= PACK_OBJECT_THRESHOLD {
                let use_compact = prefer_compact_headers && loose_only_nodes.is_empty();
                let header_mode = if use_compact {
                    PackHeaderMode::CompactHashes
                } else {
                    PackHeaderMode::FullHeaders
                };
                let written_pack =
                    build_and_write_object_pack(&self.packs_dir, &public_nodes, header_mode)?;
                let mut headers = written_pack.headers;
                let compact_hashes = written_pack.compact_hashes;
                let mut extra_nodes = Vec::with_capacity(loose_only_nodes.len());
                let mut pending_loose: Vec<(PathBuf, Vec<u8>)> =
                    Vec::with_capacity(loose_only_nodes.len());
                let mut loose_bytes = 0usize;
                for &node in &loose_only_nodes {
                    let json_bytes = Self::serialize_stored_node(node)?;
                    let blob_hash = hex::encode(Sha384::digest(&json_bytes));
                    let json_path = self.blob_path(&blob_hash);
                    loose_bytes += json_bytes.len();
                    pending_loose.push((json_path, json_bytes));
                    extra_nodes.push(Self::stored_node(node));
                    headers.push(NodeHeader {
                        id: node.id.clone(),
                        module: node.module.to_string(),
                        name: node.name.clone(),
                        kind: node.kind.clone(),
                        language: node.language.to_string(),
                        contract_hash: hash_contract(&node.contract),
                        blob_hash,
                    });
                }
                if !pending_bins.is_empty() || !pending_loose.is_empty() {
                    let mut batch: Vec<(&Path, &[u8])> =
                        Vec::with_capacity(pending_bins.len() + pending_loose.len());
                    for (path, bytes) in &pending_bins {
                        batch.push((path.as_path(), bytes.as_slice()));
                    }
                    for (path, bytes) in &pending_loose {
                        batch.push((path.as_path(), bytes.as_slice()));
                    }
                    write_atomic_batch(&self.objects_dir, &self.root, &batch)?;
                }
                if let Ok(mut catalog) = self.pack_catalog.write() {
                    catalog.invalidate();
                }
                let pack_ref = merkle_root_hex.map(|root| CheckpointPackRef {
                    merkle_root_hex: root.to_owned(),
                    object_packs: vec![written_pack.pack_id],
                    extra_nodes,
                });
                let new_blobs = written_pack.entry_count + loose_only_nodes.len();
                let direct_pack_layout = loose_only_nodes
                    .is_empty()
                    .then_some(written_pack.direct_layout);
                return Ok(NodeBlobBatchResult {
                    headers,
                    compact_hashes,
                    serialized_nodes: Vec::new(),
                    pack_ref,
                    direct_pack_layout,
                    new_blobs_written: new_blobs,
                    deduplicated_blobs: nodes.len().saturating_sub(new_blobs),
                    bytes_written: written_pack.bytes_written + bin_bytes_written + loose_bytes,
                });
            }
        }

        let has_packs = {
            let mut catalog = self
                .pack_catalog
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.has_any_packs(&self.packs_dir)?
        };

        let mut shard_exists: HashMap<[u8; 2], bool> = HashMap::with_capacity(256);
        let mut loose_exists_on_disk = |hash: &str, path: &Path| -> bool {
            if empty_store {
                return false;
            }
            let Some(prefix) = hash.get(..2) else {
                return path.exists();
            };
            let bytes = prefix.as_bytes();
            let key = [bytes[0], bytes[1]];
            let dir_present = *shard_exists
                .entry(key)
                .or_insert_with(|| self.objects_dir.join(prefix).is_dir());
            dir_present && path.exists()
        };

        if has_packs && nodes.len() >= PACK_OBJECT_THRESHOLD {
            let workers = std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(8)
                .min(nodes.len());
            let chunk_size = nodes.len().div_ceil(workers);
            let computed: Vec<ComputedNodeBlob> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = nodes
                        .chunks(chunk_size)
                        .enumerate()
                        .map(|(chunk_idx, slice)| {
                            let base_idx = chunk_idx * chunk_size;
                            scope.spawn(move || {
                                let mut part = Vec::with_capacity(slice.len());
                                for (local_idx, &node) in slice.iter().enumerate() {
                                    let json_bytes = Self::serialize_stored_node(node)?;
                                    let sha_bytes: [u8; 48] = Sha384::digest(&json_bytes).into();
                                    let blob_hash = hex::encode(sha_bytes);
                                    let header = NodeHeader {
                                        id: node.id.clone(),
                                        module: node.module.to_string(),
                                        name: node.name.clone(),
                                        kind: node.kind.clone(),
                                        language: node.language.to_string(),
                                        contract_hash: hash_contract(&node.contract),
                                        blob_hash,
                                    };
                                    let keep_bytes = (node.is_confidential()
                                        || node.kind.is_secret())
                                    .then_some(json_bytes);
                                    part.push((base_idx + local_idx, sha_bytes, header, keep_bytes));
                                }
                                Ok::<_, String>(part)
                            })
                        })
                        .collect();
                    let mut all = Vec::with_capacity(nodes.len());
                    for handle in handles {
                        let part = handle
                            .join()
                            .map_err(|_| "Node serialization worker panicked".to_string())??;
                        all.extend(part);
                    }
                    Ok::<_, String>(all)
                })?;

            let mut covering_packs: BTreeSet<String> = BTreeSet::new();
            let mut new_public_nodes: Vec<&SemanticNode> = Vec::new();
            let mut extra_nodes: Vec<SemanticNode> = Vec::new();
            let mut pending_loose: Vec<(PathBuf, Vec<u8>)> = Vec::new();
            let mut queued_loose: HashSet<PathBuf> = HashSet::new();
            let mut headers = Vec::with_capacity(nodes.len());
            let mut new_blobs_written = 0usize;
            let mut deduplicated_blobs = 0usize;
            let mut bytes_written = bin_bytes_written;

            {
                let catalog = self
                    .pack_catalog
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut pending: Vec<_> = computed.iter().enumerate()
                    .filter_map(|(i, (_, _, _, secret))| secret.is_none().then_some(i))
                    .collect();
                let mut packed = vec![false; computed.len()];
                catalog.visit_matches(&mut pending, |i| computed[i].1, |pack, indices| {
                    covering_packs.insert(pack.pack_id.clone());
                    for &i in indices {
                        packed[i] = true;
                    }
                    Ok(())
                })?;
                for ((idx, _, header, maybe_secret_bytes), in_pack) in computed.into_iter().zip(packed) {
                    let node = nodes[idx];
                    let is_secret = node.is_confidential() || node.kind.is_secret();
                    if in_pack {
                        deduplicated_blobs += 1;
                        headers.push(header);
                        continue;
                    }
                    let json_path = self.blob_path(&header.blob_hash);
                    if queued_loose.contains(&json_path)
                        || loose_exists_on_disk(&header.blob_hash, &json_path)
                    {
                        deduplicated_blobs += 1;
                        extra_nodes.push(Self::stored_node(node));
                    } else if is_secret {
                        let json_bytes = match maybe_secret_bytes {
                            Some(b) => b,
                            None => Self::serialize_stored_node(node)?,
                        };
                        new_blobs_written += 1;
                        bytes_written += json_bytes.len();
                        queued_loose.insert(json_path.clone());
                        pending_loose.push((json_path, json_bytes));
                        extra_nodes.push(Self::stored_node(node));
                    } else {
                        new_public_nodes.push(node);
                    }
                    headers.push(header);
                }
            }

            if new_public_nodes.len() >= PACK_OBJECT_THRESHOLD {
                let written_pack = build_and_write_object_pack(
                    &self.packs_dir,
                    &new_public_nodes,
                    PackHeaderMode::None,
                )?;
                covering_packs.insert(written_pack.pack_id);
                new_blobs_written += written_pack.entry_count;
                bytes_written += written_pack.bytes_written;
                if let Ok(mut catalog) = self.pack_catalog.write() {
                    catalog.invalidate();
                }
            } else {
                for &node in &new_public_nodes {
                    let json_bytes = Self::serialize_stored_node(node)?;
                    let blob_hash = hex::encode(Sha384::digest(&json_bytes));
                    let json_path = self.blob_path(&blob_hash);
                    if queued_loose.contains(&json_path) {
                        deduplicated_blobs += 1;
                    } else {
                        new_blobs_written += 1;
                        bytes_written += json_bytes.len();
                        queued_loose.insert(json_path.clone());
                        pending_loose.push((json_path, json_bytes));
                    }
                    extra_nodes.push(Self::stored_node(node));
                }
            }

            if !pending_bins.is_empty() || !pending_loose.is_empty() {
                let mut batch: Vec<(&Path, &[u8])> =
                    Vec::with_capacity(pending_bins.len() + pending_loose.len());
                for (path, bytes) in &pending_bins {
                    batch.push((path.as_path(), bytes.as_slice()));
                }
                for (path, bytes) in &pending_loose {
                    batch.push((path.as_path(), bytes.as_slice()));
                }
                write_atomic_batch(&self.objects_dir, &self.root, &batch)?;
            }

            let pack_ref = merkle_root_hex.map(|root| CheckpointPackRef {
                merkle_root_hex: root.to_owned(),
                object_packs: covering_packs.into_iter().collect(),
                extra_nodes,
            });
            return Ok(NodeBlobBatchResult {
                headers,
                compact_hashes: Vec::new(),
                serialized_nodes: Vec::new(),
                pack_ref,
                direct_pack_layout: None,
                new_blobs_written,
                deduplicated_blobs,
                bytes_written,
            });
        }

        let mut headers = Vec::with_capacity(nodes.len());
        let mut serialized_nodes = if retain_serialized {
            Vec::with_capacity(nodes.len())
        } else {
            Vec::new()
        };
        let mut pending_node_indices: Vec<(PathBuf, usize)> = Vec::new();
        let mut pending_json_owned: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let mut queued_paths: HashSet<PathBuf> = HashSet::with_capacity(nodes.len());
        let mut new_blobs_written = 0usize;
        let mut deduplicated_blobs = 0usize;
        let mut bytes_written = bin_bytes_written;

        let mut candidates = Vec::with_capacity(nodes.len());
        let mut pending = Vec::new();
        for (i, &node) in nodes.iter().enumerate() {
            let bytes = Self::serialize_stored_node(node)?;
            let hash: [u8; 48] = Sha384::digest(&bytes).into();
            candidates.push((node, bytes, hash));
            if has_packs && !node.is_confidential() && !node.kind.is_secret() {
                pending.push(i);
            }
        }
        let mut packed = vec![false; candidates.len()];
        if !pending.is_empty() {
            let catalog = self
                .pack_catalog
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.visit_matches(&mut pending, |i| candidates[i].2, |_, indices| {
                for &i in indices {
                    packed[i] = true;
                }
                Ok(())
            })?;
        }
        for ((node, json_bytes, hash), exists_in_pack) in candidates.into_iter().zip(packed) {
            let blob_hash = hex::encode(hash);
            let json_path = self.blob_path(&blob_hash);
            let needs_write = !exists_in_pack
                && !queued_paths.contains(&json_path)
                && !loose_exists_on_disk(&blob_hash, &json_path);

            if retain_serialized {
                let node_idx = serialized_nodes.len();
                if needs_write {
                    new_blobs_written += 1;
                    bytes_written += json_bytes.len();
                    queued_paths.insert(json_path.clone());
                    pending_node_indices.push((json_path, node_idx));
                } else {
                    deduplicated_blobs += 1;
                }
                serialized_nodes.push(json_bytes);
            } else if needs_write {
                new_blobs_written += 1;
                bytes_written += json_bytes.len();
                queued_paths.insert(json_path.clone());
                pending_json_owned.push((json_path, json_bytes));
            } else {
                deduplicated_blobs += 1;
            }

            headers.push(NodeHeader {
                id: node.id.clone(),
                module: node.module.to_string(),
                name: node.name.clone(),
                kind: node.kind.clone(),
                language: node.language.to_string(),
                contract_hash: hash_contract(&node.contract),
                blob_hash,
            });
        }

        let mut batch: Vec<(&Path, &[u8])> = Vec::with_capacity(
            pending_bins.len() + pending_node_indices.len() + pending_json_owned.len(),
        );
        for (path, bytes) in &pending_bins {
            batch.push((path.as_path(), bytes.as_slice()));
        }
        for (path, node_idx) in &pending_node_indices {
            batch.push((path.as_path(), serialized_nodes[*node_idx].as_slice()));
        }
        for (path, bytes) in &pending_json_owned {
            batch.push((path.as_path(), bytes.as_slice()));
        }
        write_atomic_batch(&self.objects_dir, &self.root, &batch)?;

        Ok(NodeBlobBatchResult {
            headers,
            compact_hashes: Vec::new(),
            serialized_nodes,
            pack_ref: None,
            direct_pack_layout: None,
            new_blobs_written,
            deduplicated_blobs,
            bytes_written,
        })
    }

    /// Demand-driven read of a single `SemanticNode` blob by its `SHA-384` content hash.
    pub fn get_node_blob(&self, hash: &str) -> Result<SemanticNode, String> {
        let hash_bytes = decode_sha384_hex(hash)?;
        let path = self.blob_path(hash);
        if path.is_file() {
            let raw = fs::read(&path)
                .map_err(|e| format!("Missing object blob {hash} at {}: {e}", path.display()))?;
            let actual: [u8; 48] = Sha384::digest(&raw).into();
            if actual != hash_bytes {
                return Err(format!("SHA-384 mismatch for object {hash}"));
            }
            let node =
                schema::decode(&raw).map_err(|e| format!("Corrupt object blob {hash}: {e}"))?;
            return self.hydrate_asset(node);
        }
        let packed_raw = {
            let mut catalog = self
                .pack_catalog
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.lookup_blob_bytes(&self.packs_dir, &hash_bytes)?
        };
        let raw = packed_raw.ok_or_else(|| {
            format!(
                "Missing object blob {hash} at {} (and not found in object packs)",
                path.display()
            )
        })?;
        let node = schema::decode(&raw).map_err(|e| format!("Corrupt object blob {hash}: {e}"))?;
        self.hydrate_asset(node)
    }

    /// Load all nodes referenced by `headers` from `.ket/objects/` (loose files + batched
    /// per-block pack reads), verifying every blob's `SHA-384` digest.
    pub(crate) fn load_nodes_for_headers(
        &self,
        headers: &BTreeMap<NodeId, NodeHeader>,
    ) -> Result<Vec<(NodeId, SemanticNode)>, String> {
        let mut results: Vec<Option<(NodeId, SemanticNode)>> = vec![None; headers.len()];
        let mut packed_requests: Vec<(usize, String, [u8; 48])> = Vec::new();

        for (slot, (id, header)) in headers.iter().enumerate() {
            let hash_bytes = decode_sha384_hex(&header.blob_hash)?;
            let loose_path = self.blob_path(&header.blob_hash);
            if loose_path.is_file() {
                let raw = fs::read(&loose_path).map_err(|e| {
                    format!(
                        "Missing object blob {} at {}: {e}",
                        header.blob_hash,
                        loose_path.display()
                    )
                })?;
                let actual: [u8; 48] = Sha384::digest(&raw).into();
                if actual != hash_bytes {
                    return Err(format!("SHA-384 mismatch for object {}", header.blob_hash));
                }
                let node = schema::decode(&raw)
                    .map_err(|e| format!("Corrupt object blob {}: {e}", header.blob_hash))?;
                results[slot] = Some((id.clone(), self.hydrate_asset(node)?));
            } else {
                packed_requests.push((slot, id.clone(), hash_bytes));
            }
        }

        if !packed_requests.is_empty() {
            let hashes: Vec<[u8; 48]> = packed_requests.iter().map(|(_, _, h)| *h).collect();
            let loaded = {
                let mut catalog = self
                    .pack_catalog
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                catalog.load_many_blobs(&self.packs_dir, &hashes)?
            };
            for (slot, id, hash_bytes) in packed_requests {
                let raw = loaded.get(&hash_bytes).ok_or_else(|| {
                    format!(
                        "Missing object blob {} for node {id}",
                        hex::encode(hash_bytes)
                    )
                })?;
                let node = schema::decode(raw).map_err(|e| {
                    format!(
                        "Corrupt packed object blob {}: {e}",
                        hex::encode(hash_bytes)
                    )
                })?;
                results[slot] = Some((id, self.hydrate_asset(node)?));
            }
        }

        Ok(results.into_iter().flatten().collect())
    }

    /// Build a [`CheckpointPackRef`] for `checkpoint` if its blobs are backed by `.kpack`
    /// archives and the checkpoint is at or above [`PACK_OBJECT_THRESHOLD`].
    pub(crate) fn build_pack_ref_for_checkpoint(
        &self,
        checkpoint: &FrontierCheckpoint,
        graph: &SemanticGraph,
    ) -> Result<Option<CheckpointPackRef>, String> {
        if checkpoint.node_headers.len() < PACK_OBJECT_THRESHOLD {
            return Ok(None);
        }
        let mut catalog = self
            .pack_catalog
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !catalog.has_any_packs(&self.packs_dir)? {
            return Ok(None);
        }
        let mut packs = BTreeSet::new();
        let entries = checkpoint.node_headers.iter()
            .map(|(id, header)| Ok((id, decode_sha384_hex(&header.blob_hash)?)))
            .collect::<Result<Vec<_>, String>>()?;
        let mut pending: Vec<_> = (0..entries.len()).collect();
        catalog.visit_matches(&mut pending, |i| entries[i].1, |pack, _| {
            packs.insert(pack.pack_id.clone());
            Ok(())
        })?;
        let mut extra_nodes = Vec::with_capacity(pending.len());
        for i in pending {
            let Some(node) = graph.get_node(entries[i].0) else {
                return Ok(None);
            };
            extra_nodes.push(Self::stored_node(node));
        }
        if packs.is_empty() {
            return Ok(None);
        }
        Ok(Some(CheckpointPackRef {
            merkle_root_hex: checkpoint.merkle_root_hex.clone(),
            object_packs: packs.into_iter().collect(),
            extra_nodes,
        }))
    }

    pub(crate) fn try_read_pack_ref_nodes(
        &self,
        pack_ref: &CheckpointPackRef,
        expected_headers: Option<&BTreeMap<NodeId, NodeHeader>>,
    ) -> Option<Vec<Arc<SemanticNode>>> {
        for pack_id in &pack_ref.object_packs {
            if !is_valid_sha384_hex(pack_id) {
                return None;
            }
            let path = self.pack_path(pack_id);
            if !path.is_file() {
                return None;
            }
        }
        if pack_ref.object_packs.len() == 1 && pack_ref.extra_nodes.is_empty() {
            let pack_id = &pack_ref.object_packs[0];
            let path = self.pack_path(pack_id);
            let Ok(nodes) = read_all_nodes_from_pack_parallel(&path, pack_id) else {
                return None;
            };
            if let Some(headers) = expected_headers {
                if nodes.len() == headers.len() {
                    return Some(nodes);
                }
                let wanted: HashSet<&str> = headers.keys().map(String::as_str).collect();
                let filtered: Vec<Arc<SemanticNode>> = nodes
                    .into_iter()
                    .filter(|n| wanted.contains(n.id.as_str()))
                    .collect();
                return (filtered.len() == headers.len()).then_some(filtered);
            }
            return Some(nodes);
        }

        let mut merged: HashMap<NodeId, Arc<SemanticNode>> = HashMap::new();
        for pack_id in &pack_ref.object_packs {
            let path = self.pack_path(pack_id);
            let Ok(nodes) = read_all_nodes_from_pack_parallel(&path, pack_id) else {
                return None;
            };
            for node in nodes {
                merged.insert(node.id.clone(), node);
            }
        }
        for node in &pack_ref.extra_nodes {
            merged.insert(node.id.clone(), Arc::new(node.clone()));
        }
        if let Some(headers) = expected_headers {
            let mut selected = Vec::with_capacity(headers.len());
            for id in headers.keys() {
                let node = merged.remove(id)?;
                selected.push(node);
            }
            return Some(selected);
        }
        Some(merged.into_values().collect())
    }

    fn try_read_stored_pack(
        &self,
        pack_name: &str,
    ) -> Result<Option<StoredCheckpointPack>, String> {
        validate_checkpoint_label(pack_name)?;
        let path = self.checkpoints_dir.join(format!("{pack_name}.pack"));
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        read_stored_pack_streaming(&path)
    }

    fn hydrate_asset_arc(&self, mut node: Arc<SemanticNode>) -> Result<Arc<SemanticNode>, String> {
        if let Some(ref blob_ref) = node.blob_ref {
            blob_ref.validate()?;
            return Ok(node);
        }
        if let Some(hash) = legacy_binary_asset_digest(&node) {
            if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Invalid binary digest for {}", node.name));
            }
            let path = self.blob_path(hash).with_extension("bin");
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if hex::encode(Sha384::digest(&bytes)) != hash {
                return Err(format!("Corrupt binary asset {}", node.name));
            }
            Arc::make_mut(&mut node).body = encode_legacy_binary_asset_body(&bytes);
        }
        Ok(node)
    }

    fn try_read_pack(
        &self,
        pack_name: &str,
        expected_merkle_root: &str,
        expected_headers: Option<&BTreeMap<NodeId, NodeHeader>>,
    ) -> Result<Option<Vec<Arc<SemanticNode>>>, String> {
        match self.try_read_stored_pack(pack_name)? {
            Some(StoredCheckpointPack::Full(pack)) => {
                Ok((pack.merkle_root_hex == expected_merkle_root).then_some(pack.nodes))
            }
            Some(StoredCheckpointPack::PackRef(pack_ref)) => {
                if pack_ref.merkle_root_hex != expected_merkle_root {
                    return Ok(None);
                }
                Ok(self.try_read_pack_ref_nodes(&pack_ref, expected_headers))
            }
            _ => Ok(None),
        }
    }

    fn try_read_delta_chain(
        &self,
        base_label: &str,
        delta_packs: &[String],
        frontier_id: &str,
        expected_merkle_root: &str,
    ) -> Result<Option<Vec<Arc<SemanticNode>>>, String> {
        let base_stored = self.try_read_stored_pack(base_label)?;
        let mut loaded_deltas = Vec::with_capacity(delta_packs.len());
        for (idx, label) in delta_packs.iter().enumerate() {
            let mut stored = self.try_read_stored_pack(label)?;
            if stored.is_none() && idx + 1 == delta_packs.len() && label == frontier_id {
                stored = self.try_read_stored_pack("latest")?;
            }
            loaded_deltas.push(stored);
        }
        let (base_root, base_nodes) = match base_stored {
            Some(StoredCheckpointPack::Full(base_pack)) => {
                (base_pack.merkle_root_hex, base_pack.nodes)
            }
            Some(StoredCheckpointPack::PackRef(pack_ref)) => {
                let base_headers = self
                    .load_raw_checkpoint(base_label)?
                    .map(|cp| cp.node_headers);
                let Some(nodes) =
                    self.try_read_pack_ref_nodes(&pack_ref, base_headers.as_ref())
                else {
                    return Ok(None);
                };
                (pack_ref.merkle_root_hex, nodes)
            }
            _ => return Ok(None),
        };
        let mut cur_root = base_root;
        let mut delta_map: HashMap<NodeId, Option<Arc<SemanticNode>>> = HashMap::new();
        for stored in loaded_deltas {
            let Some(StoredCheckpointPack::Delta(delta)) = stored else {
                return Ok(None);
            };
            if delta.base_merkle_root_hex != cur_root {
                return Ok(None);
            }
            cur_root = delta.merkle_root_hex;
            for id in delta.removed {
                delta_map.insert(id, None);
            }
            for node in delta.upserted {
                delta_map.insert(node.id.clone(), Some(Arc::new(node)));
            }
        }
        if cur_root != expected_merkle_root {
            return Ok(None);
        }
        let mut merged = Vec::with_capacity(base_nodes.len() + delta_map.len());
        for node in base_nodes {
            match delta_map.remove(&node.id) {
                Some(Some(updated)) => merged.push(updated),
                Some(None) => {}
                None => merged.push(node),
            }
        }
        for (_, entry) in delta_map {
            if let Some(added) = entry {
                merged.push(added);
            }
        }
        Ok(Some(merged))
    }

    /// Write a full Frontier checkpoint, deduplicating unchanged blobs and writing a
    /// single-file sequential pack for `O(1)`-file-open cold hydration.
    pub fn write_checkpoint(
        &self,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
    ) -> Result<CheckpointWriteStats, String> {
        let _lock = WorkspaceLock::acquire(&self.root)?;
        self.write_checkpoint_locked(
            None,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            None,
            None,
        )
    }

    /// Write an `O(k log N)` incremental delta-packed Frontier checkpoint relative to
    /// `(prev_graph, prev_checkpoint_label, prev_checkpoint)`, automatically compacting
    /// into a fresh full base pack when the delta chain length or cumulative changed
    /// nodes exceeds bounded thresholds.
    #[allow(clippy::too_many_arguments)]
    pub fn write_incremental_checkpoint(
        &self,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        prev_graph: &SemanticGraph,
        prev_checkpoint_label: &str,
        prev_checkpoint: &FrontierCheckpoint,
        graph: &SemanticGraph,
    ) -> Result<(CheckpointWriteStats, FrontierCheckpoint), String> {
        let _lock = WorkspaceLock::acquire(&self.root)?;
        self.write_checkpoint_delta_locked(
            None,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            None,
            None,
            Some((prev_graph, prev_checkpoint_label, prev_checkpoint)),
            DEFAULT_MAX_DELTA_CHAIN_LEN,
            true,
        )
    }

    /// Write an incremental delta-packed Frontier checkpoint with an explicit compaction
    /// chain limit (useful for testing automatic compaction).
    #[allow(clippy::too_many_arguments)]
    pub fn write_incremental_checkpoint_with_limit(
        &self,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        prev_graph: &SemanticGraph,
        prev_checkpoint_label: &str,
        prev_checkpoint: &FrontierCheckpoint,
        graph: &SemanticGraph,
        max_delta_chain_len: usize,
    ) -> Result<(CheckpointWriteStats, FrontierCheckpoint), String> {
        let _lock = WorkspaceLock::acquire(&self.root)?;
        self.write_checkpoint_delta_locked(
            None,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            None,
            None,
            Some((prev_graph, prev_checkpoint_label, prev_checkpoint)),
            max_delta_chain_len,
            true,
        )
    }

    /// Write a named checkpoint manifest (e.g., `genesis`) plus its sequential packfile without
    /// overwriting `latest.json`.
    pub fn write_named_checkpoint(
        &self,
        name: &str,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
    ) -> Result<CheckpointWriteStats, String> {
        let _lock = WorkspaceLock::acquire(&self.root)?;
        self.write_checkpoint_locked(
            Some(name),
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            None,
            None,
        )
    }

    /// Publish manifests last so a crash leaves either the old blob references
    /// or a full new set of matching blobs and packs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_checkpoint_locked(
        &self,
        name: Option<&str>,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
        history_hash: Option<String>,
        prefix_cache: Option<&CheckpointPrefixCache>,
    ) -> Result<CheckpointWriteStats, String> {
        let (stats, _) = self.write_checkpoint_delta_locked(
            name,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            history_hash,
            prefix_cache,
            None,
            DEFAULT_MAX_DELTA_CHAIN_LEN,
            false,
        )?;
        Ok(stats)
    }

    /// Stage all genesis checkpoint blobs, pack, and `.kgraph` artifacts without yet
    /// publishing `.ket/checkpoints/genesis.json`, allowing callers to finish companion
    /// indexes before the single atomic commit point [`Self::commit_genesis_manifest_locked`].
    pub(crate) fn stage_genesis_checkpoint_locked(
        &self,
        graph: &SemanticGraph,
        return_backed_graph: bool,
        strict_kgraph: bool,
    ) -> Result<StagedGenesisCheckpoint, String> {
        let out = self.write_checkpoint_delta_locked_inner(
            Some("genesis"),
            "F0",
            0,
            0,
            graph,
            None,
            None,
            None,
            DEFAULT_MAX_DELTA_CHAIN_LEN,
            false,
            return_backed_graph,
            true,
            strict_kgraph,
        )?;
        Ok(StagedGenesisCheckpoint {
            checkpoint: out.checkpoint,
            encoded_manifest: out
                .deferred_manifest
                .ok_or_else(|| "Staged genesis checkpoint missing manifest bytes".to_string())?,
            backed_graph: out.backed_graph,
        })
    }

    /// Stream public nodes from a staged-body spool directly into `.ket/objects/packs/<sha384>.kpack`
    /// and publish `genesis.pack` while deferring atomic `genesis.json` publication until all
    /// companion indexes (`.kgraph`, search, witness) are durably written.
    pub(crate) fn stage_genesis_from_spool_locked(
        &self,
        spool: &mut ket_lang::StagedNodeSpool,
        links: &ket_lang::StagedCrossFileLinks,
        max_workers: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<StreamedGenesisPackStage, String> {
        let t_pack = std::time::Instant::now();
        let streamed = crate::object_pack::build_and_write_object_pack_streaming_from_spool(
            &self.packs_dir,
            spool,
            links,
            max_workers,
            cancel,
        )?;
        ket_core::startup_profile_span(
            "checkpoint.stream_kpack_from_spool",
            t_pack,
            &format!(
                "nodes={} pack_bytes={}",
                streamed.node_count, streamed.bytes_written
            ),
        );

        let pack_id = streamed.pack_id;
        let pack_path = self.packs_dir.join(format!("{pack_id}.kpack"));
        let merkle_root_hex = streamed.merkle_root_hex;
        let checkpoint_shell = FrontierCheckpoint {
            frontier_id: "F0".to_string(),
            frontier_index: 0,
            merkle_root_hex: merkle_root_hex.clone(),
            log_entry_count: 0,
            node_headers: BTreeMap::new(),
            history_hash: None,
            prefix_cache_sha512: None,
            base_checkpoint: None,
            delta_packs: Vec::new(),
            removed_node_ids: Vec::new(),
        };

        let mut compact_headers = streamed.compact_headers;
        compact_headers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let encoded_manifest: Vec<u8> = if let Some(compact) =
            crate::checkpoint_codec::encode_compact_checkpoint_from_owned(
                &checkpoint_shell,
                &compact_headers,
            )? {
            compact
        } else {
            let fallback_headers: Vec<NodeHeader> = compact_headers
                .iter()
                .map(|item| NodeHeader {
                    id: item.id.clone(),
                    module: item.module.to_string(),
                    name: item.name.clone(),
                    kind: item.kind.clone(),
                    language: item.language.to_string(),
                    contract_hash: hex::encode(item.contract_sha384),
                    blob_hash: hex::encode(item.blob_sha384),
                })
                .collect();
            Self::encode_checkpoint_manifest_parallel(&checkpoint_shell, &fallback_headers)?
                .into_bytes()
        };

        let mut doc_order: Vec<(ket_core::SharedStr, String, String)> = compact_headers
            .into_iter()
            .map(|h| (h.module, h.name, h.id))
            .collect();
        doc_order.sort_unstable_by(|a, b| {
            (a.0.as_str(), a.1.as_str(), a.2.as_str()).cmp(&(
                b.0.as_str(),
                b.1.as_str(),
                b.2.as_str(),
            ))
        });

        let pack_ref = CheckpointPackRef {
            merkle_root_hex: merkle_root_hex.clone(),
            object_packs: vec![pack_id.clone()],
            extra_nodes: Vec::new(),
        };
        let pack_encoded = schema::encode(&pack_ref)?;
        let _ = self.publish_checkpoint_pack_only("genesis", &pack_encoded)?;

        Ok(StreamedGenesisPackStage {
            checkpoint: checkpoint_shell,
            encoded_manifest,
            pack_id,
            pack_path,
            merkle_root_hex,
            doc_order,
        })
    }

    /// Atomically publish `.ket/checkpoints/genesis.json` after all companion genesis
    /// artifacts (`.kpack`, `.kgraph`, `genesis.pack`, witness index, search index) are durable.
    pub(crate) fn commit_genesis_manifest_locked(
        &self,
        staged: &StagedGenesisCheckpoint,
    ) -> Result<(), String> {
        let manifest = self.checkpoints_dir.join("genesis.json");
        if manifest.try_exists().map_err(|e| e.to_string())? {
            let raw = fs::read(&manifest).map_err(|e| e.to_string())?;
            if is_compact_checkpoint_bytes(&raw) {
                check_compact_checkpoint_schema(&manifest, &raw)?;
            } else {
                schema::current(&raw).map_err(|e| format!("{}: {e}", manifest.display()))?;
            }
        }
        write_atomic(&manifest, &staged.encoded_manifest)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_checkpoint_delta_locked(
        &self,
        name: Option<&str>,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
        history_hash: Option<String>,
        prefix_cache: Option<&CheckpointPrefixCache>,
        prev: Option<(&SemanticGraph, &str, &FrontierCheckpoint)>,
        max_delta_chain_len: usize,
        retain_full_headers: bool,
    ) -> Result<(CheckpointWriteStats, FrontierCheckpoint), String> {
        let out = self.write_checkpoint_delta_locked_inner(
            name,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            history_hash,
            prefix_cache,
            prev,
            max_delta_chain_len,
            retain_full_headers,
            false,
            false,
            false,
        )?;
        Ok((out.stats, out.checkpoint))
    }

    #[allow(clippy::too_many_arguments)]
    fn write_checkpoint_delta_locked_inner(
        &self,
        name: Option<&str>,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
        history_hash: Option<String>,
        prefix_cache: Option<&CheckpointPrefixCache>,
        prev: Option<(&SemanticGraph, &str, &FrontierCheckpoint)>,
        max_delta_chain_len: usize,
        retain_full_headers: bool,
        return_backed_graph: bool,
        defer_manifest_publish: bool,
        strict_kgraph: bool,
    ) -> Result<CheckpointDeltaWriteOutput, String> {
        let merkle_root_hex = graph.merkle_root_hex();
        let prefix_encoded = if name.is_none() {
            prefix_cache.map(schema::encode).transpose()?
        } else {
            None
        };
        let prefix_cache_sha512 = prefix_encoded
            .as_ref()
            .map(|encoded| hex::encode(Sha512::digest(encoded.as_bytes())));

        if name.is_none() && max_delta_chain_len > 0 {
            if let Some((prev_graph, prev_label, prev_cp)) = prev {
                let (base_label, prev_deltas) = if let Some(base) = &prev_cp.base_checkpoint {
                    (base.clone(), prev_cp.delta_packs.clone())
                } else {
                    (prev_label.to_string(), Vec::new())
                };
                let base_manifest_ok =
                    self.checkpoints_dir.join(format!("{base_label}.json")).is_file();
                let base_pack_ok =
                    self.checkpoints_dir.join(format!("{base_label}.pack")).is_file();
                let label_fresh = base_label != frontier_id
                    && !prev_deltas.iter().any(|d| d == frontier_id)
                    && validate_checkpoint_label(&base_label).is_ok()
                    && validate_checkpoint_label(frontier_id).is_ok();
                let prev_matches = prev_graph.merkle_root_hex() == prev_cp.merkle_root_hex;
                let chain_within_limit = prev_deltas.len() < max_delta_chain_len;

                if base_manifest_ok
                    && base_pack_ok
                    && label_fresh
                    && prev_matches
                    && chain_within_limit
                {
                    let changed_ids = prev_graph.diff_node_ids(graph);
                    let mut delta_headers = if prev_cp.base_checkpoint.is_some() {
                        prev_cp.node_headers.clone()
                    } else {
                        BTreeMap::new()
                    };
                    let mut delta_removed: BTreeSet<NodeId> =
                        if prev_cp.base_checkpoint.is_some() {
                            prev_cp.removed_node_ids.iter().cloned().collect()
                        } else {
                            BTreeSet::new()
                        };
                    let est_cumulative =
                        delta_headers.len() + delta_removed.len() + changed_ids.len();
                    if est_cumulative * 4 < graph.nodes.len() {
                        let mut upserted_refs = Vec::with_capacity(changed_ids.len());
                        let mut upserted = Vec::with_capacity(changed_ids.len());
                        let mut removed = Vec::new();
                        for id in &changed_ids {
                            if let Some(node) = graph.get_node(id) {
                                upserted_refs.push(node);
                                upserted.push(Self::stored_node(node));
                            } else {
                                delta_headers.remove(id);
                                delta_removed.insert(id.clone());
                                removed.push(id.clone());
                            }
                        }
                        let batch =
                            self.put_node_blobs_batch_locked(&upserted_refs, false, None, false)?;
                        let new_blobs_written = batch.new_blobs_written;
                        let mut bytes_written = batch.bytes_written;
                        for header in batch.headers {
                            delta_removed.remove(&header.id);
                            delta_headers.insert(header.id.clone(), header);
                        }

                        let mut delta_packs = prev_deltas;
                        delta_packs.push(frontier_id.to_string());
                        let delta_chain_len = delta_packs.len();
                        let delta_pack = CheckpointDeltaPack {
                            base_merkle_root_hex: prev_graph.merkle_root_hex(),
                            merkle_root_hex: merkle_root_hex.clone(),
                            upserted,
                            removed,
                        };
                        let pack_encoded = schema::encode(&delta_pack)?;
                        let checkpoint = FrontierCheckpoint {
                            frontier_id: frontier_id.to_string(),
                            frontier_index,
                            merkle_root_hex: merkle_root_hex.clone(),
                            log_entry_count,
                            history_hash,
                            prefix_cache_sha512,
                            base_checkpoint: Some(base_label),
                            delta_packs,
                            removed_node_ids: delta_removed.into_iter().collect(),
                            node_headers: delta_headers,
                        };
                        let encoded = schema::encode(&checkpoint)?;
                        bytes_written += self.publish_checkpoint_files(
                            None,
                            frontier_id,
                            encoded.as_bytes(),
                            &pack_encoded,
                            prefix_encoded.as_deref(),
                        )?;
                        let stats = CheckpointWriteStats {
                            total_nodes: graph.nodes.len(),
                            new_blobs_written,
                            deduplicated_blobs: graph
                                .nodes
                                .len()
                                .saturating_sub(new_blobs_written),
                            merkle_root_hex,
                            is_delta: true,
                            delta_chain_len,
                            bytes_written,
                        };
                        return Ok(CheckpointDeltaWriteOutput {
                            stats,
                            checkpoint,
                            backed_graph: None,
                            deferred_manifest: None,
                        });
                    }
                }
            }
        }

        let should_prebuild_kgraph = !self.read_only
            && (return_backed_graph || defer_manifest_publish)
            && graph.nodes.len() >= PACK_OBJECT_THRESHOLD
            && !graph.has_restricted_nodes()
            && !graph.has_secret_nodes();

        let all_nodes: Vec<&SemanticNode> = graph.nodes.values().collect();
        let prefer_compact_headers = !retain_full_headers && all_nodes.len() >= PACK_OBJECT_THRESHOLD;
        let (batch_res, prepared_kgraph) = if should_prebuild_kgraph {
            std::thread::scope(|scope| {
                let merkle_ref = merkle_root_hex.as_str();
                let prep_handle = scope.spawn(move || {
                    crate::graph_store::PreparedDirectGraphIndex::build_from_graph(
                        graph, merkle_ref,
                    )
                });
                let t_blobs = std::time::Instant::now();
                let batch = self.put_node_blobs_batch_locked(
                    &all_nodes,
                    true,
                    Some(&merkle_root_hex),
                    prefer_compact_headers,
                );
                ket_core::startup_profile_span(
                    "checkpoint.put_node_blobs",
                    t_blobs,
                    &format!("nodes={}", all_nodes.len()),
                );
                let prepared_direct = prep_handle.join().ok().and_then(Result::ok);
                (batch, prepared_direct)
            })
        } else {
            let t_blobs = std::time::Instant::now();
            let batch = self.put_node_blobs_batch_locked(
                &all_nodes,
                true,
                Some(&merkle_root_hex),
                prefer_compact_headers,
            );
            ket_core::startup_profile_span(
                "checkpoint.put_node_blobs",
                t_blobs,
                &format!("nodes={}", all_nodes.len()),
            );
            (batch, None)
        };
        let mut batch = batch_res?;
        let new_blobs_written = batch.new_blobs_written;
        let deduplicated_blobs = batch.deduplicated_blobs;
        let mut bytes_written = batch.bytes_written;
        let t_manifest = std::time::Instant::now();

        let checkpoint_shell = FrontierCheckpoint {
            frontier_id: frontier_id.to_string(),
            frontier_index,
            merkle_root_hex: merkle_root_hex.clone(),
            log_entry_count,
            node_headers: BTreeMap::new(),
            history_hash,
            prefix_cache_sha512,
            base_checkpoint: None,
            delta_packs: Vec::new(),
            removed_node_ids: Vec::new(),
        };
        let encoded_bytes: Vec<u8> = if batch.compact_hashes.is_empty() {
            batch.headers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
            if batch.headers.len() >= PACK_OBJECT_THRESHOLD {
                if let Some(compact) = encode_compact_checkpoint(&checkpoint_shell, &batch.headers)?
                {
                    compact
                } else {
                    Self::encode_checkpoint_manifest_parallel(&checkpoint_shell, &batch.headers)?
                        .into_bytes()
                }
            } else {
                let mut full_cp = checkpoint_shell.clone();
                for header in &batch.headers {
                    full_cp.node_headers.insert(header.id.clone(), header.clone());
                }
                schema::encode(&full_cp)?.into_bytes()
            }
        } else {
            let mut sorted_inputs: Vec<CompactHeaderInput<'_>> = batch
                .compact_hashes
                .iter()
                .map(|entry| CompactHeaderInput {
                    node: all_nodes[entry.node_idx],
                    contract_sha384: entry.contract_sha384,
                    blob_sha384: entry.blob_sha384,
                })
                .collect();
            sorted_inputs.sort_unstable_by(|a, b| a.node.id.as_str().cmp(b.node.id.as_str()));
            if let Some(compact) =
                encode_compact_checkpoint_from_nodes(&checkpoint_shell, &sorted_inputs)?
            {
                drop(sorted_inputs);
                drop(batch.compact_hashes);
                compact
            } else {
                let fallback_headers: Vec<NodeHeader> = sorted_inputs
                    .iter()
                    .map(|item| NodeHeader {
                        id: item.node.id.clone(),
                        module: item.node.module.to_string(),
                        name: item.node.name.clone(),
                        kind: item.node.kind.clone(),
                        language: item.node.language.to_string(),
                        contract_hash: hex::encode(item.contract_sha384),
                        blob_hash: hex::encode(item.blob_sha384),
                    })
                    .collect();
                Self::encode_checkpoint_manifest_parallel(&checkpoint_shell, &fallback_headers)?
                    .into_bytes()
            }
        };
        drop(all_nodes);
        let node_headers = if retain_full_headers {
            let mut map = BTreeMap::new();
            for header in batch.headers {
                map.insert(header.id.clone(), header);
            }
            map
        } else {
            drop(batch.headers);
            BTreeMap::new()
        };
        let checkpoint = FrontierCheckpoint {
            node_headers,
            ..checkpoint_shell
        };
        let pack = if let Some(ref pack_ref) = batch.pack_ref {
            schema::encode(pack_ref)?
        } else {
            Self::encode_checkpoint_pack_from_blobs(&merkle_root_hex, &batch.serialized_nodes)?
        };
        ket_core::startup_profile_span(
            "checkpoint.encode_manifest",
            t_manifest,
            &format!("bytes={}", encoded_bytes.len()),
        );
        let t_pub = std::time::Instant::now();
        let deferred_manifest = if defer_manifest_publish {
            bytes_written += self.publish_checkpoint_pack_only(name.unwrap_or(frontier_id), &pack)?;
            Some(encoded_bytes)
        } else {
            bytes_written += self.publish_checkpoint_files(
                name,
                frontier_id,
                &encoded_bytes,
                &pack,
                prefix_encoded.as_deref(),
            )?;
            None
        };
        ket_core::startup_profile_span("checkpoint.publish_files", t_pub, "");

        let mut backed_graph = None;
        if !self.read_only {
            if let Some(ref pack_ref) = batch.pack_ref {
                if pack_ref.object_packs.len() == 1 && pack_ref.extra_nodes.is_empty() {
                    let t_kgraph = std::time::Instant::now();
                    let pack_id = &pack_ref.object_packs[0];
                    let kpack_path = self.packs_dir.join(format!("{pack_id}.kpack"));
                    let built = match (batch.direct_pack_layout, prepared_kgraph) {
                        (Some(direct_layout), Some(prepared)) => {
                            crate::graph_store::finish_and_open_file_backed_graph(
                                &self.store_root,
                                &kpack_path,
                                pack_id,
                                &merkle_root_hex,
                                prepared,
                                direct_layout,
                                graph,
                            )
                        }
                        (Some(direct_layout), None) => {
                            crate::graph_store::build_and_open_file_backed_graph_from_memory(
                                &self.store_root,
                                &kpack_path,
                                pack_id,
                                &merkle_root_hex,
                                direct_layout,
                                graph,
                            )
                        }
                        (None, _) => crate::graph_store::open_or_build_file_backed_graph(
                            &self.store_root,
                            &kpack_path,
                            pack_id,
                            &merkle_root_hex,
                        ),
                    };
                    if strict_kgraph {
                        let fb = built?;
                        if return_backed_graph {
                            backed_graph = Some(fb);
                        }
                    } else if return_backed_graph {
                        if let Ok(fb) = built {
                            backed_graph = Some(fb);
                        }
                    }
                    ket_core::startup_profile_span("checkpoint.build_kgraph", t_kgraph, "");
                }
            }
        }

        Ok(CheckpointDeltaWriteOutput {
            stats: CheckpointWriteStats {
                total_nodes: graph.nodes.len(),
                new_blobs_written,
                deduplicated_blobs,
                merkle_root_hex,
                is_delta: false,
                delta_chain_len: 0,
                bytes_written,
            },
            checkpoint,
            backed_graph,
            deferred_manifest,
        })
    }

    /// Write a single cumulative delta checkpoint relative to `(base_graph, base_label)` so
    /// repeated edits stay `O(net_changed_nodes)` instead of chaining `F1..Fn` delta packs
    /// and re-materializing full base manifests every 32 edits.
    ///
    /// Superseded unpinned intermediate checkpoint files are removed only after `latest.json`
    /// has been durably published so crash recovery never observes a dangling reference.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_checkpoint_cumulative_delta_locked(
        &self,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
        history_hash: Option<String>,
        prefix_cache: Option<&CheckpointPrefixCache>,
        base: Option<(&SemanticGraph, &str)>,
        prev_checkpoint: Option<(&str, &FrontierCheckpoint)>,
        pinned_labels: &BTreeSet<String>,
    ) -> Result<(CheckpointWriteStats, FrontierCheckpoint), String> {
        let merkle_root_hex = graph.merkle_root_hex();
        let prefix_encoded = prefix_cache.map(schema::encode).transpose()?;
        let prefix_cache_sha512 = prefix_encoded
            .as_ref()
            .map(|encoded| hex::encode(Sha512::digest(encoded.as_bytes())));

        let mut pruned_candidates: BTreeSet<String> = BTreeSet::new();
        if let Some((prev_label, prev_cp)) = prev_checkpoint {
            pruned_candidates.insert(prev_label.to_string());
            for delta in &prev_cp.delta_packs {
                pruned_candidates.insert(delta.clone());
            }
            if let Some(ref prev_base) = prev_cp.base_checkpoint {
                if base.is_none_or(|(_, b)| b != prev_base) {
                    pruned_candidates.insert(prev_base.clone());
                }
            }
        }

        if let Some((base_graph, base_label)) = base {
            let base_manifest_ok = self
                .checkpoints_dir
                .join(format!("{base_label}.json"))
                .is_file();
            let base_pack_ok = self
                .checkpoints_dir
                .join(format!("{base_label}.pack"))
                .is_file();
            let label_fresh = base_label != frontier_id
                && validate_checkpoint_label(base_label).is_ok()
                && validate_checkpoint_label(frontier_id).is_ok();
            if base_manifest_ok && base_pack_ok && label_fresh {
                let changed_ids = base_graph.diff_node_ids(graph);
                if changed_ids.len() * 4 < graph.nodes.len() {
                    let mut upserted_refs = Vec::with_capacity(changed_ids.len());
                    let mut upserted = Vec::with_capacity(changed_ids.len());
                    let mut removed = Vec::new();
                    let mut delta_headers = BTreeMap::new();
                    for id in &changed_ids {
                        if let Some(node) = graph.get_node(id) {
                            upserted_refs.push(node);
                            upserted.push(Self::stored_node(node));
                        } else {
                            removed.push(id.clone());
                        }
                    }
                    let batch =
                        self.put_node_blobs_batch_locked(&upserted_refs, false, None, false)?;
                    let new_blobs_written = batch.new_blobs_written;
                    let mut bytes_written = batch.bytes_written;
                    for header in batch.headers {
                        delta_headers.insert(header.id.clone(), header);
                    }
                    let delta_pack = CheckpointDeltaPack {
                        base_merkle_root_hex: base_graph.merkle_root_hex(),
                        merkle_root_hex: merkle_root_hex.clone(),
                        upserted,
                        removed: removed.clone(),
                    };
                    let pack_encoded = schema::encode(&delta_pack)?;
                    let checkpoint = FrontierCheckpoint {
                        frontier_id: frontier_id.to_string(),
                        frontier_index,
                        merkle_root_hex: merkle_root_hex.clone(),
                        log_entry_count,
                        history_hash,
                        prefix_cache_sha512,
                        base_checkpoint: Some(base_label.to_string()),
                        delta_packs: vec![frontier_id.to_string()],
                        removed_node_ids: removed,
                        node_headers: delta_headers,
                    };
                    let encoded = schema::encode(&checkpoint)?;
                    bytes_written += self.publish_checkpoint_files(
                        None,
                        frontier_id,
                        encoded.as_bytes(),
                        &pack_encoded,
                        prefix_encoded.as_deref(),
                    )?;
                    self.prune_superseded_checkpoints(
                        &pruned_candidates,
                        frontier_id,
                        Some(base_label),
                        pinned_labels,
                    );
                    let stats = CheckpointWriteStats {
                        total_nodes: graph.nodes.len(),
                        new_blobs_written,
                        deduplicated_blobs: graph
                            .nodes
                            .len()
                            .saturating_sub(new_blobs_written),
                        merkle_root_hex,
                        is_delta: true,
                        delta_chain_len: 1,
                        bytes_written,
                    };
                    return Ok((stats, checkpoint));
                }
            }
        }

        let (stats, checkpoint) = self.write_checkpoint_delta_locked(
            None,
            frontier_id,
            frontier_index,
            log_entry_count,
            graph,
            history_hash,
            prefix_cache,
            None,
            0,
            false,
        )?;
        self.prune_superseded_checkpoints(&pruned_candidates, frontier_id, None, pinned_labels);
        Ok((stats, checkpoint))
    }

    fn prune_superseded_checkpoints(
        &self,
        candidates: &BTreeSet<String>,
        active_frontier: &str,
        active_base: Option<&str>,
        pinned_labels: &BTreeSet<String>,
    ) {
        for label in candidates {
            if label == "genesis"
                || label == "latest"
                || label == active_frontier
                || active_base == Some(label.as_str())
                || pinned_labels.contains(label)
                || validate_checkpoint_label(label).is_err()
            {
                continue;
            }
            let manifest = self.checkpoints_dir.join(format!("{label}.json"));
            let pack = self.checkpoints_dir.join(format!("{label}.pack"));
            let _ = fs::remove_file(&manifest);
            let _ = fs::remove_file(&pack);
        }
    }

    fn publish_checkpoint_pack_only(
        &self,
        label: &str,
        encoded_pack: &str,
    ) -> Result<usize, String> {
        let archive = self.checkpoints_dir.join(format!("{label}.pack"));
        if archive.try_exists().map_err(|e| e.to_string())? {
            let raw = fs::read(&archive).map_err(|e| e.to_string())?;
            schema::current(&raw).map_err(|e| format!("{}: {e}", archive.display()))?;
        }
        write_atomic(&archive, encoded_pack.as_bytes())?;
        Ok(encoded_pack.len())
    }

    fn publish_checkpoint_files(
        &self,
        name: Option<&str>,
        frontier_id: &str,
        encoded_manifest: &[u8],
        encoded_pack: &str,
        prefix_encoded: Option<&str>,
    ) -> Result<usize, String> {
        let mut bytes_written = 0usize;
        let publish = |label: &str| -> Result<usize, String> {
            let manifest = self.checkpoints_dir.join(format!("{label}.json"));
            let archive = self.checkpoints_dir.join(format!("{label}.pack"));
            if manifest.try_exists().map_err(|e| e.to_string())? {
                let raw = fs::read(&manifest).map_err(|e| e.to_string())?;
                if is_compact_checkpoint_bytes(&raw) {
                    check_compact_checkpoint_schema(&manifest, &raw)?;
                } else {
                    schema::current(&raw).map_err(|e| format!("{}: {e}", manifest.display()))?;
                }
            }
            if archive.try_exists().map_err(|e| e.to_string())? {
                let raw = fs::read(&archive).map_err(|e| e.to_string())?;
                schema::current(&raw).map_err(|e| format!("{}: {e}", archive.display()))?;
            }
            write_atomic(&archive, encoded_pack.as_bytes())?;
            write_atomic(&manifest, encoded_manifest)?;
            Ok(encoded_pack.len() + encoded_manifest.len())
        };
        bytes_written += publish(name.unwrap_or(frontier_id))?;
        if name.is_none() {
            let prefix_path = self.checkpoints_dir.join("latest.prefix");
            if prefix_path.try_exists().map_err(|e| e.to_string())? {
                let raw = fs::read(&prefix_path).map_err(|e| e.to_string())?;
                schema::current(&raw).map_err(|e| format!("{}: {e}", prefix_path.display()))?;
            }
            if let Some(encoded_prefix) = prefix_encoded {
                write_atomic(&prefix_path, encoded_prefix.as_bytes())?;
                bytes_written += encoded_prefix.len();
            } else if prefix_path.try_exists().map_err(|e| e.to_string())? {
                fs::remove_file(&prefix_path)
                    .map_err(|e| format!("{}: {e}", prefix_path.display()))?;
            }
            bytes_written += publish("latest")?;
        }
        Ok(bytes_written)
    }

    /// Validate `latest.prefix`'s `schemaVersion` if the file exists, failing closed on
    /// unsupported future schema versions even when the fast path is skipped.
    pub(crate) fn check_latest_prefix_schema(&self) -> Result<(), String> {
        let path = self.checkpoints_dir.join("latest.prefix");
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(());
        }
        let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Err(e) = schema::current(&raw) {
            if e.is_data() {
                return Err(format!("{}: {e}", path.display()));
            }
        }
        Ok(())
    }

    /// Load and verify `latest.prefix` against its `SHA-512` binding in `latest.json`.
    ///
    /// Fails closed on unsupported future `schemaVersion` values and returns `Ok(None)` on
    /// missing, stale, or corrupted cache bytes so callers fall back to full log recovery.
    pub fn load_latest_prefix_cache(
        &self,
        expected_sha512: &str,
    ) -> Result<Option<CheckpointPrefixCache>, String> {
        let path = self.checkpoints_dir.join("latest.prefix");
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if hex::encode(Sha512::digest(&raw)) != expected_sha512 {
            if let Err(e) = schema::current(&raw) {
                if e.is_data() {
                    return Err(format!("{}: {e}", path.display()));
                }
            }
            return Ok(None);
        }
        match serde_json::from_slice::<CheckpointPrefixCacheWire>(&raw) {
            Ok(wire) => Ok(Some(wire.into())),
            Err(e) if e.is_data() && e.to_string().contains("schemaVersion") => {
                Err(format!("{}: {e}", path.display()))
            }
            Err(_) => Ok(None),
        }
    }

    /// Read a raw [`FrontierCheckpoint`] manifest from disk without materializing base headers.
    pub fn load_raw_checkpoint(&self, name: &str) -> Result<Option<FrontierCheckpoint>, String> {
        validate_checkpoint_label(name)?;
        let path = self.checkpoints_dir.join(format!("{name}.json"));
        if !path.exists() {
            return Ok(None);
        }
        if let Some(cp) = try_read_compact_checkpoint_full(&path)? {
            return Ok(Some(cp));
        }
        read_checkpoint_streaming(&path, false).map(|(cp, _)| Some(cp))
    }

    /// Read a [`FrontierCheckpoint`] manifest while skipping `nodeHeaders` on full base
    /// checkpoints so cold reads avoid materializing an `O(N)` header map in memory.
    pub(crate) fn load_checkpoint_meta(
        &self,
        name: &str,
    ) -> Result<Option<FrontierCheckpoint>, String> {
        validate_checkpoint_label(name)?;
        let path = self.checkpoints_dir.join(format!("{name}.json"));
        if !path.exists() {
            return Ok(None);
        }
        if let Some(cp) = read_compact_checkpoint_meta_fast(&path)? {
            return Ok(Some(cp));
        }
        if let Some(cp) = try_read_canonical_base_checkpoint_meta_fast(&path) {
            return Ok(Some(cp));
        }
        let (cp, skipped_headers) = read_checkpoint_streaming(&path, true)?;
        if cp.base_checkpoint.is_some() && skipped_headers {
            return self.load_raw_checkpoint(name);
        }
        Ok(Some(cp))
    }

    /// Resolve the complete `node_headers` map for a full or delta [`FrontierCheckpoint`].
    pub fn resolve_headers(
        &self,
        checkpoint: &FrontierCheckpoint,
    ) -> Result<BTreeMap<NodeId, NodeHeader>, String> {
        let Some(base_label) = checkpoint.base_checkpoint.as_deref() else {
            return Ok(checkpoint.node_headers.clone());
        };
        let base = self
            .load_raw_checkpoint(base_label)?
            .ok_or_else(|| format!("Missing base checkpoint manifest {base_label}"))?;
        if base.base_checkpoint.is_some() {
            return Err(format!(
                "Nested base checkpoint {base_label} is not allowed"
            ));
        }
        let mut headers = base.node_headers;
        for id in &checkpoint.removed_node_ids {
            headers.remove(id);
        }
        for (id, header) in &checkpoint.node_headers {
            headers.insert(id.clone(), header.clone());
        }
        Ok(headers)
    }

    /// Read a named [`FrontierCheckpoint`] manifest without hydrating node bodies.
    pub fn load_named_checkpoint(&self, name: &str) -> Result<Option<FrontierCheckpoint>, String> {
        let Some(mut cp) = self.load_raw_checkpoint(name)? else {
            return Ok(None);
        };
        if cp.base_checkpoint.is_some() {
            cp.node_headers = self.resolve_headers(&cp)?;
            cp.removed_node_ids.clear();
        }
        Ok(Some(cp))
    }

    /// Read the latest [`FrontierCheckpoint`] header manifest without hydrating node bodies.
    pub fn load_latest_checkpoint(&self) -> Result<Option<FrontierCheckpoint>, String> {
        self.load_named_checkpoint("latest")
    }

    fn try_hydrate_from_base_deltas(
        &self,
        base_graph: &SemanticGraph,
        delta_packs: &[String],
        frontier_id: &str,
        expected_merkle_root: &str,
    ) -> Result<Option<SemanticGraph>, String> {
        let mut loaded_deltas = Vec::with_capacity(delta_packs.len());
        for (idx, label) in delta_packs.iter().enumerate() {
            let mut stored = self.try_read_stored_pack(label)?;
            if stored.is_none() && idx + 1 == delta_packs.len() && label == frontier_id {
                stored = self.try_read_stored_pack("latest")?;
            }
            let Some(StoredCheckpointPack::Delta(delta)) = stored else {
                return Ok(None);
            };
            loaded_deltas.push(delta);
        }
        let mut cur_root = base_graph.merkle_root_hex();
        let mut graph = base_graph.clone().with_store_root(&self.store_root);
        for delta in loaded_deltas {
            if delta.base_merkle_root_hex != cur_root {
                return Ok(None);
            }
            cur_root = delta.merkle_root_hex;
            for id in delta.removed {
                graph.remove_node(&id);
            }
            for node in delta.upserted {
                graph.upsert_node(self.hydrate_asset(node)?);
            }
        }
        if cur_root != expected_merkle_root || graph.merkle_root_hex() != expected_merkle_root {
            return Ok(None);
        }
        Ok(Some(graph))
    }

    fn try_hydrate_pack_direct(
        &self,
        pack_name: &str,
        expected_merkle_root: &str,
        expected_headers: Option<&BTreeMap<NodeId, NodeHeader>>,
    ) -> Result<Option<SemanticGraph>, String> {
        if expected_headers.is_some() {
            return Ok(None);
        }
        validate_checkpoint_label(pack_name)?;
        let path = self.checkpoints_dir.join(format!("{pack_name}.pack"));
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        if let Some(graph) = try_hydrate_canonical_full_pack_fast(
            &path,
            expected_merkle_root,
            &self.store_root,
            |node| self.hydrate_asset(node),
        ) {
            if graph.merkle_root_hex() == expected_merkle_root {
                return Ok(Some(graph));
            }
            return Ok(None);
        }
        let file_len = fs::metadata(&path).map_or(u64::MAX, |m| m.len());
        if file_len > 256 * 1024 {
            return Ok(None);
        }
        let Some(StoredCheckpointPack::PackRef(pack_ref)) = read_stored_pack_streaming(&path)? else {
            return Ok(None);
        };
        if pack_ref.merkle_root_hex != expected_merkle_root
            || pack_ref.object_packs.len() != 1
            || !pack_ref.extra_nodes.is_empty()
        {
            return Ok(None);
        }
        let pack_id = &pack_ref.object_packs[0];
        if !is_valid_sha384_hex(pack_id) {
            return Ok(None);
        }
        let pack_path = self.pack_path(pack_id);
        if !pack_path.is_file() {
            return Ok(None);
        }
        if self.read_only {
            if let Ok((backing, aux_meta)) = crate::graph_store::FileBackedGraphStore::open(
                &self.store_root,
                &pack_path,
                pack_id,
                expected_merkle_root,
            ) {
                let merkle_backing: Arc<dyn ket_core::MerkleBacking<SemanticNode>> =
                    Arc::clone(&backing) as _;
                let index_backing: Arc<dyn ket_core::GraphIndexBacking> = backing as _;
                let graph = SemanticGraph::from_file_backed(
                    merkle_backing,
                    index_backing,
                    aux_meta,
                    fast_sha512,
                )
                .with_store_root(&self.store_root);
                if graph.merkle_root_hex() == expected_merkle_root {
                    return Ok(Some(graph));
                }
            }
        } else if let Ok(graph) = crate::graph_store::open_or_build_file_backed_graph(
            &self.store_root,
            &pack_path,
            pack_id,
            expected_merkle_root,
        ) {
            if graph.merkle_root_hex() == expected_merkle_root {
                return Ok(Some(graph));
            }
        }
        let Ok(graph) = read_and_build_graph_from_pack_parallel(
            &pack_path,
            pack_id,
            &self.store_root,
            |node| self.hydrate_asset(node),
        ) else {
            return Ok(None);
        };
        Ok((graph.merkle_root_hex() == expected_merkle_root).then_some(graph))
    }

    fn hydrate_graph_internal(
        &self,
        manifest_name: Option<&str>,
        checkpoint: &FrontierCheckpoint,
    ) -> Result<SemanticGraph, String> {
        let _hydrate_guard = ket_core::startup_profile_guard("workspace.hydrate_graph", || {
            format!("label={}", manifest_name.unwrap_or(&checkpoint.frontier_id))
        });
        let expected_headers = (!checkpoint.node_headers.is_empty())
            .then_some(&checkpoint.node_headers);
        if checkpoint.base_checkpoint.is_none() {
            for label in [&*checkpoint.frontier_id, "latest", "genesis"] {
                if let Some(graph) = self.try_hydrate_pack_direct(
                    label,
                    &checkpoint.merkle_root_hex,
                    expected_headers,
                )? {
                    return Ok(graph);
                }
            }
        }

        let packed_nodes = if let Some(base_label) = checkpoint.base_checkpoint.as_deref() {
            if checkpoint.delta_packs.is_empty() {
                None
            } else {
                self.try_read_delta_chain(
                    base_label,
                    &checkpoint.delta_packs,
                    &checkpoint.frontier_id,
                    &checkpoint.merkle_root_hex,
                )?
            }
        } else {
            let mut found = None;
            for label in [&*checkpoint.frontier_id, "latest", "genesis"] {
                found = self.try_read_pack(
                    label,
                    &checkpoint.merkle_root_hex,
                    expected_headers,
                )?;
                if found.is_some() {
                    break;
                }
            }
            found
        };

        if let Some(mut ns) = packed_nodes {
            for slot in &mut ns {
                let current = Arc::clone(slot);
                *slot = self.hydrate_asset_arc(current)?;
            }
            let graph = SemanticGraph::from_arcs(ns).with_store_root(&self.store_root);
            if graph.merkle_root_hex() == checkpoint.merkle_root_hex {
                return Ok(graph);
            }
        }

        let reloaded = if checkpoint.node_headers.is_empty() {
            manifest_name
                .map(|name| self.load_raw_checkpoint(name))
                .transpose()?
                .flatten()
        } else {
            None
        };
        let effective_cp = reloaded.as_ref().unwrap_or(checkpoint);
        let headers = self.resolve_headers(effective_cp)?;
        let loaded: Vec<_> = self
            .load_nodes_for_headers(&headers)?
            .into_iter()
            .map(|(_, mut node)| {
                compact_node(&mut node);
                Arc::new(node)
            })
            .collect();
        let graph = SemanticGraph::from_arcs(loaded).with_store_root(&self.store_root);
        if graph.merkle_root_hex() != checkpoint.merkle_root_hex {
            return Err(format!(
                "Checkpoint Merkle root mismatch: expected {}, got {}",
                checkpoint.merkle_root_hex,
                graph.merkle_root_hex()
            ));
        }
        Ok(graph)
    }

    /// Hydrate a full [`SemanticGraph`] from a [`FrontierCheckpoint`] using a single-file
    /// sequential pack or base+delta pack chain when available (falling back to `.ket/objects/`
    /// blobs if any pack or delta is missing or corrupt) and verify its Merkle root.
    pub fn hydrate_graph(&self, checkpoint: &FrontierCheckpoint) -> Result<SemanticGraph, String> {
        self.hydrate_graph_internal(None, checkpoint)
    }

    /// Hydrate a [`SemanticGraph`] for a named checkpoint manifest loaded via
    /// [`Self::load_checkpoint_meta`], reloading full headers only if pack hydration falls back
    /// to individual object blobs.
    pub(crate) fn hydrate_graph_named(
        &self,
        manifest_name: &str,
        checkpoint: &FrontierCheckpoint,
    ) -> Result<SemanticGraph, String> {
        self.hydrate_graph_internal(Some(manifest_name), checkpoint)
    }

    /// Hydrate `checkpoint` while structurally sharing nodes with an already-hydrated
    /// `base_graph` whenever `checkpoint` matches `base_graph` or chains delta packs onto
    /// `base_label`.
    pub(crate) fn hydrate_graph_with_base(
        &self,
        manifest_name: &str,
        checkpoint: &FrontierCheckpoint,
        base_label: &str,
        base_graph: &SemanticGraph,
    ) -> Result<SemanticGraph, String> {
        let start = std::time::Instant::now();
        if checkpoint.merkle_root_hex == base_graph.merkle_root_hex() {
            ket_core::startup_profile_span(
                "workspace.hydrate_graph",
                start,
                &format!("label={manifest_name} mode=shared_base"),
            );
            return Ok(base_graph.clone().with_store_root(&self.store_root));
        }
        if checkpoint.base_checkpoint.as_deref() == Some(base_label)
            && !checkpoint.delta_packs.is_empty()
        {
            if let Some(shared) = self.try_hydrate_from_base_deltas(
                base_graph,
                &checkpoint.delta_packs,
                &checkpoint.frontier_id,
                &checkpoint.merkle_root_hex,
            )? {
                ket_core::startup_profile_span(
                    "workspace.hydrate_graph",
                    start,
                    &format!("label={manifest_name} mode=delta_shared"),
                );
                return Ok(shared);
            }
        }
        self.hydrate_graph_named(manifest_name, checkpoint)
    }

    /// Hydrate only a requested subset of nodes (demand-driven neighborhood faulting).
    pub fn hydrate_subset(
        &self,
        checkpoint: &FrontierCheckpoint,
        node_ids: &[NodeId],
    ) -> Result<SemanticGraph, String> {
        let mut graph = SemanticGraph::default().with_store_root(&self.store_root);
        let removed: BTreeSet<&str> = checkpoint
            .removed_node_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut selected = BTreeMap::new();
        let mut resolved = None;
        for id in node_ids {
            if removed.contains(id.as_str()) {
                continue;
            }
            if checkpoint.base_checkpoint.is_some()
                && !checkpoint.node_headers.contains_key(id)
                && resolved.is_none()
            {
                resolved = Some(self.resolve_headers(checkpoint)?);
            }
            if let Some(header) = resolved.as_ref().unwrap_or(&checkpoint.node_headers).get(id) {
                selected.insert(id.clone(), header.clone());
            }
        }
        for (_, node) in self.load_nodes_for_headers(&selected)? {
            graph.upsert_node(node);
        }
        Ok(graph)
    }
}
