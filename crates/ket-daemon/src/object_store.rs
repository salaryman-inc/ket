//! Content-addressed on-disk object store and packed Frontier checkpoints.
//!
//! Deduplicates `SemanticNode` blobs by `SHA-384` under `.ket/objects/`, writes compact
//! `FrontierCheckpoint` manifests plus single-file sequential `.pack` snapshots under
//! `.ket/checkpoints/`, supports demand-driven `O(k)` single-node blob reads via
//! `hydrate_subset`, and hydrates full checkpoints in one sequential read (`O(1)` file opens)
//! without replaying the audit log from genesis.

use ket_core::{
    hash_contract, CausalDag, CausalPatch, ModuleName, NodeId, NodeKind, PatchId, SemanticGraph,
    SemanticNode, Witness, WitnessIndex,
};
use ket_crypto::persistence::{ensure_directory, write_atomic, WorkspaceLock};
use ket_crypto::schema;
use ket_lang::{asset_bytes, asset_node, binary_asset_digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
    pub node_headers: BTreeMap<NodeId, NodeHeader>,
}

/// Verified, reusable metadata for a checkpointed historical log prefix.
///
/// Captures the exact byte span and `SHA-512` digest of the checkpointed prefix in
/// `log.jsonl` alongside the materialized causal DAG, per-node head writers (deduplicated
/// by patch ID), and registered behavioral witnesses so cold startup can skip re-parsing
/// and re-hashing historical log lines while strictly falling back on any mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointPrefixCache {
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    pub log_byte_len: usize,
    pub log_prefix_sha512: String,
    pub log_tip_hash: String,
    pub history_hash: String,
    pub parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
    pub writer_patches: BTreeMap<PatchId, CausalPatch>,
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
    log_byte_len: usize,
    log_prefix_sha512: String,
    log_tip_hash: String,
    history_hash: String,
    parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
    writer_patches: BTreeMap<PatchId, CausalPatch>,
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
            log_byte_len: wire.log_byte_len,
            log_prefix_sha512: wire.log_prefix_sha512,
            log_tip_hash: wire.log_tip_hash,
            history_hash: wire.history_hash,
            parents_by_patch: wire.parents_by_patch,
            writer_patches: wire.writer_patches,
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
    pub(crate) fn from_state(
        frontier_id: String,
        frontier_index: usize,
        merkle_root_hex: String,
        log_entry_count: usize,
        log_byte_len: usize,
        log_prefix_sha512: String,
        log_tip_hash: String,
        history_hash: String,
        dag: &CausalDag,
        last_writer_by_node: &BTreeMap<NodeId, CausalPatch>,
        registered_witnesses: &WitnessIndex,
    ) -> Self {
        let mut writer_patches = BTreeMap::new();
        let mut record_map = |map: &BTreeMap<NodeId, CausalPatch>| -> BTreeMap<NodeId, PatchId> {
            let mut ids = BTreeMap::new();
            for (node_id, patch) in map {
                writer_patches
                    .entry(patch.id.clone())
                    .or_insert_with(|| patch.clone());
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
            log_byte_len,
            log_prefix_sha512,
            log_tip_hash,
            history_hash,
            parents_by_patch: dag.parents_by_patch.clone(),
            writer_patches,
            last_body_writer_by_node,
            last_name_writer_by_node,
            last_module_writer_by_node,
            last_writer_by_node: last_writer_ids,
            registered_witnesses: registered_witnesses.to_vec(),
        }
    }

    pub(crate) fn restore_repo_state(
        self,
    ) -> Option<(CausalDag, BTreeMap<NodeId, CausalPatch>, WitnessIndex)> {
        let resolve = |ids: &BTreeMap<NodeId, PatchId>| -> Option<BTreeMap<NodeId, CausalPatch>> {
            let mut out = BTreeMap::new();
            for (node_id, patch_id) in ids {
                let patch = self.writer_patches.get(patch_id)?.clone();
                out.insert(node_id.clone(), patch);
            }
            Some(out)
        };
        let dag = CausalDag {
            parents_by_patch: self.parents_by_patch,
            last_body_writer_by_node: resolve(&self.last_body_writer_by_node)?,
            last_name_writer_by_node: resolve(&self.last_name_writer_by_node)?,
            last_module_writer_by_node: resolve(&self.last_module_writer_by_node)?,
        };
        let last_writer_by_node = resolve(&self.last_writer_by_node)?;
        Some((
            dag,
            last_writer_by_node,
            WitnessIndex::from_witnesses(self.registered_witnesses),
        ))
    }
}

/// Compact single-file sequential snapshot pack avoiding `O(N)` per-blob file opens on hydration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckpointPack {
    pub(crate) merkle_root_hex: String,
    pub(crate) nodes: Vec<SemanticNode>,
}

/// Statistics returned after writing an incremental Frontier checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointWriteStats {
    pub total_nodes: usize,
    pub new_blobs_written: usize,
    pub deduplicated_blobs: usize,
    pub merkle_root_hex: String,
}

/// Content-addressed `.ket/objects/` and `.ket/checkpoints/` store.
#[derive(Debug, Clone)]
pub struct ContentObjectStore {
    root: PathBuf,
    objects_dir: PathBuf,
    checkpoints_dir: PathBuf,
}

impl ContentObjectStore {
    pub fn open(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let ket_dir = store_root.as_ref().join(".ket");
        let objects_dir = ket_dir.join("objects");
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
        Ok(Self {
            root: ket_dir,
            objects_dir,
            checkpoints_dir,
        })
    }

    /// Both native sync and the checkpoint index use the SHA-384 of the exact raw
    /// bytes. Version the namespace so neither node nor binary addresses change.
    pub(crate) fn object_schema() -> Result<String, String> {
        schema::encode(&serde_json::json!({"algorithm":"SHA-384","formats":["json","bin"]}))
    }

    pub(crate) fn blob_path(&self, hash: &str) -> PathBuf {
        let prefix = &hash[..2.min(hash.len())];
        self.objects_dir.join(prefix).join(format!("{hash}.json"))
    }

    pub(crate) fn stored_node(node: &SemanticNode) -> SemanticNode {
        let mut stored = node.clone();
        if binary_asset_digest(node).is_some() {
            if let Some(index) = stored.body.rfind(':') {
                stored.body.truncate(index);
            }
        }
        stored
    }

    fn hydrate_asset(&self, mut node: SemanticNode) -> Result<SemanticNode, String> {
        if let Some(hash) = binary_asset_digest(&node) {
            if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Invalid binary digest for {}", node.name));
            }
            let path = self.blob_path(hash).with_extension("bin");
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let hydrated = asset_node(&node.name, &bytes);
            if binary_asset_digest(&hydrated) != Some(hash) {
                return Err(format!("Corrupt binary asset {}", node.name));
            }
            node.body = hydrated.body;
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
        if let Some(hash) = binary_asset_digest(node) {
            let bytes = asset_bytes(node)?;
            let path = self.blob_path(hash).with_extension("bin");
            if !path.exists() {
                write_atomic(&path, &bytes)?;
            }
        }
        let bytes = serde_json::to_vec(&Self::stored_node(node)).map_err(|e| e.to_string())?;
        let mut h = Sha384::new();
        h.update(&bytes);
        let hash = hex::encode(h.finalize());
        let path = self.blob_path(&hash);
        if path.exists() {
            return Ok((hash, false));
        }
        write_atomic(&path, &bytes)?;
        Ok((hash, true))
    }

    /// Demand-driven read of a single `SemanticNode` blob by its `SHA-384` content hash.
    pub fn get_node_blob(&self, hash: &str) -> Result<SemanticNode, String> {
        if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("Invalid SHA-384 object address {hash}"));
        }
        let path = self.blob_path(hash);
        let raw = fs::read(&path)
            .map_err(|e| format!("Missing object blob {hash} at {}: {e}", path.display()))?;
        if hex::encode(Sha384::digest(&raw)) != hash {
            return Err(format!("SHA-384 mismatch for object {hash}"));
        }
        let node = schema::decode(&raw).map_err(|e| format!("Corrupt object blob {hash}: {e}"))?;
        self.hydrate_asset(node)
    }

    fn try_read_pack(
        &self,
        pack_name: &str,
        expected_merkle_root: &str,
    ) -> Result<Option<Vec<SemanticNode>>, String> {
        if !pack_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("Invalid checkpoint name".into());
        }
        let path = self.checkpoints_dir.join(format!("{pack_name}.pack"));
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let pack: CheckpointPack = schema::read(&path)?;
        Ok((pack.merkle_root_hex == expected_merkle_root).then_some(pack.nodes))
    }

    /// Write an incremental Frontier checkpoint, deduplicating unchanged blobs and writing a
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
        let mut node_headers = BTreeMap::new();
        let mut new_blobs_written = 0usize;
        let mut deduplicated_blobs = 0usize;

        for node in graph.nodes.values() {
            let (blob_hash, is_new) = self.put_node_blob_locked(node)?;
            if is_new {
                new_blobs_written += 1;
            } else {
                deduplicated_blobs += 1;
            }
            node_headers.insert(
                node.id.clone(),
                NodeHeader {
                    id: node.id.clone(),
                    module: node.module.clone(),
                    name: node.name.clone(),
                    kind: node.kind.clone(),
                    language: node.language.clone(),
                    contract_hash: hash_contract(&node.contract),
                    blob_hash,
                },
            );
        }

        let merkle_root_hex = graph.merkle_root_hex();
        let prefix_encoded = if name.is_none() {
            prefix_cache.map(schema::encode).transpose()?
        } else {
            None
        };
        let prefix_cache_sha512 = prefix_encoded
            .as_ref()
            .map(|encoded| hex::encode(Sha512::digest(encoded.as_bytes())));
        let checkpoint = FrontierCheckpoint {
            frontier_id: frontier_id.to_string(),
            frontier_index,
            merkle_root_hex: merkle_root_hex.clone(),
            log_entry_count,
            node_headers,
            history_hash,
            prefix_cache_sha512,
        };
        let encoded = schema::encode(&checkpoint)?;
        let pack = schema::encode(&CheckpointPack {
            merkle_root_hex: merkle_root_hex.clone(),
            nodes: graph.nodes.values().map(Self::stored_node).collect(),
        })?;
        let publish = |label: &str| -> Result<(), String> {
            let manifest = self.checkpoints_dir.join(format!("{label}.json"));
            let archive = self.checkpoints_dir.join(format!("{label}.pack"));
            for path in [&manifest, &archive] {
                if path.try_exists().map_err(|e| e.to_string())? {
                    let raw = fs::read(path).map_err(|e| e.to_string())?;
                    schema::current(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
                }
            }
            write_atomic(&archive, pack.as_bytes())?;
            write_atomic(&manifest, encoded.as_bytes())
        };
        publish(name.unwrap_or(frontier_id))?;
        if name.is_none() {
            let prefix_path = self.checkpoints_dir.join("latest.prefix");
            if prefix_path.try_exists().map_err(|e| e.to_string())? {
                let raw = fs::read(&prefix_path).map_err(|e| e.to_string())?;
                schema::current(&raw).map_err(|e| format!("{}: {e}", prefix_path.display()))?;
            }
            if let Some(encoded_prefix) = &prefix_encoded {
                write_atomic(&prefix_path, encoded_prefix.as_bytes())?;
            } else if prefix_path.try_exists().map_err(|e| e.to_string())? {
                fs::remove_file(&prefix_path)
                    .map_err(|e| format!("{}: {e}", prefix_path.display()))?;
            }
            publish("latest")?;
        }

        Ok(CheckpointWriteStats {
            total_nodes: graph.nodes.len(),
            new_blobs_written,
            deduplicated_blobs,
            merkle_root_hex,
        })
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

    /// Read a named [`FrontierCheckpoint`] manifest without hydrating node bodies.
    pub fn load_named_checkpoint(&self, name: &str) -> Result<Option<FrontierCheckpoint>, String> {
        let path = self.checkpoints_dir.join(format!("{name}.json"));
        if !path.exists() {
            return Ok(None);
        }
        schema::read(&path).map(Some)
    }

    /// Read the latest [`FrontierCheckpoint`] header manifest without hydrating node bodies.
    pub fn load_latest_checkpoint(&self) -> Result<Option<FrontierCheckpoint>, String> {
        self.load_named_checkpoint("latest")
    }

    /// Hydrate a full [`SemanticGraph`] from a [`FrontierCheckpoint`] using a single-file
    /// sequential pack when available (falling back to `.ket/objects/` blobs) and verify its
    /// Merkle root.
    pub fn hydrate_graph(&self, checkpoint: &FrontierCheckpoint) -> Result<SemanticGraph, String> {
        let mut packed_nodes = None;
        for label in [&*checkpoint.frontier_id, "latest", "genesis"] {
            packed_nodes = self.try_read_pack(label, &checkpoint.merkle_root_hex)?;
            if packed_nodes.is_some() {
                break;
            }
        }
        let nodes = if let Some(ns) = packed_nodes {
            ns.into_iter()
                .map(|n| self.hydrate_asset(n))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut loaded = Vec::with_capacity(checkpoint.node_headers.len());
            for header in checkpoint.node_headers.values() {
                loaded.push(self.get_node_blob(&header.blob_hash)?);
            }
            loaded
        };
        let graph = SemanticGraph::new(nodes);
        if graph.merkle_root_hex() != checkpoint.merkle_root_hex {
            return Err(format!(
                "Checkpoint Merkle root mismatch: expected {}, got {}",
                checkpoint.merkle_root_hex,
                graph.merkle_root_hex()
            ));
        }
        Ok(graph)
    }

    /// Hydrate only a requested subset of nodes (demand-driven neighborhood faulting).
    pub fn hydrate_subset(
        &self,
        checkpoint: &FrontierCheckpoint,
        node_ids: &[NodeId],
    ) -> Result<SemanticGraph, String> {
        let mut graph = SemanticGraph::default();
        for id in node_ids {
            if let Some(header) = checkpoint.node_headers.get(id) {
                let node = self.get_node_blob(&header.blob_hash)?;
                graph.upsert_node(node);
            }
        }
        Ok(graph)
    }
}
