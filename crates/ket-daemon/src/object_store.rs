//! Content-addressed on-disk object store and packed Frontier checkpoints.
//!
//! Deduplicates `SemanticNode` blobs by `SHA-384` under `.ket/objects/`, writes compact
//! `FrontierCheckpoint` manifests plus single-file sequential `.pack` snapshots under
//! `.ket/checkpoints/`, supports demand-driven `O(k)` single-node blob reads via
//! `hydrate_subset`, and hydrates full checkpoints in one sequential read (`O(1)` file opens)
//! without replaying the audit log from genesis.

use ket_core::{hash_contract, ModuleName, NodeId, NodeKind, SemanticGraph, SemanticNode};
use ket_crypto::persistence::{ensure_directory, write_atomic, WorkspaceLock};
use ket_crypto::schema;
use ket_lang::{asset_bytes, asset_node, binary_asset_digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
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
    pub node_headers: BTreeMap<NodeId, NodeHeader>,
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
        )
    }

    /// Publish manifests last so a crash leaves either the old blob references
    /// or a full new set of matching blobs and packs.
    pub(crate) fn write_checkpoint_locked(
        &self,
        name: Option<&str>,
        frontier_id: &str,
        frontier_index: usize,
        log_entry_count: usize,
        graph: &SemanticGraph,
        history_hash: Option<String>,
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
        let checkpoint = FrontierCheckpoint {
            frontier_id: frontier_id.to_string(),
            frontier_index,
            merkle_root_hex: merkle_root_hex.clone(),
            log_entry_count,
            node_headers,
            history_hash,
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
            publish("latest")?;
        }

        Ok(CheckpointWriteStats {
            total_nodes: graph.nodes.len(),
            new_blobs_written,
            deduplicated_blobs,
            merkle_root_hex,
        })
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
