//! Content-addressed on-disk object store and packed Frontier checkpoints.
//!
//! Deduplicates `SemanticNode` blobs by `SHA-384` under `.ket/objects/`, writes compact
//! `FrontierCheckpoint` manifests plus single-file sequential `.pack` snapshots under
//! `.ket/checkpoints/`, supports demand-driven `O(k)` single-node blob reads via
//! `hydrate_subset`, and hydrates full checkpoints in one sequential read (`O(1)` file opens)
//! without replaying the audit log from genesis.

use ket_core::{hash_contract, ModuleName, NodeId, NodeKind, SemanticGraph, SemanticNode};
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
    pub node_headers: BTreeMap<NodeId, NodeHeader>,
}

/// Compact single-file sequential snapshot pack avoiding `O(N)` per-blob file opens on hydration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointPack {
    merkle_root_hex: String,
    nodes: Vec<SemanticNode>,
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
    objects_dir: PathBuf,
    checkpoints_dir: PathBuf,
}

impl ContentObjectStore {
    pub fn open(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let ket_dir = store_root.as_ref().join(".ket");
        let objects_dir = ket_dir.join("objects");
        let checkpoints_dir = ket_dir.join("checkpoints");
        fs::create_dir_all(&objects_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&checkpoints_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            objects_dir,
            checkpoints_dir,
        })
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        let prefix = &hash[..2.min(hash.len())];
        self.objects_dir.join(prefix).join(format!("{hash}.json"))
    }

    fn stored_node(node: &SemanticNode) -> SemanticNode {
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
        if let Some(hash) = binary_asset_digest(node) {
            let bytes = asset_bytes(node)?;
            let path = self.blob_path(hash).with_extension("bin");
            if !path.exists() {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(path, bytes).map_err(|e| e.to_string())?;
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&path, bytes).map_err(|e| e.to_string())?;
        Ok((hash, true))
    }

    /// Demand-driven read of a single `SemanticNode` blob by its `SHA-384` content hash.
    pub fn get_node_blob(&self, hash: &str) -> Result<SemanticNode, String> {
        let path = self.blob_path(hash);
        let raw = fs::read(&path)
            .map_err(|e| format!("Missing object blob {hash} at {}: {e}", path.display()))?;
        let node =
            serde_json::from_slice(&raw).map_err(|e| format!("Corrupt object blob {hash}: {e}"))?;
        self.hydrate_asset(node)
    }

    fn write_pack_file(
        &self,
        pack_name: &str,
        merkle_root_hex: &str,
        graph: &SemanticGraph,
    ) -> Result<(), String> {
        let pack = CheckpointPack {
            merkle_root_hex: merkle_root_hex.to_string(),
            nodes: graph.nodes.values().map(Self::stored_node).collect(),
        };
        let encoded = serde_json::to_vec(&pack).map_err(|e| e.to_string())?;
        fs::write(self.checkpoints_dir.join(format!("{pack_name}.pack")), encoded)
            .map_err(|e| e.to_string())
    }

    fn try_read_pack(
        &self,
        pack_name: &str,
        expected_merkle_root: &str,
    ) -> Option<Vec<SemanticNode>> {
        let path = self.checkpoints_dir.join(format!("{pack_name}.pack"));
        let raw = fs::read(&path).ok()?;
        let pack: CheckpointPack = serde_json::from_slice(&raw).ok()?;
        if pack.merkle_root_hex == expected_merkle_root {
            Some(pack.nodes)
        } else {
            None
        }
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
        let mut node_headers = BTreeMap::new();
        let mut new_blobs_written = 0usize;
        let mut deduplicated_blobs = 0usize;

        for node in graph.nodes.values() {
            let (blob_hash, is_new) = self.put_node_blob(node)?;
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
        };
        let encoded = serde_json::to_vec_pretty(&checkpoint).map_err(|e| e.to_string())?;
        fs::write(self.checkpoints_dir.join("latest.json"), &encoded)
            .map_err(|e| e.to_string())?;
        fs::write(
            self.checkpoints_dir.join(format!("{frontier_id}.json")),
            &encoded,
        )
        .map_err(|e| e.to_string())?;
        self.write_pack_file("latest", &merkle_root_hex, graph)?;
        self.write_pack_file(frontier_id, &merkle_root_hex, graph)?;

        Ok(CheckpointWriteStats {
            total_nodes: graph.nodes.len(),
            new_blobs_written,
            deduplicated_blobs,
            merkle_root_hex,
        })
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
        let mut node_headers = BTreeMap::new();
        let mut new_blobs_written = 0usize;
        let mut deduplicated_blobs = 0usize;

        for node in graph.nodes.values() {
            let (blob_hash, is_new) = self.put_node_blob(node)?;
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
        };
        let encoded = serde_json::to_vec_pretty(&checkpoint).map_err(|e| e.to_string())?;
        fs::write(self.checkpoints_dir.join(format!("{name}.json")), &encoded)
            .map_err(|e| e.to_string())?;
        self.write_pack_file(name, &merkle_root_hex, graph)?;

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
        let raw = fs::read(&path).map_err(|e| e.to_string())?;
        let cp: FrontierCheckpoint = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok(Some(cp))
    }

    /// Read the latest [`FrontierCheckpoint`] header manifest without hydrating node bodies.
    pub fn load_latest_checkpoint(&self) -> Result<Option<FrontierCheckpoint>, String> {
        self.load_named_checkpoint("latest")
    }

    /// Hydrate a full [`SemanticGraph`] from a [`FrontierCheckpoint`] using a single-file
    /// sequential pack when available (falling back to `.ket/objects/` blobs) and verify its
    /// Merkle root.
    pub fn hydrate_graph(&self, checkpoint: &FrontierCheckpoint) -> Result<SemanticGraph, String> {
        let packed_nodes = self
            .try_read_pack(&checkpoint.frontier_id, &checkpoint.merkle_root_hex)
            .or_else(|| self.try_read_pack("latest", &checkpoint.merkle_root_hex))
            .or_else(|| self.try_read_pack("genesis", &checkpoint.merkle_root_hex));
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
