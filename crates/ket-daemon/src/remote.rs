//! Ket object protocol v1. HEAD authenticates an immutable inventory. Each signed audit
//! entry is also its DAG node (patch ID, parent IDs and operations), addressed once.

use crate::{write_atomic, ContentObjectStore, FrontierCheckpoint, KetWorkspaceServer};
use ket_core::{KetRepo, SemanticGraph, SemanticNode};
use ket_crypto::{KeyRegistry, LogEntry, PatchLogStore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Serialize, Deserialize)]
struct Head {
    manifest: String,
    signer: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Inventory {
    version: u32,
    genesis: String,
    latest: String,
    audit: Vec<String>,
    frontier_tips: BTreeMap<String, Vec<String>>,
    public_keys: BTreeMap<String, String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Transfer {
    pub frontier: String,
    pub new_objects: usize,
    pub new_entries: usize,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(err)
}
fn digest(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}
fn validate(hash: &str) -> Result<()> {
    if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid SHA-384 address".into());
    }
    Ok(())
}
struct Store<'a>(&'a Path);

impl Store<'_> {
    fn path(&self, hash: &str) -> Result<PathBuf> {
        validate(hash)?;
        Ok(self
            .0
            .join("objects")
            .join(&hash[..2])
            .join(format!("{hash}.json")))
    }

    fn get<T: DeserializeOwned>(&self, hash: &str) -> Result<T> {
        let bytes = fs::read(self.path(hash)?).map_err(|e| format!("remote object {hash}: {e}"))?;
        if digest(&bytes) != hash {
            return Err(format!("corrupt remote object {hash}"));
        }
        serde_json::from_slice(&bytes).map_err(err)
    }

    fn put(&self, value: &impl Serialize, stats: &mut Transfer) -> Result<String> {
        let data = encode(value)?;
        let hash = digest(&data);
        let path = self.path(&hash)?;
        if path.try_exists().map_err(err)? {
            if digest(&fs::read(path).map_err(err)?) != hash {
                return Err(format!("corrupt remote object {hash}"));
            }
        } else {
            fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
            write_atomic(&path, &data)?;
            stats.new_objects += 1;
        }
        Ok(hash)
    }

    fn read(&self, ws: &KetWorkspaceServer) -> Result<(Inventory, KeyRegistry)> {
        let head: Head =
            serde_json::from_slice(&fs::read(self.0.join("HEAD")).map_err(err)?).map_err(err)?;
        let inventory: Inventory = self.get(&head.manifest)?;
        if inventory.version != 1 {
            return Err("unsupported Ket object protocol version".into());
        }
        let mut registry = KeyRegistry::default();
        for (id, pk) in &inventory.public_keys {
            if ws.keys.get(id).is_some_and(|old| old.public_key_b64 != *pk) {
                return Err(format!("key mismatch for {id}"));
            }
            registry.register_public_key(id, pk);
        }
        let signer = registry
            .get(&head.signer)
            .ok_or("missing manifest signer")?;
        if ws.access.revoked_actors.contains_key(&head.signer)
            || (!ws.keys.keys.is_empty() && ws.keys.get(&head.signer).is_none())
            || !signer.verify_bytes(
                format!("ket-sync-v1:{}", head.manifest).as_bytes(),
                &head.signature,
            )
        {
            return Err("untrusted Ket remote signature".into());
        }
        Ok((inventory, registry))
    }

    fn upload(
        &self,
        ws: &KetWorkspaceServer,
        cp: &FrontierCheckpoint,
        stats: &mut Transfer,
    ) -> Result<()> {
        for header in cp.node_headers.values() {
            validate(&header.blob_hash)?;
            let node = ws.object_store.get_node_blob(&header.blob_hash)?;
            if let Some(hash) = ket_lang::binary_asset_digest(&node) {
                let path = self.path(hash)?.with_extension("bin");
                if path.try_exists().map_err(err)? {
                    if digest(&fs::read(&path).map_err(err)?) != hash {
                        return Err(format!("corrupt remote asset {hash}"));
                    }
                } else {
                    write_atomic(&path, &ket_lang::asset_bytes(&node)?)?;
                    stats.new_objects += 1;
                }
            }
            if self.put(&ContentObjectStore::stored_node(&node), stats)? != header.blob_hash {
                return Err("invalid local blob".into());
            }
        }
        self.put(cp, stats)?;
        Ok(())
    }

    fn download(
        &self,
        ws: &KetWorkspaceServer,
        cp: &FrontierCheckpoint,
        stats: &mut Transfer,
    ) -> Result<SemanticGraph> {
        let mut nodes = Vec::new();
        for (id, header) in &cp.node_headers {
            let hash = &header.blob_hash;
            validate(hash)?;
            let node: SemanticNode = if let Ok(n) = ws.object_store.get_node_blob(hash) {
                if digest(&encode(&ContentObjectStore::stored_node(&n))?) != *hash {
                    return Err(format!("corrupt local blob {hash}"));
                }
                n
            } else {
                let mut n: SemanticNode = self.get(hash)?;
                if digest(&encode(&n)?) != *hash {
                    return Err("noncanonical remote blob".into());
                }
                if let Some(address) = ket_lang::binary_asset_digest(&n) {
                    let bytes = fs::read(self.path(address)?.with_extension("bin")).map_err(err)?;
                    let asset = ket_lang::asset_node(&n.name, &bytes);
                    if ket_lang::binary_asset_digest(&asset) != Some(address) {
                        return Err(format!("corrupt remote asset {address}"));
                    }
                    n.body = asset.body;
                }
                if ws.object_store.put_node_blob_locked(&n)?.1 {
                    stats.new_objects += 1;
                }
                n
            };
            if node.id != *id || node.id != header.id {
                return Err("inconsistent checkpoint node ID".into());
            }
            nodes.push(node);
        }
        let graph = SemanticGraph::new(nodes);
        if graph.merkle_root_hex() != cp.merkle_root_hex {
            return Err("remote checkpoint root mismatch".into());
        }
        Ok(graph)
    }
}

fn ready(ws: &KetWorkspaceServer) -> Result<()> {
    if !ws.repo.pending_patches.is_empty() || !ws.excised_patch_ids.is_empty() {
        return Err("native sync requires a settled, unexcised history".into());
    }
    let report = ws.log.verify_integrity(Some(&ws.keys));
    if !report.ok {
        return Err(report.errors.join("\n"));
    }
    Ok(())
}

/// Publish missing blobs and audit segments, then atomically replace the signed head.
pub fn push(ws: &KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    let _lock = ws.lock_snapshot()?;
    ready(ws)?;
    let signer = ws.local_signer()?;
    if !ws
        .policies
        .get(&signer.actor_id)
        .is_some_and(|p| p.can_sync_remote)
    {
        return Err(format!(
            "Actor '{}' lacks remote sync capability (canSyncRemote)",
            signer.actor_id
        ));
    }
    ws.publish_locked()?;
    fs::create_dir_all(remote).map_err(err)?;
    let _writer = tempfile::Builder::new()
        .prefix("LOCK")
        .rand_bytes(0)
        .tempfile_in(remote)
        .map_err(|e| format!("cannot acquire Ket remote LOCK: {e}"))?;
    let store = Store(remote);
    let mut stats = Transfer {
        frontier: ws.repo.frontier_id(),
        ..Transfer::default()
    };
    let initial = ws
        .object_store
        .load_named_checkpoint("genesis")?
        .ok_or("missing genesis")?;
    let mut checkpoint = ws
        .object_store
        .load_latest_checkpoint()?
        .ok_or("missing checkpoint")?;
    checkpoint.base_checkpoint = None;
    checkpoint.delta_packs.clear();
    checkpoint.removed_node_ids.clear();
    let audit = ws
        .log
        .entries
        .iter()
        .map(|entry| encode(entry).map(|data| digest(&data)))
        .collect::<Result<_>>()?;
    let inventory = Inventory {
        version: 1,
        genesis: digest(&encode(&initial)?),
        latest: digest(&encode(&checkpoint)?),
        audit,
        frontier_tips: ws.repo.frontier_tips.clone(),
        public_keys: ws
            .keys
            .keys
            .iter()
            .map(|(id, k)| (id.clone(), k.public_key_b64.clone()))
            .collect(),
    };
    let path = remote.join("HEAD");
    let unchanged = if path.try_exists().map_err(err)? {
        let (prev, _) = store.read(ws)?;
        if prev.genesis != inventory.genesis
            || !inventory.audit.starts_with(&prev.audit)
            || (inventory.audit == prev.audit && prev.latest != inventory.latest)
        {
            return Err("native push would rewrite remote history".into());
        }
        stats.new_entries = inventory.audit.len() - prev.audit.len();
        prev == inventory
    } else {
        stats.new_entries = inventory.audit.len();
        false
    };
    let manifest = digest(&encode(&inventory)?);
    let payload = format!("ket-sync-v1:{manifest}");
    let signature = signer.sign_bytes(payload.as_bytes())?;
    if !signer.verify_bytes(payload.as_bytes(), &signature) {
        return Err("invalid local signing key".into());
    }
    store.upload(ws, &initial, &mut stats)?;
    store.upload(ws, &checkpoint, &mut stats)?;
    for entry in &ws.log.entries {
        store.put(entry, &mut stats)?;
    }
    store.put(&inventory, &mut stats)?;
    if unchanged {
        return Ok(stats);
    }
    let head = Head {
        manifest,
        signer: signer.actor_id,
        signature,
    };
    write_atomic(&path, &encode(&head)?)?;
    Ok(stats)
}

/// Bootstrap an empty store or fast-forward a verified prefix. No private keys, policies,
/// webhooks, environment configuration or working files are accepted from the remote.
pub fn pull(ws: &mut KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    ws.mutate(true, |ws| pull_locked(ws, remote))
}

fn pull_locked(ws: &mut KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    ready(ws)?;
    let store = Store(remote);
    let (inventory, keys) = store.read(ws)?;
    let genesis: FrontierCheckpoint = store.get(&inventory.genesis)?;
    let latest: FrontierCheckpoint = store.get(&inventory.latest)?;
    if genesis.frontier_id != "F0"
        || genesis.log_entry_count != 0
        || genesis.frontier_index != 0
        || latest.log_entry_count != inventory.audit.len()
        || latest.frontier_id != format!("F{}", latest.frontier_index)
        || latest.frontier_index > latest.log_entry_count
        || ws.log.entries.len() > inventory.audit.len()
    {
        return Err("invalid or older remote checkpoint".into());
    }
    if (!ws.genesis_graph.nodes.is_empty() || !ws.log.entries.is_empty())
        && ws.genesis_graph.merkle_root_hex() != genesis.merkle_root_hex
    {
        return Err("unrelated Ket histories".into());
    }
    let mut stats = Transfer {
        frontier: latest.frontier_id.clone(),
        ..Transfer::default()
    };
    let mut log = PatchLogStore {
        path: ws.log.path.clone(),
        entries: ws.log.entries.clone(),
    };
    let mut unique = BTreeSet::new();
    for (i, hash) in inventory.audit.iter().enumerate() {
        if let Some(local) = log.entries.get(i) {
            if digest(&encode(local)?) != *hash {
                return Err("native pull would rewrite local history".into());
            }
        } else {
            let entry: LogEntry = store.get(hash)?;
            if ws.access.revoked_actors.contains_key(&entry.patch.author) {
                return Err("Incoming patch signed by a revoked actor".into());
            }
            log.entries.push(entry);
            stats.new_entries += 1;
        }
        if !unique.insert(log.entries[i].patch.id.clone()) {
            return Err("duplicate remote patch ID".into());
        }
    }
    let report = log.verify_integrity(Some(&keys));
    if !report.ok {
        return Err(report.errors.join("\n"));
    }
    let initial = store
        .download(ws, &genesis, &mut stats)?
        .with_project_root(&ws.source_dir);
    let graph = store.download(ws, &latest, &mut stats)?;
    let mut repo = KetRepo::new(initial.clone(), vec![]);
    let mut entries = log.entries.iter();
    for index in 1..=latest.frontier_index {
        let id = format!("F{index}");
        let tips = inventory
            .frontier_tips
            .get(&id)
            .filter(|tips| !tips.is_empty())
            .ok_or_else(|| format!("missing remote frontier {id}"))?;
        if index <= ws.repo.frontier_index && ws.repo.tip_patch_ids_at(&id) != *tips {
            return Err(format!("remote rewrites frontier {id}"));
        }
        for patch_id in tips {
            let entry = entries
                .next()
                .filter(|e| e.patch.id == *patch_id)
                .ok_or_else(|| format!("inconsistent remote frontier {id}"))?;
            repo.frontier_index = index - 1;
            repo.replay_committed_patch(entry.patch.clone())?;
        }
        repo.frontier_tips.insert(id, tips.clone());
    }
    if entries.next().is_some() || graph != repo.graph {
        return Err("signed history does not reproduce checkpoint".into());
    }
    if ws.genesis_graph != initial {
        ws.object_store
            .write_checkpoint_locked(Some("genesis"), "F0", 0, 0, &initial, None, None)?;
        ws.envs.base_graph = initial.clone();
        ws.genesis_graph = initial;
    }
    for entry in &log.entries[ws.log.entries.len()..] {
        ws.envs.record_patch(entry.patch.clone());
        ws.envs.land_in_env("dev", entry.patch.clone())?;
    }
    for (id, key) in keys.keys {
        ws.keys.keys.entry(id).or_insert(key);
    }
    ws.install_synced_history(log, repo);
    Ok(stats)
}
