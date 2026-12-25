use super::{
    children, exists, history, io, read, ContentObjectStore, KeyRegistry, PatchLogStore, Plan,
    Result, WorkspaceState,
};
use crate::{object_store::CheckpointPack, FrontierCheckpoint};
use ket_core::{hash_contract, SemanticGraph};
use ket_crypto::schema;
use sha2::{Digest, Sha384};
use std::path::Path;

pub(super) fn inspect(
    root: &Path,
    plan: &mut Plan,
    log: &PatchLogStore,
    state: Option<&WorkspaceState>,
    keys: &KeyRegistry,
) -> Result<(usize, usize)> {
    let dir = root.join(".ket");
    let blobs = dir.join("objects");
    let checkpoints = dir.join("checkpoints");
    if !exists(&blobs)? || !exists(&checkpoints)? {
        return Err("Missing .ket/objects or .ket/checkpoints. Restore from backup.".into());
    }
    let marker = blobs.join("schema.json");
    if !exists(&marker)? && plan.migrate {
        plan.replace(
            &marker,
            None,
            ContentObjectStore::object_schema()?.into_bytes(),
        );
    }
    let store = ContentObjectStore::open(root)?;
    let mut count = 0;
    for shard in children(&blobs)? {
        if shard == marker {
            continue;
        }
        if !exists(&shard)? || !shard.is_dir() {
            return Err(format!("Invalid object shard {}", shard.display()));
        }
        for path in children(&shard)? {
            let data = read(&path)?;
            let hash = hex::encode(Sha384::digest(&data));
            let json = store.blob_path(&hash);
            if path == json {
                store.get_node_blob(&hash)?;
            } else if path != json.with_extension("bin") {
                return Err(format!("SHA-384 object mismatch at {}", path.display()));
            }
            count += 1;
        }
    }
    let mut manifests = Vec::new();
    let mut genesis = None;
    for path in children(&checkpoints)? {
        let label = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Invalid checkpoint name")?;
        if path.extension().is_some_and(|s| s == "pack") {
            if !exists(&path.with_extension("json"))? {
                return Err(format!("Orphan checkpoint pack {}", path.display()));
            }
            continue;
        }
        if path.extension().is_none_or(|s| s != "json") {
            return Err(format!("Unexpected checkpoint file {}", path.display()));
        }
        let cp: FrontierCheckpoint = plan.record(&path)?;
        if cp.frontier_id != format!("F{}", cp.frontier_index)
            || cp.frontier_index > cp.log_entry_count
            || cp.log_entry_count > log.entries.len()
            || (label.starts_with('F')
                && label[1..].bytes().all(|b| b.is_ascii_digit())
                && label != cp.frontier_id)
            || (label == "genesis" && cp.log_entry_count != 0)
        {
            return Err(format!(
                "Inconsistent checkpoint index at {}",
                path.display()
            ));
        }
        let graph =
            graph_from_objects(&store, &cp).map_err(|e| format!("{}: {e}", path.display()))?;
        check_pack(plan, &path.with_extension("pack"), &graph, &cp)?;
        if label == "genesis" {
            genesis = Some(graph);
        }
        manifests.push((label.to_owned(), cp));
    }
    history::check(
        log,
        state,
        keys,
        genesis.ok_or("Missing genesis checkpoint")?,
        &manifests,
    )?;
    Ok((count, manifests.len()))
}

fn graph_from_objects(
    store: &ContentObjectStore,
    cp: &FrontierCheckpoint,
) -> Result<SemanticGraph> {
    let mut nodes = Vec::new();
    for (id, h) in &cp.node_headers {
        let node = store.get_node_blob(&h.blob_hash)?;
        if node.id != *id
            || h.id != *id
            || node.name != h.name
            || node.kind != h.kind
            || node.module != h.module
            || node.language != h.language
            || hash_contract(&node.contract) != h.contract_hash
        {
            return Err(format!("Invalid node header for {id}"));
        }
        nodes.push(node);
    }
    let graph = SemanticGraph::new(nodes);
    if graph.merkle_root_hex() != cp.merkle_root_hex {
        return Err("Checkpoint Merkle root mismatch".into());
    }
    Ok(graph)
}

fn check_pack(
    plan: &mut Plan,
    path: &Path,
    graph: &SemanticGraph,
    cp: &FrontierCheckpoint,
) -> Result<()> {
    let original = if exists(path)? {
        Some(read(path)?)
    } else {
        None
    };
    let expected = CheckpointPack {
        merkle_root_hex: cp.merkle_root_hex.clone(),
        nodes: graph
            .nodes
            .values()
            .map(ContentObjectStore::stored_node)
            .collect(),
    };
    if let Some(data) = original.as_ref() {
        match schema::current(data) {
            Err(e) if e.is_data() => return Err(format!("{}: {e}", path.display())),
            Ok(current) => {
                if serde_json::from_slice::<CheckpointPack>(data).is_ok_and(|pack| {
                    pack.merkle_root_hex == expected.merkle_root_hex && pack.nodes == expected.nodes
                }) {
                    if plan.migrate && !current {
                        let updated = schema::upgrade(std::str::from_utf8(data).map_err(io)?)?;
                        plan.replace(path, original, updated.into_bytes());
                    }
                    return Ok(());
                }
            }
            Err(_) => {}
        }
    }
    if !plan.repair {
        return Err(format!(
            "Missing or inconsistent pack {}. Run ket fsck --repair.",
            path.display()
        ));
    }
    plan.replace(path, original, schema::encode(&expected)?.into_bytes());
    Ok(())
}
