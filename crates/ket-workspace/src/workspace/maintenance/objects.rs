use super::{
    children, exists, history, io, read, ContentObjectStore, KetWorkspaceServer, KeyRegistry,
    Plan, Result, WorkspaceState,
};
use ket_crypto::change_set::AuditLogEntry;
use ket_crypto::PatchLogStore;
use crate::{
    checkpoint_codec::{decode_compact_checkpoint, is_compact_checkpoint_bytes},
    object_pack::{is_valid_sha384_hex, verify_pack_exhaustive},
    object_store::{
        validate_checkpoint_label, CheckpointDeltaPack, CheckpointPack, CheckpointPackRef,
    },
    CheckpointPrefixCache, FrontierCheckpoint,
};
use ket_core::{hash_contract, BlobRef, CausalDag, SemanticGraph, WitnessIndex};
use ket_crypto::schema;
use ket_lang::{
    sha512_hex, validate_sha512_hex, verify_chunk_pack_exhaustive, ChunkManifest, ChunkStore,
    StorageCodecRegistry,
};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) fn inspect(
    root: &Path,
    plan: &mut Plan,
    audit_entries: &[AuditLogEntry],
    state: Option<&WorkspaceState>,
    keys: &KeyRegistry,
    registry: &ket_lang::LanguageRegistry,
) -> Result<(usize, usize, String, usize, SemanticGraph)> {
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
    let chunks_dir = blobs.join("chunks");
    let packs_dir = blobs.join("packs");
    let mut count = 0;
    let mut verified_manifests: BTreeMap<String, ChunkManifest> = BTreeMap::new();
    for shard in children(&blobs)? {
        if shard == marker {
            continue;
        }
        if shard == chunks_dir {
            count += inspect_chunk_store(store.chunk_store(), &mut verified_manifests)?;
            continue;
        }
        if shard == packs_dir {
            count += inspect_object_packs(&packs_dir, plan)?;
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
    let mut raw_manifests: BTreeMap<String, (PathBuf, FrontierCheckpoint)> = BTreeMap::new();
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
        if path.extension().is_some_and(|s| s == "prefix") {
            if label != "latest" || !exists(&path.with_extension("json"))? {
                return Err(format!("Orphan checkpoint prefix {}", path.display()));
            }
            continue;
        }
        if path.extension().is_none_or(|s| s != "json") {
            return Err(format!("Unexpected checkpoint file {}", path.display()));
        }
        let raw_manifest = read(&path)?;
        let cp: FrontierCheckpoint = if is_compact_checkpoint_bytes(&raw_manifest) {
            decode_compact_checkpoint(&path, &raw_manifest)?
        } else {
            plan.record(&path)?
        };
        if cp.frontier_id != format!("F{}", cp.frontier_index)
            || cp.frontier_index > cp.log_entry_count
            || cp.log_entry_count > audit_entries.len()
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
        raw_manifests.insert(label.to_owned(), (path, cp));
    }

    let mut graphs: BTreeMap<String, SemanticGraph> = BTreeMap::new();
    let mut manifests = Vec::with_capacity(raw_manifests.len());
    for (label, (path, cp)) in &raw_manifests {
        let materialized = if let Some(base_label) = cp.base_checkpoint.as_deref() {
            validate_checkpoint_label(base_label)?;
            let (_, base_cp) = raw_manifests.get(base_label).ok_or_else(|| {
                format!(
                    "{}: Missing base checkpoint {base_label}",
                    path.display()
                )
            })?;
            if base_cp.base_checkpoint.is_some() {
                return Err(format!(
                    "{}: Nested base checkpoint {base_label} is invalid",
                    path.display()
                ));
            }
            if cp.delta_packs.is_empty() {
                return Err(format!(
                    "{}: Delta checkpoint has empty deltaPacks",
                    path.display()
                ));
            }
            for delta_label in &cp.delta_packs {
                validate_checkpoint_label(delta_label)?;
                if !raw_manifests.contains_key(delta_label) {
                    return Err(format!(
                        "{}: Missing delta checkpoint manifest {delta_label}",
                        path.display()
                    ));
                }
            }
            let mut full = cp.clone();
            let mut headers = base_cp.node_headers.clone();
            for removed_id in &cp.removed_node_ids {
                headers.remove(removed_id);
            }
            for (id, h) in &cp.node_headers {
                headers.insert(id.clone(), h.clone());
            }
            full.node_headers = headers;
            full.removed_node_ids.clear();
            full
        } else {
            cp.clone()
        };
        let graph = graph_from_objects(&store, &materialized)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        for node in graph.nodes.values() {
            if let Some(ref blob_ref) = node.blob_ref {
                verify_blob_ref_reachability(
                    blob_ref,
                    &verified_manifests,
                    &format!("checkpoint {} node {}", label, node.id),
                )?;
            }
        }
        graphs.insert(label.clone(), graph);
        manifests.push((label.clone(), materialized));
    }

    let empty_excised = BTreeSet::new();
    let excised = state.map_or(&empty_excised, |s| &s.track.excised_patch_ids);
    for entry in audit_entries {
        for patch in entry.causal_patches() {
            if excised.contains(&patch.id) {
                continue;
            }
            for op in &patch.mutates {
                if let Some(blob_ref) = op.blob_ref() {
                    verify_blob_ref_reachability(
                        blob_ref,
                        &verified_manifests,
                        &format!("log patch {} target {}", patch.id, op.target_node_id()),
                    )?;
                }
            }
        }
    }

    if plan.require_derived_packs {
        for (label, (path, cp)) in &raw_manifests {
            let graph = &graphs[label];
            let pack_path = path.with_extension("pack");
            if let Some(base_label) = cp.base_checkpoint.as_deref() {
                let prev_label = if cp.delta_packs.len() <= 1 {
                    base_label
                } else {
                    &cp.delta_packs[cp.delta_packs.len() - 2]
                };
                let prev_graph = graphs.get(prev_label).ok_or_else(|| {
                    format!(
                        "{}: Missing predecessor checkpoint {prev_label}",
                        path.display()
                    )
                })?;
                let expected_delta = expected_delta_pack(prev_graph, graph);
                check_delta_pack(plan, &pack_path, &expected_delta)?;
            } else {
                check_pack(plan, &store, &pack_path, graph, cp)?;
            }
        }
    }

    let genesis = graphs
        .remove("genesis")
        .ok_or("Missing genesis checkpoint")?;
    let workspace_id = format!("ket-ws-v1:{}", genesis.merkle_root_hex());
    let (frontier_index, final_graph) =
        history::check(audit_entries, state, keys, registry, genesis, &manifests)?;
    let has_v2 = audit_entries.iter().any(AuditLogEntry::is_v2);
    if plan.require_derived_packs && !has_v2 {
        if let Some((_, latest)) = manifests.iter().find(|(label, _)| label == "latest") {
            let v1_entries: Vec<ket_crypto::LogEntry> = audit_entries
                .iter()
                .filter_map(|e| match e {
                    AuditLogEntry::V1(v1) => Some(v1.clone()),
                    AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => None,
                })
                .collect();
            let v1_log = PatchLogStore::from_entries(dir.join("log.jsonl"), v1_entries);
            check_prefix_cache(plan, &checkpoints.join("latest.prefix"), &v1_log, state, latest)?;
        }
    }
    Ok((
        count,
        manifests.len(),
        workspace_id,
        frontier_index,
        final_graph,
    ))
}

fn check_prefix_cache(
    plan: &mut Plan,
    path: &Path,
    log: &PatchLogStore,
    state: Option<&WorkspaceState>,
    cp: &FrontierCheckpoint,
) -> Result<()> {
    let original = if exists(path)? {
        Some(read(path)?)
    } else {
        None
    };
    if let Some(data) = original.as_ref() {
        if let Err(e) = schema::current(data) {
            if e.is_data() && e.to_string().contains("schemaVersion") {
                return Err(format!("{}: {e}", path.display()));
            }
        }
    }
    if cp.log_entry_count == 0 {
        if original.is_some() || cp.prefix_cache_sha512.is_some() {
            return Err(format!(
                "Unexpected prefix cache for empty checkpoint {}",
                path.display()
            ));
        }
        return Ok(());
    }
    if original.is_none() && cp.prefix_cache_sha512.is_none() {
        return Ok(());
    }
    let ket_dir = path
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let sealed_pack = crate::log_pack::open_optional_log_pack(ket_dir)?;
    let sealed_count = sealed_pack
        .as_ref()
        .map_or(0, |p| p.entry_count.min(cp.log_entry_count));
    let sealed_sha512 = sealed_pack
        .as_ref()
        .filter(|_| sealed_count > 0)
        .map(|p| p.file_sha512_hex.clone());
    let empty = BTreeSet::new();
    let excised = state.map_or(&empty, |s| &s.track.excised_patch_ids);
    let mut canonical_prefix = String::new();
    let mut dag = CausalDag::default();
    let mut last_writer_by_node = BTreeMap::new();
    let mut registered_witnesses = WitnessIndex::default();
    let mut patch_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, entry) in log.entries[..cp.log_entry_count].iter().enumerate() {
        patch_index_by_id.insert(entry.patch.id.clone(), idx);
        if idx >= sealed_count {
            canonical_prefix.push_str(&schema::encode(entry)?);
            canonical_prefix.push('\n');
        }
        if !excised.contains(&entry.patch.id) {
            dag.record_committed(&entry.patch);
            registered_witnesses.apply_patch(&entry.patch);
            for op in &entry.patch.mutates {
                last_writer_by_node
                    .insert(op.target_node_id().to_string(), entry.patch.clone());
            }
        }
    }
    let tip_hash = log.entries[cp.log_entry_count - 1].entry_hash.clone();
    let history_hash = KetWorkspaceServer::prefix_hash(log, cp.log_entry_count, excised);
    let expected_indexed = CheckpointPrefixCache::from_state_with_indices(
        cp.frontier_id.clone(),
        cp.frontier_index,
        cp.merkle_root_hex.clone(),
        cp.log_entry_count,
        sealed_count,
        sealed_sha512.clone(),
        canonical_prefix.len(),
        hex::encode(Sha512::digest(canonical_prefix.as_bytes())),
        tip_hash.clone(),
        history_hash.clone(),
        &dag,
        &last_writer_by_node,
        &registered_witnesses,
        |pid| patch_index_by_id.get(pid).copied(),
    );
    let expected_legacy = CheckpointPrefixCache::from_state_with_indices(
        cp.frontier_id.clone(),
        cp.frontier_index,
        cp.merkle_root_hex.clone(),
        cp.log_entry_count,
        sealed_count,
        sealed_sha512,
        canonical_prefix.len(),
        hex::encode(Sha512::digest(canonical_prefix.as_bytes())),
        tip_hash,
        history_hash,
        &dag,
        &last_writer_by_node,
        &registered_witnesses,
        |_| None,
    );
    let expected_encoded = schema::encode(&expected_indexed)?;
    let expected_sha512 = hex::encode(Sha512::digest(expected_encoded.as_bytes()));
    let legacy_encoded = schema::encode(&expected_legacy)?;
    let legacy_sha512 = hex::encode(Sha512::digest(legacy_encoded.as_bytes()));
    if let Some(declared) = cp.prefix_cache_sha512.as_deref() {
        if declared != expected_sha512 && declared != legacy_sha512 {
            return Err("Checkpoint latest prefix cache digest disagrees with signed history".into());
        }
    }
    let repair_payload = if cp.prefix_cache_sha512.as_deref() == Some(legacy_sha512.as_str()) {
        legacy_encoded
    } else {
        expected_encoded
    };
    if let Some(data) = original.as_ref() {
        if let Ok(current) = schema::current(data) {
            let matches_value = serde_json::from_slice::<CheckpointPrefixCache>(data)
                .is_ok_and(|actual| actual == expected_indexed || actual == expected_legacy);
            let matches_digest = !current
                || cp
                    .prefix_cache_sha512
                    .as_deref()
                    .is_none_or(|declared| hex::encode(Sha512::digest(data)) == declared);
            if matches_value && matches_digest {
                if plan.migrate && !current {
                    let updated = schema::upgrade(std::str::from_utf8(data).map_err(io)?)?;
                    plan.replace(path, original, updated.into_bytes());
                }
                return Ok(());
            }
        }
    }
    if !plan.repair {
        return Err(format!(
            "Missing or inconsistent prefix cache {}. Run ket fsck --repair.",
            path.display()
        ));
    }
    plan.replace(path, original, repair_payload.into_bytes());
    Ok(())
}

fn inspect_object_packs(packs_dir: &Path, plan: &mut Plan) -> Result<usize> {
    if !exists(packs_dir)? || !packs_dir.is_dir() {
        return Err(format!("Invalid object packs directory {}", packs_dir.display()));
    }
    let mut count = 0usize;
    for path in children(packs_dir)? {
        if !exists(&path)? || !path.is_file() {
            return Err(format!("Invalid object pack entry {}", path.display()));
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if super::portability::is_temp_artifact_name(name) {
            if plan.repair {
                plan.remove(path);
                continue;
            }
            if !plan.require_derived_packs {
                continue;
            }
            return Err(format!(
                "Interrupted object pack temp file {}. Run ket fsck --repair.",
                path.display()
            ));
        }
        if path.extension().and_then(|s| s.to_str()) != Some("kpack") {
            return Err(format!("Unexpected object pack file {}", path.display()));
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid object pack filename {}", path.display()))?;
        if !is_valid_sha384_hex(stem) {
            return Err(format!("Invalid object pack SHA-384 name {}", path.display()));
        }
        count += verify_pack_exhaustive(&path, stem)?;
    }
    Ok(count)
}

fn graph_from_objects(
    store: &ContentObjectStore,
    cp: &FrontierCheckpoint,
) -> Result<SemanticGraph> {
    let loaded = store.load_nodes_for_headers(&cp.node_headers)?;
    let mut nodes = Vec::with_capacity(loaded.len());
    for (id, node) in loaded {
        let h = cp
            .node_headers
            .get(&id)
            .ok_or_else(|| format!("Missing node header for {id}"))?;
        if node.id != id
            || h.id != id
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
    store: &ContentObjectStore,
    path: &Path,
    graph: &SemanticGraph,
    cp: &FrontierCheckpoint,
) -> Result<()> {
    let original = if exists(path)? {
        Some(read(path)?)
    } else {
        None
    };
    if let Some(data) = original.as_ref() {
        match schema::current(data) {
            Err(e) if e.is_data() && e.to_string().contains("schemaVersion") => {
                return Err(format!("{}: {e}", path.display()));
            }
            Ok(current) => {
                if let Ok(pack_ref) = serde_json::from_slice::<CheckpointPackRef>(data) {
                    if pack_ref.merkle_root_hex == cp.merkle_root_hex {
                        if let Some(nodes) =
                            store.try_read_pack_ref_nodes(&pack_ref, Some(&cp.node_headers))
                        {
                            let all_match = nodes.len() == graph.nodes.len()
                                && nodes.iter().all(|n| {
                                    graph
                                        .get_node(&n.id)
                                        .is_some_and(|g| ContentObjectStore::stored_node(g) == **n)
                                });
                            if all_match {
                                if plan.migrate && !current {
                                    let updated =
                                        schema::upgrade(std::str::from_utf8(data).map_err(io)?)?;
                                    plan.replace(path, original, updated.into_bytes());
                                }
                                return Ok(());
                            }
                        }
                    }
                } else if let Ok(pack) = serde_json::from_slice::<CheckpointPack>(data) {
                    let expected_nodes: Vec<_> = graph
                        .nodes
                        .values()
                        .map(ContentObjectStore::stored_node)
                        .collect();
                    if pack.merkle_root_hex == cp.merkle_root_hex && pack.nodes == expected_nodes {
                        if plan.migrate && !current {
                            let updated =
                                schema::upgrade(std::str::from_utf8(data).map_err(io)?)?;
                            plan.replace(path, original, updated.into_bytes());
                        }
                        return Ok(());
                    }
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
    if let Some(pack_ref) = store.build_pack_ref_for_checkpoint(cp, graph)? {
        plan.replace(path, original, schema::encode(&pack_ref)?.into_bytes());
    } else {
        let expected = CheckpointPack {
            merkle_root_hex: cp.merkle_root_hex.clone(),
            nodes: graph
                .nodes
                .values()
                .map(ContentObjectStore::stored_node)
                .collect(),
        };
        plan.replace(path, original, schema::encode(&expected)?.into_bytes());
    }
    Ok(())
}

fn expected_delta_pack(prev: &SemanticGraph, next: &SemanticGraph) -> CheckpointDeltaPack {
    let mut upserted = Vec::new();
    let mut removed = Vec::new();
    for id in prev.diff_node_ids(next) {
        if let Some(node) = next.get_node(&id) {
            upserted.push(ContentObjectStore::stored_node(node));
        } else {
            removed.push(id);
        }
    }
    CheckpointDeltaPack {
        base_merkle_root_hex: prev.merkle_root_hex(),
        merkle_root_hex: next.merkle_root_hex(),
        upserted,
        removed,
    }
}

fn check_delta_pack(
    plan: &mut Plan,
    path: &Path,
    expected: &CheckpointDeltaPack,
) -> Result<()> {
    let original = if exists(path)? {
        Some(read(path)?)
    } else {
        None
    };
    if let Some(data) = original.as_ref() {
        match schema::current(data) {
            Err(e) if e.is_data() && e.to_string().contains("schemaVersion") => {
                return Err(format!("{}: {e}", path.display()));
            }
            Ok(current) => {
                if serde_json::from_slice::<CheckpointDeltaPack>(data)
                    .is_ok_and(|pack| pack == *expected)
                {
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
            "Missing or inconsistent delta pack {}. Run ket fsck --repair.",
            path.display()
        ));
    }
    plan.replace(path, original, schema::encode(expected)?.into_bytes());
    Ok(())
}

fn inspect_chunk_packs(
    packs_dir: &Path,
    manifest_hashes: &mut Vec<String>,
) -> Result<usize> {
    if !exists(packs_dir)? || !packs_dir.is_dir() {
        return Err(format!("Invalid chunk packs directory {}", packs_dir.display()));
    }
    let mut count = 0usize;
    for path in children(packs_dir)? {
        if !exists(&path)? || !path.is_file() {
            return Err(format!("Invalid chunk pack entry {}", path.display()));
        }
        if path.extension().and_then(|s| s.to_str()) != Some("kcpack") {
            return Err(format!("Unexpected chunk pack file {}", path.display()));
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid chunk pack filename {}", path.display()))?;
        validate_sha512_hex(stem)
            .map_err(|_| format!("Invalid chunk pack SHA-512 name {}", path.display()))?;
        let (entries, packed_manifests) = verify_chunk_pack_exhaustive(&path, stem)?;
        count += entries;
        manifest_hashes.extend(packed_manifests);
    }
    Ok(count)
}

fn inspect_chunk_store(
    chunk_store: &ChunkStore,
    verified_manifests: &mut BTreeMap<String, ChunkManifest>,
) -> Result<usize> {
    let chunks_dir = chunk_store.chunks_dir();
    let manifests_dir = chunk_store.manifests_dir();
    let packs_dir = chunk_store.packs_dir();
    let codecs = StorageCodecRegistry::default();
    let mut count = 0usize;
    let mut manifest_hashes = Vec::new();

    for entry in children(chunks_dir)? {
        if entry == manifests_dir {
            continue;
        }
        if entry == packs_dir {
            count += inspect_chunk_packs(packs_dir, &mut manifest_hashes)?;
            continue;
        }
        if !exists(&entry)? || !entry.is_dir() {
            return Err(format!("Invalid chunk shard {}", entry.display()));
        }
        for path in children(&entry)? {
            let data = read(&path)?;
            let hash = sha512_hex(&data);
            let expected = chunk_store.chunk_path(&hash)?;
            if path != expected {
                return Err(format!("SHA-512 chunk mismatch at {}", path.display()));
            }
            count += 1;
        }
    }

    if exists(manifests_dir)? {
        if !manifests_dir.is_dir() {
            return Err(format!(
                "Invalid chunk manifests directory {}",
                manifests_dir.display()
            ));
        }
        for shard in children(manifests_dir)? {
            if !exists(&shard)? || !shard.is_dir() {
                return Err(format!("Invalid chunk manifest shard {}", shard.display()));
            }
            for path in children(&shard)? {
                let data = read(&path)?;
                let hash = sha512_hex(&data);
                let expected = chunk_store.manifest_path(&hash)?;
                if path != expected {
                    return Err(format!(
                        "SHA-512 chunk manifest mismatch at {}",
                        path.display()
                    ));
                }
                manifest_hashes.push(hash);
                count += 1;
            }
        }
    }

    manifest_hashes.sort();
    manifest_hashes.dedup();
    for hash in manifest_hashes {
        let manifest = chunk_store
            .verify_manifest_and_chain(&hash, &codecs)
            .map_err(|e| format!("Chunk manifest {hash} failed verification: {e}"))?;
        verified_manifests.insert(hash, manifest);
    }

    Ok(count)
}

fn verify_blob_ref_reachability(
    blob_ref: &BlobRef,
    verified_manifests: &BTreeMap<String, ChunkManifest>,
    context: &str,
) -> Result<()> {
    blob_ref
        .validate()
        .map_err(|e| format!("Invalid BlobRef in {context}: {e}"))?;
    let manifest_hash = blob_ref
        .chunk_manifest
        .as_deref()
        .ok_or_else(|| format!("BlobRef in {context} missing chunk_manifest address"))?;
    let manifest = verified_manifests.get(manifest_hash).ok_or_else(|| {
        format!("Unreachable BlobRef chunk manifest {manifest_hash} referenced by {context}")
    })?;
    manifest
        .verify_matches_blob_ref(manifest_hash, blob_ref)
        .map_err(|e| format!("BlobRef mismatch in {context}: {e}"))
}
