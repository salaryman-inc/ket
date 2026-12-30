//! End-to-end tests for pointer-only `BlobRef`s, cryptographic Merkle/signature binding,
//! legacy `\0ket-blob:sha384:` backward compatibility, stable creation asset `NodeId`s and
//! move+edit algebraic commutation, lazy/selective lens hydration, and `ket fsck` validation.

use ket_core::{
    apply_patch_set, classify_op_pair, CausalPatch, GraphOp, MerkleValue, NodeId, NodeKind,
    PairRelation, SemanticNode,
};
use ket_crypto::{sign_patch, verify_patch_signature, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    human_lens_status, hydrate_lens_asset, hydrate_lens_cone, init_ket_workspace_in,
    land_human_lens, open_human_lens, open_human_lens_with_mode, remote, sync_human_lens,
    workspace::maintenance::fsck, KetWorkspaceServer, LensMaterializationMode, McpProfile,
};
use ket_lang::{encode_legacy_binary_asset_body, sha512_hex, LEGACY_BLOB_PREFIX};
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
use std::fs;

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x517c_c1b7_2722_0a95;
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let b = s.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    buf
}

#[test]
fn new_binary_patches_never_embed_base64_and_bind_blobref_into_merkle_and_mldsa87() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    let initial_bin = pseudo_random(256 * 1024, 1);
    fs::write(root.join("sprite.png"), &initial_bin).unwrap();
    fs::write(root.join("app.ts"), "export const x = 1;\n").unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    ws.set_custom_verifier(Some(std::sync::Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();

    let mut updated_bin = initial_bin;
    updated_bin[1024..1040].fill(0xEE);
    fs::write(lens.path().join("sprite.png"), &updated_bin).unwrap();
    let (patches, _, _) = land_human_lens(lens.path(), &mut ws, "dev", "update sprite").unwrap();
    assert_eq!(patches.len(), 1);

    let log_raw = fs::read_to_string(root.join(".ket/log.jsonl")).unwrap();
    assert!(
        !log_raw.contains(LEGACY_BLOB_PREFIX),
        "new log entries must never contain legacy inline blob prefix"
    );
    assert!(
        log_raw.len() < 16 * 1024,
        "log.jsonl must store compact pointer-only BlobRef metadata, got {} bytes",
        log_raw.len()
    );
    let pack_len = fs::metadata(root.join(".ket/checkpoints/latest.pack"))
        .unwrap()
        .len();
    assert!(
        pack_len < 16 * 1024,
        "checkpoint pack must remain compact without binary payloads, got {pack_len} bytes"
    );

    let asset = ws.repo.graph.find_asset_by_path("sprite.png").unwrap().clone();
    assert!(asset.body.is_empty());
    let blob_ref = asset.blob_ref.as_ref().expect("asset must have BlobRef");
    assert_eq!(blob_ref.sha512, sha512_hex(&updated_bin));
    assert_eq!(ws.read_asset_bytes(&asset).unwrap(), updated_bin);

    let orig_digest = asset.merkle_digest();
    let mut tampered_sha = asset.clone();
    tampered_sha.blob_ref.as_mut().unwrap().sha512 = "0".repeat(128);
    assert_ne!(
        orig_digest,
        tampered_sha.merkle_digest(),
        "BlobRef.sha512 must be bound into SemanticNode merkle_digest"
    );

    let mut tampered_tree = asset.clone();
    tampered_tree.blob_ref.as_mut().unwrap().tree_root = "f".repeat(128);
    assert_ne!(
        orig_digest,
        tampered_tree.merkle_digest(),
        "BlobRef.tree_root must be bound into SemanticNode merkle_digest"
    );

    let mut signed_patch = ws.log.entries[0].patch.clone();
    assert!(verify_patch_signature(&signed_patch, &dev_key));
    match &mut signed_patch.mutates[0] {
        GraphOp::MutateBody {
            new_blob_ref: Some(ref mut br),
            ..
        } => {
            br.tree_root = "a".repeat(128);
        }
        other => panic!("expected MutateBody with new_blob_ref, got {other:?}"),
    }
    assert!(
        !verify_patch_signature(&signed_patch, &dev_key),
        "tampering BlobRef.tree_root must invalidate ML-DSA-87 patch signature"
    );
    assert!(fsck(root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn concurrent_asset_move_and_byte_edit_commute_with_stable_creation_node_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    let bytes_v1 = pseudo_random(128 * 1024, 11);
    fs::write(root.join("icons_old.bin"), &bytes_v1).unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let asset = ws.repo.graph.find_asset_by_path("icons_old.bin").unwrap().clone();
    let stable_id = asset.id;

    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
    fs::rename(
        lens.path().join("icons_old.bin"),
        lens.path().join("icons_moved.bin"),
    )
    .unwrap();
    let (landed, _, _) = land_human_lens(lens.path(), &mut ws, "dev", "rename asset").unwrap();
    assert_eq!(landed.len(), 1);
    let moved_asset = ws.repo.graph.find_asset_by_path("icons_moved.bin").unwrap();
    assert_eq!(
        moved_asset.id, stable_id,
        "moving an asset through human lens must preserve its stable creation NodeId"
    );
    assert_eq!(ws.read_asset_bytes(moved_asset).unwrap(), bytes_v1);
    assert!(ws.repo.graph.find_asset_by_path("icons_old.bin").is_none());

    let bytes_v2 = pseudo_random(128 * 1024, 22);
    let blob_ref_v2 = ws
        .object_store
        .chunk_store()
        .ingest_bytes(
            &bytes_v2,
            "application/octet-stream",
            Some("icons_moved.bin"),
            moved_asset.blob_ref.as_deref(),
            &ket_lang::StorageCodecRegistry::default(),
        )
        .unwrap();

    let move_op = GraphOp::MoveNode {
        node_id: stable_id.clone(),
        target_module: "__assets__".into(),
        target_file_path: Some("assets/icons_final.bin".into()),
    };
    let edit_op = GraphOp::MutateBody {
        node_id: stable_id.clone(),
        new_body: String::new(),
        new_edges: vec![],
        new_symbol_spans: Some(vec![]),
        new_blob_ref: Some(blob_ref_v2.clone()),
    };
    assert_eq!(classify_op_pair(&move_op, &edit_op), PairRelation::Commutes);
    assert_eq!(classify_op_pair(&edit_op, &move_op), PairRelation::Commutes);

    let mut patch_move = CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_move".into(),
        author: "dev".into(),
        intent: "move binary".into(),
        goal_id: None,
        base_frontier: ws.repo.frontier_id(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![move_op],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    let mut patch_edit = CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_edit".into(),
        author: "dev".into(),
        intent: "edit binary".into(),
        goal_id: None,
        base_frontier: ws.repo.frontier_id(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![edit_op],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    sign_patch(&mut patch_move, &dev_key).unwrap();
    sign_patch(&mut patch_edit, &dev_key).unwrap();

    let order_ab = apply_patch_set(&ws.repo.graph, &[patch_move.clone(), patch_edit.clone()]);
    let order_ba = apply_patch_set(&ws.repo.graph, &[patch_edit, patch_move]);
    assert!(order_ab.superpositions.is_empty() && order_ab.structural_conflicts.is_empty());
    assert!(order_ba.superpositions.is_empty() && order_ba.structural_conflicts.is_empty());
    assert_eq!(
        order_ab.graph.merkle_root_hex(),
        order_ba.graph.merkle_root_hex(),
        "concurrent asset move and binary edit must converge to identical Merkle root"
    );
    let final_node = order_ab.graph.get_node(&stable_id).unwrap();
    assert_eq!(
        final_node.file_path.as_deref(),
        Some("assets/icons_final.bin")
    );
    assert_eq!(final_node.blob_ref.as_deref(), Some(&blob_ref_v2));
}

#[test]
fn lazy_and_selective_lens_materialization_hydrates_binaries_on_demand() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key_home = tempfile::tempdir().unwrap();
    init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    let bin_a = pseudo_random(180 * 1024, 31);
    let bin_b = pseudo_random(180 * 1024, 32);
    fs::write(root.join("src.ts"), "export const ok = true;\n").unwrap();
    fs::write(root.join("a.bin"), &bin_a).unwrap();
    fs::write(root.join("b.bin"), &bin_b).unwrap();

    let ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    let node_a_id: NodeId = ws.repo.graph.find_asset_by_path("a.bin").unwrap().id.clone();

    let lazy_lens = tempfile::tempdir().unwrap();
    let manifest = open_human_lens_with_mode(
        &ws.registry,
        &ws.repo.graph,
        lazy_lens.path(),
        "F0",
        &LensMaterializationMode::Lazy,
    )
    .unwrap();
    assert!(lazy_lens.path().join("src.ts").exists());
    assert!(
        !lazy_lens.path().join("a.bin").exists() && !lazy_lens.path().join("b.bin").exists(),
        "Lazy lens must not eagerly materialize binary BlobRef assets on disk"
    );
    assert_eq!(manifest.lazy_assets.len(), 2);

    let (_, dirty) = human_lens_status(lazy_lens.path()).unwrap();
    assert!(
        dirty.is_empty(),
        "Dehydrated lazy binary assets must not appear as deletions: {dirty:?}"
    );

    let cone: BTreeSet<NodeId> = std::iter::once(node_a_id).collect();
    let hydrated = hydrate_lens_cone(&ws.repo.graph, lazy_lens.path(), root, &cone).unwrap();
    assert_eq!(hydrated, vec!["a.bin"]);
    assert_eq!(fs::read(lazy_lens.path().join("a.bin")).unwrap(), bin_a);
    assert!(
        !lazy_lens.path().join("b.bin").exists(),
        "b.bin outside dirty cone must remain lazy"
    );

    assert!(hydrate_lens_asset(lazy_lens.path(), root, "b.bin").unwrap());
    assert_eq!(fs::read(lazy_lens.path().join("b.bin")).unwrap(), bin_b);
    let (_, dirty_after) = human_lens_status(lazy_lens.path()).unwrap();
    assert!(dirty_after.is_empty());

    let (updated, preserved) = sync_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lazy_lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    assert!(updated.is_empty() && preserved.is_empty());
}

#[test]
fn fsck_validates_chunks_manifests_delta_chains_and_blobref_reachability() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key_home = tempfile::tempdir().unwrap();
    init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    let mut payload = pseudo_random(300 * 1024, 55);
    fs::write(root.join("data.bin"), &payload).unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
    for offset in (0..payload.len()).step_by(32 * 1024) {
        payload[offset] = payload[offset].wrapping_add(1);
    }
    fs::write(lens.path().join("data.bin"), &payload).unwrap();
    land_human_lens(lens.path(), &mut ws, "dev", "delta edit").unwrap();

    let asset = ws.repo.graph.find_asset_by_path("data.bin").unwrap().clone();
    let blob_ref = asset.blob_ref.as_ref().unwrap();
    let mf_hash = blob_ref.chunk_manifest.as_deref().unwrap().to_string();
    let mf = ws
        .object_store
        .chunk_store()
        .get_manifest_verified(&mf_hash)
        .unwrap();
    let chunk_hash = mf.referenced_chunks()[0].clone();
    let chunk_path = ws.object_store.chunk_store().chunk_path(&chunk_hash).unwrap();
    let manifest_path = ws.object_store.chunk_store().manifest_path(&mf_hash).unwrap();
    drop(ws);

    assert!(fsck(root, false, None).unwrap().starts_with("OK."));

    let orig_chunk = fs::read(&chunk_path).unwrap();
    let mut bad_chunk = orig_chunk.clone();
    bad_chunk[0] ^= 0xFF;
    fs::write(&chunk_path, &bad_chunk).unwrap();
    let err = fsck(root, false, None).unwrap_err();
    assert!(
        err.contains("SHA-512 chunk mismatch"),
        "expected SHA-512 chunk corruption error, got: {err}"
    );
    fs::write(&chunk_path, &orig_chunk).unwrap();
    assert!(fsck(root, false, None).unwrap().starts_with("OK."));

    let orig_manifest = fs::read(&manifest_path).unwrap();
    fs::remove_file(&manifest_path).unwrap();
    let err_missing = fsck(root, false, None).unwrap_err();
    assert!(
        err_missing.contains("Unreachable BlobRef"),
        "expected unreachable BlobRef error, got: {err_missing}"
    );
    fs::write(&manifest_path, &orig_manifest).unwrap();
    assert!(fsck(root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn legacy_sha384_inline_blob_checkpoints_and_logs_remain_backward_compatible() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    fs::write(root.join("README.md"), "# legacy compat\n").unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let legacy_bytes = vec![0x00, 0xFF, 0xAA, 0x55, 0x10, 0x20];
    let legacy_sha384 = hex::encode(Sha384::digest(&legacy_bytes));
    let legacy_body = encode_legacy_binary_asset_body(&legacy_bytes);
    let legacy_node = SemanticNode {
        id: "asset_legacy0001".into(),
        module: "__assets__".into(),
        kind: NodeKind::Asset,
        name: "legacy.bin".into(),
        language: "asset".into(),
        file_path: Some("legacy.bin".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: ket_core::Contract {
            signature: "asset".into(),
            behavior_tags: vec!["opaque_asset".into()],
            signature_spans: vec![],
        },
        body: legacy_body,
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };

    ws.land_ops_patch_with_signer(
        "dev",
        "legacy inline blob patch",
        "F0".into(),
        vec![],
        vec![GraphOp::AddNode { node: legacy_node }],
        Some(&dev_key),
    )
    .unwrap();

    let remote_dir = tempfile::tempdir().unwrap();
    remote::push(&ws, remote_dir.path()).unwrap();

    let legacy_bin_path = root
        .join(".ket/objects")
        .join(&legacy_sha384[..2])
        .join(format!("{legacy_sha384}.bin"));
    assert_eq!(fs::read(&legacy_bin_path).unwrap(), legacy_bytes);
    drop(ws);

    assert!(fsck(root, false, None).unwrap().starts_with("OK."));

    let reopened = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let loaded = reopened.repo.graph.find_asset_by_path("legacy.bin").unwrap();
    assert!(loaded.blob_ref.is_none());
    assert_eq!(ket_lang::asset_bytes(loaded).unwrap(), legacy_bytes);
    assert_eq!(reopened.read_asset_bytes(loaded).unwrap(), legacy_bytes);

    let replica_dir = tempfile::tempdir().unwrap();
    let mut replica = KetWorkspaceServer::new(replica_dir.path(), None, McpProfile::Full).unwrap();
    replica
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica.policies.insert(
        "dev".into(),
        CapabilityPolicy::operator_full(),
    );
    remote::pull(&mut replica, remote_dir.path()).unwrap();
    let pulled = replica.repo.graph.find_asset_by_path("legacy.bin").unwrap();
    assert_eq!(replica.read_asset_bytes(pulled).unwrap(), legacy_bytes);

    let dummy_kp = ActorKeyPair::generate("unused").unwrap();
    assert!(!dummy_kp.public_key_b64.is_empty());
}

#[test]
fn filesystem_remote_transfers_only_changed_chunks_on_small_binary_edit() {
    let src_dir = tempfile::tempdir().unwrap();
    let remote_dir = tempfile::tempdir().unwrap();
    let replica_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) =
        init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();

    let mut payload = pseudo_random(3 * 1024 * 1024, 777);
    fs::write(src_dir.path().join("weights.bin"), &payload).unwrap();
    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());

    let first_push = remote::push(&ws, remote_dir.path()).unwrap();
    assert!(first_push.uploaded_chunks >= 4);

    let mut replica =
        KetWorkspaceServer::new(replica_dir.path(), None, McpProfile::Full).unwrap();
    replica
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica
        .policies
        .insert("dev".into(), CapabilityPolicy::operator_full());
    remote::pull(&mut replica, remote_dir.path()).unwrap();

    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
    let mid = payload.len() / 2;
    for b in &mut payload[mid..mid + 64] {
        *b ^= 0x5A;
    }
    fs::write(lens.path().join("weights.bin"), &payload).unwrap();
    land_human_lens(lens.path(), &mut ws, "dev", "patch 64 bytes in 3 MiB file").unwrap();

    let inc_push = remote::push(&ws, remote_dir.path()).unwrap();
    assert!(
        inc_push.uploaded_chunks <= 2,
        "expected <= 2 uploaded chunks for 64-byte edit, got {}",
        inc_push.uploaded_chunks
    );
    assert!(
        inc_push.transferred_chunk_bytes < 1_500_000,
        "incremental push transferred too many bytes: {}",
        inc_push.transferred_chunk_bytes
    );

    let inc_pull = remote::pull(&mut replica, remote_dir.path()).unwrap();
    assert!(
        inc_pull.downloaded_chunks <= 2,
        "expected <= 2 downloaded chunks on replica, got {}",
        inc_pull.downloaded_chunks
    );
    let pulled_node = replica
        .repo
        .graph
        .find_asset_by_path("weights.bin")
        .unwrap();
    assert_eq!(replica.read_asset_bytes(pulled_node).unwrap(), payload);
}
