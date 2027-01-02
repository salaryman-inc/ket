//! Correctness, crash recovery, tamper detection, confidentiality isolation, GC,
//! and old-workspace compatibility tests for packed object & checkpoint persistence.

use ket_core::{
    ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeKind,
    SecretMetadata, SecretValueKind, SemanticGraph, SemanticNode,
};
use ket_daemon::gc::{run_local_gc, GcOptions};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens, open_human_lens, ContentObjectStore,
    KetWorkspaceServer, McpProfile,
};
use ket_lang::{encode_legacy_binary_asset_body, sha512_hex, StorageCodecRegistry};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn synthetic_public_nodes(count: usize) -> Vec<SemanticNode> {
    (0..count)
        .map(|i| SemanticNode {
            id: format!("fn_mod{}_{i:04}", i / 32),
            module: format!("mod{}", i / 32).into(),
            kind: NodeKind::Function,
            name: format!("compute_{i:04}"),
            language: "py".into(),
            file_path: Some(format!("src/mod{}.py", i / 32).into()),
            directive: None,
            order_rank: Some((i as i64 + 1) * 10),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("def compute_{i:04}(x: int) -> int"),
                behavior_tags: if i % 7 == 0 {
                    vec!["pure".into(), "fast".into()]
                } else {
                    vec![]
                },
                signature_spans: vec![],
            },
            body: format!("def compute_{i:04}(x: int) -> int:\n    return x + {i}\n"),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        })
        .collect()
}

fn find_kpacks(root: &Path) -> Vec<PathBuf> {
    let packs_dir = root.join(".ket/objects/packs");
    if !packs_dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(packs_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("kpack"))
        .collect();
    out.sort();
    out
}

fn count_loose_json_blobs(root: &Path) -> usize {
    let objects_dir = root.join(".ket/objects");
    let mut count = 0usize;
    if !objects_dir.is_dir() {
        return 0;
    }
    for entry in fs::read_dir(objects_dir).unwrap().flatten() {
        let p = entry.path();
        let name = entry.file_name();
        if !p.is_dir() || name == "chunks" || name == "packs" {
            continue;
        }
        for file in fs::read_dir(p).unwrap().flatten() {
            if file.path().extension().and_then(|s| s.to_str()) == Some("json") {
                count += 1;
            }
        }
    }
    count
}

fn create_large_project(root: &Path, num_files: usize, fns_per_file: usize, num_bins: usize) {
    fs::create_dir_all(root).unwrap();
    for file_idx in 0..num_files {
        let mut src = String::new();
        for fn_idx in 0..fns_per_file {
            let _ = writeln!(
                src,
                "def get_item_{file_idx}_{fn_idx}(v):\n    return v + {fn_idx}\n"
            );
        }
        fs::write(root.join(format!("mod_{file_idx:03}.py")), src).unwrap();
    }
    for bin_idx in 0..num_bins {
        let mut bytes = vec![0x00u8; 2048];
        for (i, b) in bytes.iter_mut().enumerate().skip(1) {
            *b = ((bin_idx * 41 + i * 13) & 0xff) as u8;
        }
        fs::write(root.join(format!("asset_{bin_idx:02}.bin")), bytes).unwrap();
    }
}

#[test]
fn packed_large_workspace_creation_manifest_parity_subset_delta_reopen_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_large_project(&root, 120, 18, 12);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let expected_nodes = 120 * 18 + 12;
    assert_eq!(ws.repo.graph.nodes.len(), expected_nodes);
    let genesis_root = ws.repo.graph.merkle_root_hex();
    let genesis_ws_id = ws.workspace_id();

    let packs = find_kpacks(&root);
    assert_eq!(packs.len(), 1, "expected exactly 1 genesis .kpack");
    assert_eq!(
        count_loose_json_blobs(&root),
        0,
        "public genesis nodes above threshold should be packed, not written as loose files"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&packs[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".kpack permissions must be 0o600");
    }

    let genesis_pack_bytes = fs::read(root.join(".ket/checkpoints/genesis.pack")).unwrap();
    assert!(
        genesis_pack_bytes.len() < 4096,
        "genesis.pack must be a compact PackRef, got {} bytes",
        genesis_pack_bytes.len()
    );

    let raw_manifest = fs::read(root.join(".ket/checkpoints/genesis.json")).unwrap();
    assert!(
        raw_manifest.starts_with(b"KETCP1\0\0"),
        "large base genesis.json should use compact KETCP1 encoding"
    );
    let cp = ws
        .object_store
        .load_named_checkpoint("genesis")
        .unwrap()
        .unwrap();
    let canonical_manifest = ket_crypto::schema::encode(&cp).unwrap();
    assert!(
        raw_manifest.len() * 3 < canonical_manifest.len(),
        "compact KETCP1 manifest ({} bytes) must be >3x smaller than canonical JSON ({} bytes)",
        raw_manifest.len(),
        canonical_manifest.len()
    );
    assert_eq!(cp.node_headers.len(), expected_nodes);
    for (id, header) in &cp.node_headers {
        let node = ws.repo.graph.get_node(id).unwrap();
        assert_eq!(header.id, node.id);
        assert_eq!(header.module, node.module);
        assert_eq!(header.name, node.name);
        assert_eq!(header.kind, node.kind);
        assert_eq!(header.language, node.language);
        assert_eq!(header.contract_hash, ket_core::hash_contract(&node.contract));
    }

    {
        let mut metadata_only = cp.clone();
        metadata_only.node_headers.clear();
        let hydrated = ws.object_store.hydrate_graph(&metadata_only).unwrap();
        assert_eq!(hydrated.merkle_root_hex(), genesis_root);
        assert_eq!(hydrated.nodes.len(), expected_nodes);
    }

    let target_ids = vec![
        cp.node_headers.keys().next().unwrap().clone(),
        cp.node_headers.keys().nth(expected_nodes / 2).unwrap().clone(),
        cp.node_headers.keys().last().unwrap().clone(),
    ];
    let subset = ws.object_store.hydrate_subset(&cp, &target_ids).unwrap();
    assert_eq!(subset.nodes.len(), 3);
    for id in &target_ids {
        assert_eq!(
            subset.get_node(id).unwrap().body,
            ws.repo.graph.get_node(id).unwrap().body
        );
    }

    let search = ws
        .call_tool("ket_search", &json!({"query": "get_item_0_0", "limit": 5}))
        .unwrap();
    assert_eq!(search["ok"], true, "{search}");
    assert!(search["count"].as_u64().unwrap_or(0) >= 1);
    let sym = search["matches"][0]["symbol"].as_str().unwrap().to_string();
    let read = ws.call_tool("ket_read", &json!({"symbol": sym})).unwrap();
    assert_eq!(read["ok"], true, "{read}");

    let asset = ws
        .repo
        .graph
        .find_asset_by_path("asset_05.bin")
        .unwrap()
        .clone();
    assert_eq!(
        sha512_hex(&ws.read_asset_bytes(&asset).unwrap()),
        asset.blob_ref.as_ref().unwrap().sha512
    );

    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
    let edited = fs::read_to_string(lens.path().join("mod_000.py"))
        .unwrap()
        .replacen("return v + 0", "return v + 42", 1);
    fs::write(lens.path().join("mod_000.py"), edited).unwrap();
    ws.set_custom_verifier(Some(std::sync::Arc::new(|_, _| {
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let (patches, _, _) = land_human_lens(lens.path(), &mut ws, "dev", "update F1").unwrap();
    assert_eq!(patches.len(), 1);
    let f1_root = ws.repo.graph.merkle_root_hex();
    assert_ne!(f1_root, genesis_root);
    drop(ws);

    let fsck_ok = fsck(&root, false, None).unwrap();
    assert!(fsck_ok.starts_with("OK."), "{fsck_ok}");

    let reopened = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(reopened.workspace_id(), genesis_ws_id);
    assert_eq!(reopened.genesis_graph.merkle_root_hex(), genesis_root);
    assert_eq!(reopened.repo.graph.merkle_root_hex(), f1_root);
    assert_eq!(reopened.repo.frontier_id(), "F1");
}

#[test]
fn packed_workspace_interrupted_writes_and_crash_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_large_project(&root, 120, 18, 6);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let ket_dir = root.join(".ket");
    let stale_obj = ket_dir.join(".staging-objects-interrupted");
    let stale_chunk = ket_dir.join(".staging-chunks-interrupted");
    fs::create_dir_all(&stale_obj).unwrap();
    fs::create_dir_all(&stale_chunk).unwrap();
    fs::write(stale_obj.join("half"), b"truncated").unwrap();
    fs::write(stale_chunk.join("half"), b"truncated").unwrap();

    let ws1 = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let expected_root = ws1.repo.graph.merkle_root_hex();
    assert!(!stale_obj.exists(), "stale object staging dir must be swept");
    assert!(!stale_chunk.exists(), "stale chunk staging dir must be swept");
    drop(ws1);

    let genesis_json = ket_dir.join("checkpoints/genesis.json");
    let genesis_pack = ket_dir.join("checkpoints/genesis.pack");
    fs::remove_file(&genesis_json).unwrap();
    fs::remove_file(&genesis_pack).unwrap();

    let ws2 = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(ws2.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(
        find_kpacks(&root).len(),
        1,
        "recovering after interrupted publish after pack write must deduplicate existing .kpack"
    );
    drop(ws2);
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let original_pack = fs::read(&genesis_pack).unwrap();
    fs::remove_file(&genesis_pack).unwrap();

    let store = ContentObjectStore::open(&root).unwrap();
    let cp = store.load_named_checkpoint("genesis").unwrap().unwrap();
    let hydrated_fallback = store.hydrate_graph(&cp).unwrap();
    assert_eq!(hydrated_fallback.merkle_root_hex(), expected_root);

    let err = fsck(&root, false, None).unwrap_err();
    assert!(err.contains("pack"), "fsck must flag missing pack: {err}");
    let repaired = fsck(&root, true, None).unwrap();
    assert!(repaired.starts_with("OK."), "{repaired}");
    assert_eq!(
        fs::read(&genesis_pack).unwrap(),
        original_pack,
        "fsck --repair must reconstruct compact CheckpointPackRef"
    );
}

#[test]
fn packed_workspace_tamper_truncation_symlink_and_future_schema_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_large_project(&root, 120, 18, 2);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    let cp = ws
        .object_store
        .load_named_checkpoint("genesis")
        .unwrap()
        .unwrap();
    let sample_hash = cp.node_headers.values().next().unwrap().blob_hash.clone();
    drop(ws);

    let packs = find_kpacks(&root);
    assert_eq!(packs.len(), 1);
    let pack_path = &packs[0];
    let original_kpack = fs::read(pack_path).unwrap();

    let mut tampered = original_kpack.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(pack_path, &tampered).unwrap();
    let store = ContentObjectStore::open(&root).unwrap();
    assert!(
        store.hydrate_graph(&cp).is_err(),
        "tampered .kpack must fail closed on hydrate_graph"
    );
    assert!(
        fsck(&root, true, None).is_err(),
        "fsck --repair must refuse to repair corrupt authoritative .kpack"
    );
    assert_eq!(
        fs::read(pack_path).unwrap(),
        tampered,
        "fsck --repair must not silently overwrite corrupt .kpack"
    );

    let mut future_ver = original_kpack.clone();
    future_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(pack_path, &future_ver).unwrap();
    let err = fsck(&root, false, None).unwrap_err();
    assert!(
        err.contains("schemaVersion") && err.contains("Upgrade"),
        "future .kpack schemaVersion must fail closed: {err}"
    );
    let lookup_err = ContentObjectStore::open(&root)
        .unwrap()
        .get_node_blob(&sample_hash)
        .unwrap_err();
    assert!(
        lookup_err.contains("schemaVersion") && lookup_err.contains("Upgrade"),
        "get_node_blob must fail closed on future .kpack schemaVersion: {lookup_err}"
    );

    let truncated = &original_kpack[..original_kpack.len() / 2];
    fs::write(pack_path, truncated).unwrap();
    assert!(fsck(&root, false, None).is_err());

    fs::write(pack_path, &original_kpack).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let genesis_pack = root.join(".ket/checkpoints/genesis.pack");
    let orig_pack_ref = fs::read_to_string(&genesis_pack).unwrap();
    let future_pack_ref = orig_pack_ref.replacen("\"schemaVersion\":1", "\"schemaVersion\":99", 1);
    assert_ne!(orig_pack_ref, future_pack_ref);
    fs::write(&genesis_pack, &future_pack_ref).unwrap();
    let ref_err = fsck(&root, false, None).unwrap_err();
    assert!(
        ref_err.contains("schemaVersion") && ref_err.contains("Upgrade"),
        "future CheckpointPackRef schemaVersion must fail closed: {ref_err}"
    );
    fs::write(&genesis_pack, &orig_pack_ref).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("evil.kpack");
        fs::write(&target, &original_kpack).unwrap();
        let link = root
            .join(".ket/objects/packs")
            .join(format!("{}.kpack", "a".repeat(96)));
        symlink(&target, &link).unwrap();
        let sym_err = fsck(&root, false, None).unwrap_err();
        assert!(
            sym_err.contains("symlink"),
            "fsck must refuse symlinks in .ket/objects/packs: {sym_err}"
        );
        fs::remove_file(&link).unwrap();
    }

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn packed_workspace_keeps_confidential_and_secret_nodes_loose_and_supports_gc() {
    let dir = tempfile::tempdir().unwrap();
    let store = ContentObjectStore::open(dir.path()).unwrap();

    let mut nodes = synthetic_public_nodes(2100);
    let secret_node = SemanticNode {
        id: "secret_api_key".into(),
        module: "__secrets__".into(),
        kind: NodeKind::Secret,
        name: "API_KEY".into(),
        language: "secret".into(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: "secret API_KEY".into(),
            behavior_tags: vec!["secret".into()],
            signature_spans: vec![],
        },
        body: String::new(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: Some(Box::new(SecretMetadata {
            key_name: "API_KEY".into(),
            value_kind: SecretValueKind::Secret,
            scope_id: "secrets/prod".into(),
            required_envs: vec!["prod".into()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: None,
            encrypted_values: BTreeMap::new(),
        })),
        confidentiality: None,
        source_layout: None,
    };
    let confidential_node = SemanticNode {
        id: "fn_priv_algo".into(),
        module: "priv".into(),
        kind: NodeKind::Function,
        name: "algo".into(),
        language: "py".into(),
        file_path: Some("priv.py".into()),
        directive: None,
        order_rank: Some(1),
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: "def algo() -> int".into(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: String::new(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(ConfidentialityEnvelope {
            mode: ConfidentialityMode::BodyOnly,
            scope_id: "scope/ip".into(),
            envelope: EncryptedEnvValue {
                version: 1,
                algorithm: "AES-256-GCM".into(),
                workspace_id: "ket-ws-v1:test".into(),
                node_id: "fn_priv_algo".into(),
                patch_id: "p_1".into(),
                scope_id: "scope/ip".into(),
                dek_epoch: 1,
                contract_hash: "0".repeat(96),
                author: "admin".into(),
                nonce_b64: "AAAAAAAAAAAAAAAA".into(),
                ciphertext_b64: "AAAA".into(),
                envelope_sha512: "0".repeat(128),
                signature: None,
                updated_at_unix: 1000,
            },
        })),
        source_layout: None,
    };
    nodes.push(secret_node);
    nodes.push(confidential_node);

    let legacy_bytes = vec![0x00, 0x10, 0x20, 0x30, 0x40];
    nodes.push(SemanticNode {
        id: "asset_legacy_packed".into(),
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
        contract: Contract {
            signature: "asset".into(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: encode_legacy_binary_asset_body(&legacy_bytes),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    });

    let graph = SemanticGraph::new(nodes);
    let stats = store
        .write_named_checkpoint("genesis", "F0", 0, 0, &graph)
        .unwrap();
    assert_eq!(stats.total_nodes, 2103);
    assert_eq!(find_kpacks(dir.path()).len(), 1);
    assert_eq!(
        count_loose_json_blobs(dir.path()),
        2,
        "only the 2 confidential/secret nodes may be loose blobs"
    );

    let loose_blob_path = |hash: &str| {
        dir.path()
            .join(".ket/objects")
            .join(&hash[..2])
            .join(format!("{hash}.json"))
    };
    let cp = store.load_named_checkpoint("genesis").unwrap().unwrap();
    assert!(
        loose_blob_path(&cp.node_headers["secret_api_key"].blob_hash).is_file(),
        "secret node must be stored as a loose object for individual shredding"
    );
    assert!(
        loose_blob_path(&cp.node_headers["fn_priv_algo"].blob_hash).is_file(),
        "confidential node must be stored as a loose object for individual shredding"
    );

    let hydrated = store.hydrate_graph(&cp).unwrap();
    assert_eq!(hydrated.merkle_root_hex(), graph.merkle_root_hex());
    assert_eq!(
        store
            .read_asset_bytes(hydrated.get_node("asset_legacy_packed").unwrap())
            .unwrap(),
        legacy_bytes
    );

    let dedup = store
        .write_named_checkpoint("genesis", "F0", 0, 0, &graph)
        .unwrap();
    assert_eq!(dedup.new_blobs_written, 0);
    assert_eq!(dedup.deduplicated_blobs, 2103);

    let gc_live = run_local_gc(
        dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 0,
            now_unix: Some(1000),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(gc_live.swept_objects, 0);
    assert_eq!(find_kpacks(dir.path()).len(), 1);

    let orphan_nodes = synthetic_public_nodes(2060)
        .into_iter()
        .map(|mut n| {
            n.body.push_str("# orphan\n");
            n
        })
        .collect::<Vec<_>>();
    let orphan_graph = SemanticGraph::new(orphan_nodes);
    store
        .write_named_checkpoint("temp_orphan", "F0", 0, 0, &orphan_graph)
        .unwrap();
    assert_eq!(find_kpacks(dir.path()).len(), 2);
    fs::remove_file(dir.path().join(".ket/checkpoints/temp_orphan.json")).unwrap();
    fs::remove_file(dir.path().join(".ket/checkpoints/temp_orphan.pack")).unwrap();

    let gc_mark = run_local_gc(
        dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 60,
            now_unix: Some(2000),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(gc_mark.swept_objects, 0);
    assert_eq!(find_kpacks(dir.path()).len(), 2);

    let gc_sweep = run_local_gc(
        dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 60,
            now_unix: Some(2100),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(gc_sweep.swept_objects, 1);
    assert_eq!(find_kpacks(dir.path()).len(), 1);
}

#[test]
fn old_loose_object_workspace_remains_compatible_with_open_search_read_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("legacy_ws");
    let home = tmp.path().join("ket-home");
    create_large_project(&root, 8, 5, 2);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    assert!(
        find_kpacks(&root).is_empty(),
        "small workspace uses loose object format"
    );
    assert_eq!(count_loose_json_blobs(&root), ws.repo.graph.nodes.len());
    let expected_root = ws.repo.graph.merkle_root_hex();
    let search = ws
        .call_tool("ket_search", &json!({"query": "get_item_0_0", "limit": 5}))
        .unwrap();
    assert_eq!(search["ok"], true);
    let sym = search["matches"][0]["symbol"].as_str().unwrap().to_string();
    let read = ws.call_tool("ket_read", &json!({"symbol": sym})).unwrap();
    assert_eq!(read["ok"], true);
    drop(ws);

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
    fs::remove_file(root.join(".ket/checkpoints/genesis.pack")).unwrap();
    assert!(fsck(&root, false, None).is_err());
    assert!(fsck(&root, true, None).unwrap().starts_with("OK."));

    let reopened = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    let _ = StorageCodecRegistry::default();
}

#[test]
fn checkpoint_reuses_oversized_indexes_only_within_each_batch() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ContentObjectStore::open(tmp.path()).unwrap();
    store.set_pack_catalog_budget_bytes(1);
    let mut graph = SemanticGraph::default();
    for node in synthetic_public_nodes(2048) {
        graph.upsert_node(node);
    }
    store.write_checkpoint("F0", 0, 0, &graph).unwrap();
    let before = store.pack_catalog_cache_metrics().misses;
    let stats = store.write_checkpoint("F1", 1, 1, &graph).unwrap();
    assert_eq!(stats.deduplicated_blobs, 2048);
    let metrics = store.pack_catalog_cache_metrics();
    assert_eq!(metrics.misses - before, 1);
    assert_eq!(metrics.resident_bytes, 0);

    let cp = store.load_raw_checkpoint("F1").unwrap().unwrap();
    let ids: Vec<_> = cp.node_headers.keys().take(32).cloned().collect();
    let subset = store.hydrate_subset(&cp, &ids).unwrap();
    assert_eq!(subset.nodes.len(), 32);
    for id in ids {
        assert_eq!(subset.get_node(&id).unwrap().body, graph.get_node(&id).unwrap().body);
    }
    let after = store.pack_catalog_cache_metrics();
    assert_eq!(after.misses - metrics.misses, 1);
    assert_eq!(after.resident_bytes, 0);
}

#[test]
fn oversized_pack_batches_span_multiple_packs_and_loose_nodes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ContentObjectStore::open(tmp.path()).unwrap();
    store.set_pack_catalog_budget_bytes(0);
    let mut graph = SemanticGraph::default();
    let mut ids = Vec::new();
    for (i, node) in synthetic_public_nodes(4097).into_iter().enumerate() {
        if i % 1024 == 0 {
            ids.push(node.id.clone());
        }
        graph.upsert_node(node);
        if i == 2047 || i == 4095 {
            store.write_checkpoint(&format!("F{i}"), i, i, &graph).unwrap();
        }
    }
    assert_eq!(find_kpacks(tmp.path()).len(), 2);
    let before = store.pack_catalog_cache_metrics().misses;
    let stats = store.write_checkpoint("F4096", 4096, 4096, &graph).unwrap();
    assert_eq!(stats.deduplicated_blobs, 4096);
    assert_eq!(store.pack_catalog_cache_metrics().misses - before, 2);

    let cp = store.load_raw_checkpoint("F4096").unwrap().unwrap();
    let before = store.pack_catalog_cache_metrics().misses;
    let subset = store.hydrate_subset(&cp, &ids).unwrap();
    assert_eq!(store.pack_catalog_cache_metrics().misses - before, 2);
    assert_eq!(subset.nodes.len(), ids.len());
    for id in ids {
        assert_eq!(subset.get_node(&id).unwrap().body, graph.get_node(&id).unwrap().body);
    }
}
