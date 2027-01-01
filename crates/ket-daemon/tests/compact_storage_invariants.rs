//! Deterministic correctness, backward-compatibility, crash-recovery, fsck, historical-checkout,
//! sync, GC, and confidentiality regression tests for compact workspace storage (#333):
//! - Module-localized `.kpack` object packfiles
//! - Compact `KETCP1` parallel-zstd checkpoint manifests
//! - Content-addressed `.kcpack` chunk & manifest packfiles
//! - Parallel zstd-blocked `index.v1.bin` v2 search index persistence

use ket_core::{
    ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeKind,
    SecretValueKind, SemanticNode,
};
use ket_crypto::ActorEncryptionKeyPair;
use ket_daemon::gc::{
    record_scope_ciphertext_refs, run_local_gc, GcOptions, ScopeCiphertextRefs,
};
use ket_daemon::remote;
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens, open_human_lens, ContentObjectStore,
    KetWorkspaceServer, McpProfile, SetSecretRequest,
};
use ket_lang::{sha512_hex, ChunkPackIndex, ChunkStore, StorageCodecRegistry};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn count_loose_chunk_and_manifest_files(root: &Path) -> (usize, usize) {
    let chunks_dir = root.join(".ket/objects/chunks");
    let manifests_dir = chunks_dir.join("manifests");
    let packs_dir = chunks_dir.join("packs");
    let mut loose_chunks = 0usize;
    let mut loose_manifests = 0usize;
    if chunks_dir.is_dir() {
        for entry in fs::read_dir(&chunks_dir).unwrap().flatten() {
            let p = entry.path();
            if p == manifests_dir || p == packs_dir || !p.is_dir() {
                continue;
            }
            for f in fs::read_dir(p).unwrap().flatten() {
                if f.path().extension().and_then(|s| s.to_str()) == Some("chunk") {
                    loose_chunks += 1;
                }
            }
        }
    }
    if manifests_dir.is_dir() {
        for entry in fs::read_dir(&manifests_dir).unwrap().flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            for f in fs::read_dir(p).unwrap().flatten() {
                if f.path().extension().and_then(|s| s.to_str()) == Some("json") {
                    loose_manifests += 1;
                }
            }
        }
    }
    (loose_chunks, loose_manifests)
}

fn create_compact_fixture_project(root: &Path, num_modules: usize, fns_per_mod: usize, num_assets: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("assets")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "def handler_{m}_{f}(value):\n    return value + {}\n",
                m * 100 + f
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.py")), src).unwrap();
    }
    for idx in 0..num_assets {
        if idx % 2 == 0 {
            let mut text_bin = Vec::with_capacity(4096);
            text_bin.push(0x00);
            for line in 0..64 {
                let _ = writeln!(
                    text_bin,
                    "{{\"asset\":{idx},\"row\":{line},\"payload\":\"repeated_compressible_fixture_data\"}}"
                );
            }
            fs::write(root.join(format!("assets/compressible_{idx:02}.bin")), text_bin).unwrap();
        } else {
            let mut rng = 0x9e37_79b9_7f4a_7c15u64 ^ ((idx as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9));
            let mut raw = vec![0x00u8; 4096];
            for byte in raw.iter_mut().skip(1) {
                rng ^= rng >> 12;
                rng ^= rng << 25;
                rng ^= rng >> 27;
                *byte = (rng.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
            }
            fs::write(root.join(format!("assets/random_{idx:02}.bin")), raw).unwrap();
        }
    }
}

#[test]
fn kcpack_chunks_compress_deduplicate_checkout_history_sync_gc_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_compact_fixture_project(&root, 8, 4, 24);
    let (_, _, dev_kp) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();

    let kcpacks = find_files_with_ext(&root.join(".ket/objects/chunks/packs"), "kcpack");
    assert_eq!(
        kcpacks.len(),
        1,
        "24 batched binary assets (48 entries >= threshold 16) must pack into 1 .kcpack"
    );
    let (loose_chunks, loose_manifests) = count_loose_chunk_and_manifest_files(&root);
    assert_eq!(loose_chunks, 0, "packed batch must not leave loose .chunk files");
    assert_eq!(loose_manifests, 0, "packed batch must not leave loose manifest files");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&kcpacks[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".kcpack permissions must be 0o600");
    }

    let raw_asset_total: u64 = (0..24)
        .map(|idx| {
            let name = if idx % 2 == 0 {
                format!("assets/compressible_{idx:02}.bin")
            } else {
                format!("assets/random_{idx:02}.bin")
            };
            fs::metadata(root.join(name)).unwrap().len()
        })
        .sum();
    let kcpack_size = fs::metadata(&kcpacks[0]).unwrap().len();
    assert!(
        kcpack_size < raw_asset_total,
        "kcpack ({kcpack_size} B) should compress compressible assets while storing incompressible ones raw (raw total {raw_asset_total} B)"
    );

    let target_rel = "assets/compressible_00.bin";
    let orig_bytes = fs::read(root.join(target_rel)).unwrap();
    let asset_node = ws.repo.graph.find_asset_by_path(target_rel).unwrap().clone();
    assert_eq!(ws.read_asset_bytes(&asset_node).unwrap(), orig_bytes);

    let codecs = StorageCodecRegistry::default();
    let chunk_store = ws.object_store.chunk_store();
    let orig_manifest = asset_node.blob_ref.as_ref().unwrap().chunk_manifest.as_deref().unwrap();
    let orig_mf_raw = chunk_store.get_manifest_raw(orig_manifest).unwrap();
    assert!(
        !chunk_store.put_manifest_raw(orig_manifest, &orig_mf_raw).unwrap(),
        "re-putting an already-packed manifest must deduplicate without creating loose files"
    );
    let (_, orig_chunks) = chunk_store.collect_closure_for_manifest(orig_manifest).unwrap();
    for ch in &orig_chunks {
        let ch_bytes = chunk_store.get_chunk_verified(ch).unwrap();
        assert!(
            !chunk_store.put_chunk(ch, &ch_bytes).unwrap(),
            "re-putting an already-packed chunk must deduplicate without creating loose files"
        );
    }
    assert_eq!(count_loose_chunk_and_manifest_files(&root), (0, 0));

    let f0_lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, f0_lens.path(), "F0").unwrap();
    assert_eq!(fs::read(f0_lens.path().join(target_rel)).unwrap(), orig_bytes);

    let mut edited_bytes = orig_bytes.clone();
    edited_bytes.extend_from_slice(b"\nEDIT_V2_PAYLOAD\n");
    fs::write(f0_lens.path().join(target_rel), &edited_bytes).unwrap();
    ws.set_custom_verifier(Some(std::sync::Arc::new(|_, _| {
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let (patches, _, _) = land_human_lens(f0_lens.path(), &mut ws, "dev", "edit asset").unwrap();
    assert_eq!(patches.len(), 1);
    assert_eq!(ws.repo.frontier_id(), "F1");

    let hist_f0 = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.genesis_graph, hist_f0.path(), "F0").unwrap();
    assert_eq!(
        fs::read(hist_f0.path().join(target_rel)).unwrap(),
        orig_bytes,
        "historical F0 checkout must reconstruct original bytes from .kcpack"
    );
    let hist_f1 = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, hist_f1.path(), "F1").unwrap();
    assert_eq!(
        fs::read(hist_f1.path().join(target_rel)).unwrap(),
        edited_bytes,
        "F1 checkout must reconstruct edited bytes"
    );

    let remote_dir = tempfile::tempdir().unwrap();
    remote::push(&ws, remote_dir.path()).unwrap();

    let remote_chunks = ChunkStore::from_chunks_dir(remote_dir.path().join("objects/chunks"));
    let f1_asset = ws.repo.graph.find_asset_by_path(target_rel).unwrap().clone();
    assert_eq!(
        remote_chunks
            .reconstruct_blob_with_registry(f1_asset.blob_ref.as_ref().unwrap(), &codecs)
            .unwrap(),
        edited_bytes,
        "native filesystem remote must receive packed and delta-updated asset chunks"
    );

    let orphan_chunk_store = ChunkStore::open(&root).unwrap();
    let orphan_batch = orphan_chunk_store.with_write_batch();
    for i in 0..20usize {
        let payload = vec![(i as u8).wrapping_mul(17).wrapping_add(3); 2048];
        let _ = orphan_batch
            .ingest_bytes(
                &payload,
                "application/octet-stream",
                Some(&format!("orphan_{i}.bin")),
                None,
                &codecs,
            )
            .unwrap();
    }
    orphan_batch.flush_batch().unwrap();
    let kcpacks_with_orphan =
        find_files_with_ext(&root.join(".ket/objects/chunks/packs"), "kcpack");
    assert_eq!(kcpacks_with_orphan.len(), 2);

    let dev_enc = ActorEncryptionKeyPair::generate_bound(&dev_kp).unwrap();
    ws.register_actor_encryption_key(&dev_enc.public_only(), Some(&dev_kp))
        .unwrap();
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/billing".to_string(),
            key_name: "STRIPE_KEY".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Billing API key".to_string()),
            plaintext_value: b"sk_live_compact_storage_secret".to_vec(),
        },
        Some(&dev_kp),
        Some(&dev_enc),
    )
    .unwrap();
    let secret_chunk_bytes = b"encrypted-ciphertext-for-billing-scope".to_vec();
    let secret_chunk_hash = sha512_hex(&secret_chunk_bytes);
    ws.object_store
        .chunk_store()
        .put_chunk(&secret_chunk_hash, &secret_chunk_bytes)
        .unwrap();
    record_scope_ciphertext_refs(
        &root,
        "secrets/billing",
        ScopeCiphertextRefs {
            object_hashes: BTreeSet::new(),
            chunk_hashes: BTreeSet::from([secret_chunk_hash.clone()]),
            manifest_hashes: BTreeSet::new(),
        },
    )
    .unwrap();

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let gc_mark = ws
        .run_gc(
            &GcOptions {
                dry_run: false,
                grace_secs: 60,
                shred_scopes: vec!["secrets/billing".into()],
                shred_reason: Some("test-shred".into()),
                now_unix: Some(10_000),
                ..GcOptions::default()
            },
            Some(&dev_kp),
        )
        .unwrap();
    assert_eq!(gc_mark.shredded_scopes.len(), 1);
    assert!(gc_mark.reclaimable.total_objects() >= 2);
    drop(ws);

    let gc_sweep = run_local_gc(
        &root,
        &GcOptions {
            dry_run: false,
            grace_secs: 60,
            now_unix: Some(10_120),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(gc_sweep.swept_objects >= 2);
    let kcpacks_after_gc = find_files_with_ext(&root.join(".ket/objects/chunks/packs"), "kcpack");
    assert_eq!(
        kcpacks_after_gc.len(),
        1,
        "GC must keep live .kcpack and sweep unreachable orphan .kcpack"
    );
    assert_eq!(kcpacks_after_gc[0], kcpacks[0]);
    assert!(
        !ChunkStore::open_readonly(&root).has_chunk_file(&secret_chunk_hash),
        "shredded loose ciphertext chunk must be physically purged by GC"
    );
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let pack_path = &kcpacks[0];
    let pack_stem = pack_path.file_stem().unwrap().to_str().unwrap();
    let idx = ChunkPackIndex::open(pack_path, pack_stem).unwrap();
    assert_eq!(idx.manifest_hashes_hex().len(), 24);
    assert!(!idx.chunk_hashes_hex().is_empty());

    let orig_pack_bytes = fs::read(pack_path).unwrap();
    let mut tampered = orig_pack_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(pack_path, &tampered).unwrap();
    assert!(
        fsck(&root, false, None).is_err(),
        "tampered .kcpack must fail fsck"
    );

    let mut truncated = orig_pack_bytes.clone();
    truncated.truncate(truncated.len() - 16);
    fs::write(pack_path, &truncated).unwrap();
    assert!(
        fsck(&root, false, None).is_err(),
        "truncated .kcpack must fail fsck"
    );

    let mut future_ver = orig_pack_bytes.clone();
    future_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(pack_path, &future_ver).unwrap();
    let ver_err = fsck(&root, false, None).unwrap_err();
    assert!(
        ver_err.contains("schemaVersion"),
        "future .kcpack schemaVersion must fail closed, got: {ver_err}"
    );

    fs::write(pack_path, &orig_pack_bytes).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn compact_checkpoint_and_compressed_search_index_fail_closed_and_stay_backward_compatible() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("large-project");
    let home = tmp.path().join("ket-home");
    create_compact_fixture_project(&root, 120, 18, 20);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let genesis_root = ws.repo.graph.merkle_root_hex();
    let search_before = ws
        .call_tool("ket_search", &json!({"query": "handler_0_0", "limit": 5}))
        .unwrap();
    assert_eq!(search_before["totalMatching"], json!(1));
    drop(ws);

    let index_path = root.join(".ket/search/index.v1.bin");
    let index_bytes = fs::read(&index_path).unwrap();
    assert_eq!(&index_bytes[..8], b"KETSIDX1");
    let index_ver = u32::from_le_bytes([
        index_bytes[8],
        index_bytes[9],
        index_bytes[10],
        index_bytes[11],
    ]);
    assert_eq!(
        index_ver, 5,
        "persisted search index should use file-backed compacted partitioned compressed v5 format"
    );
    let uncompressed_len = u64::from_le_bytes([
        index_bytes[16],
        index_bytes[17],
        index_bytes[18],
        index_bytes[19],
        index_bytes[20],
        index_bytes[21],
        index_bytes[22],
        index_bytes[23],
    ]);
    let seg_name_len = u32::from_le_bytes([
        index_bytes[24],
        index_bytes[25],
        index_bytes[26],
        index_bytes[27],
    ]) as usize;
    let seg_name = std::str::from_utf8(&index_bytes[28..28 + seg_name_len]).unwrap();
    let seg_len = fs::metadata(root.join(".ket/search").join(seg_name))
        .unwrap()
        .len();
    assert!(
        seg_len * 2 < uncompressed_len,
        "compressed v3 search segment ({seg_len} B) should be >2x smaller than uncompressed payload ({uncompressed_len} B)"
    );

    let mut future_index = index_bytes;
    future_index[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&index_path, &future_index).unwrap();
    let mut reopened_after_future_idx = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let search_rebuilt = reopened_after_future_idx
        .call_tool("ket_search", &json!({"query": "handler_0_0", "limit": 5}))
        .unwrap();
    assert_eq!(search_rebuilt["totalMatching"], json!(1));
    drop(reopened_after_future_idx);

    let genesis_path = root.join(".ket/checkpoints/genesis.json");
    let orig_compact = fs::read(&genesis_path).unwrap();
    assert!(orig_compact.starts_with(b"KETCP1\0\0"));

    let mut tampered = orig_compact.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(&genesis_path, &tampered).unwrap();
    assert!(
        fsck(&root, false, None).is_err(),
        "tampered KETCP1 genesis.json must fail fsck SHA-384 verification"
    );

    let mut future_cp = orig_compact.clone();
    future_cp[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&genesis_path, &future_cp).unwrap();
    let cp_err = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap_err();
    assert!(
        cp_err.contains("schemaVersion"),
        "future KETCP1 schemaVersion must fail closed, got: {cp_err}"
    );

    let mut bad_flags = orig_compact.clone();
    bad_flags[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    fs::write(&genesis_path, &bad_flags).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .is_err(),
        "unknown KETCP1 flags must fail closed"
    );

    fs::write(&genesis_path, &orig_compact).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let store = ContentObjectStore::open(&root).unwrap();
    let decoded = store.load_named_checkpoint("genesis").unwrap().unwrap();
    let legacy_json = ket_crypto::schema::encode(&decoded).unwrap();
    fs::write(&genesis_path, legacy_json.as_bytes()).unwrap();
    let reopened_legacy = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(reopened_legacy.repo.graph.merkle_root_hex(), genesis_root);
    drop(reopened_legacy);
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn module_localized_kpack_reduces_size_and_preserves_confidential_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ContentObjectStore::open(&root).unwrap();

    let mut nodes = Vec::with_capacity(2200);
    for m in 0..55usize {
        let shared_imports: Vec<ket_core::ExternalImport> = (0..12)
            .map(|imp| ket_core::ExternalImport {
                specifier: format!("@elastic/kbn-shared-pkg-{m}/module-{imp}").into(),
                clause: format!("import {{ helper{imp}, Context{imp} }} from '@elastic/kbn-shared-pkg-{m}/module-{imp}';").into(),
                is_type_only: imp % 3 == 0,
            })
            .collect();
        for f in 0..40usize {
            let idx = m * 40 + f;
            nodes.push(SemanticNode {
                id: format!("fn_mod_{m:03}_{f:03}"),
                module: format!("packages__kbn_mod_{m:03}").into(),
                kind: NodeKind::Function,
                name: format!("execute_{f:03}"),
                language: "ts".into(),
                file_path: Some(format!("packages/kbn_mod_{m:03}/index.ts").into()),
                directive: None,
                order_rank: Some((f as i64 + 1) * 10),
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function execute_{f:03}(ctx: Context0): number"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: format!(
                    "export function execute_{f:03}(ctx: Context0): number {{ return {idx}; }}"
                ),
                edges: vec![],
                external_imports: shared_imports.clone().into(),
                symbol_spans: vec![],
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: (idx == 0).then(|| {
                    Box::new(ConfidentialityEnvelope {
                        mode: ConfidentialityMode::BodyOnly,
                        scope_id: "scope/restricted".into(),
                        envelope: EncryptedEnvValue {
                            version: 1,
                            algorithm: "AES-256-GCM".into(),
                            workspace_id: "ket-ws-v1:test".into(),
                            node_id: "fn_mod_000_000".into(),
                            patch_id: "p_1".into(),
                            scope_id: "scope/restricted".into(),
                            dek_epoch: 1,
                            contract_hash: "0".repeat(96),
                            author: "dev".into(),
                            nonce_b64: "AAAAAAAAAAAAAAAA".into(),
                            ciphertext_b64: "AAAA".into(),
                            envelope_sha512: "0".repeat(128),
                            signature: None,
                            updated_at_unix: 1000,
                        },
                    })
                }),
                source_layout: None,
            });
        }
    }

    let graph = ket_core::SemanticGraph::new(nodes);
    let stats = store.write_checkpoint("F0", 0, 0, &graph).unwrap();
    assert_eq!(stats.total_nodes, 2200);

    let kpacks = find_files_with_ext(&root.join(".ket/objects/packs"), "kpack");
    assert_eq!(kpacks.len(), 1);
    let kpack_len = fs::metadata(&kpacks[0]).unwrap().len();
    let raw_json_estimate: usize = graph
        .nodes
        .values()
        .map(|n| serde_json::to_vec(n).unwrap().len())
        .sum();
    assert!(
        (kpack_len as usize) * 8 < raw_json_estimate,
        "module-localized .kpack ({kpack_len} B) should achieve >8x compression on shared-import modules (raw {raw_json_estimate} B)"
    );

    let cp = store.load_named_checkpoint("F0").unwrap().unwrap();
    assert_eq!(cp.node_headers.len(), 2200);
    let hydrated = store.hydrate_graph(&cp).unwrap();
    assert_eq!(hydrated.merkle_root_hex(), graph.merkle_root_hex());

    let conf_header = cp.node_headers.get("fn_mod_000_000").unwrap();
    let loose_conf = root
        .join(".ket/objects")
        .join(&conf_header.blob_hash[..2])
        .join(format!("{}.json", conf_header.blob_hash));
    assert!(
        loose_conf.is_file(),
        "confidential BodyOnly node must remain a loose object outside .kpack"
    );
}
