//! Comprehensive unit and integration tests for [`StorageCodec`], deterministic `FastCDC`,
//! causal-parent Zstd deltas with bounded depth + periodic keyframes, fail-closed bit-exact
//! `SHA-512` round-trip verification, and streaming >32 MiB ingestion/reconstruction.

use ket_core::BlobRef;
use ket_lang::{
    build_chunk_tree, fastcdc_boundaries, sha512_hex, ChunkLeaf, ChunkResolver, ChunkStore,
    DecomposedBlob, StorageCodec, StorageCodecRegistry, StorageRecipe, CODEC_ID_FASTCDC,
    CODEC_ID_RAW, CODEC_ID_ZSTD_DELTA, FASTCDC_MAX_SIZE, FASTCDC_MIN_SIZE,
};
use sha2::Digest;
use std::fs;
use std::sync::Arc;

fn deterministic_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[derive(Debug)]
struct XorCustomCodec {
    id: String,
    corrupt_roundtrip: bool,
}

impl StorageCodec for XorCustomCodec {
    fn codec_id(&self) -> &str {
        &self.id
    }

    fn matches(&self, media_type: &str, relative_path: Option<&str>) -> bool {
        media_type == "application/x-ket-custom"
            || relative_path.is_some_and(|p| p.ends_with(".kcustom"))
    }

    fn decompose(
        &self,
        bytes: &[u8],
        _media_type: &str,
        _parent_blob_ref: Option<&BlobRef>,
        _resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        let mut transformed: Vec<u8> = bytes.iter().map(|b| b ^ 0xA5).collect();
        if self.corrupt_roundtrip && !transformed.is_empty() {
            transformed[0] ^= 0x01;
        }
        let hash = sha512_hex(&transformed);
        let leaf = ChunkLeaf {
            sha512: hash.clone(),
            byte_len: transformed.len() as u64,
        };
        let tree = build_chunk_tree(vec![leaf.clone()]);
        let recipe = StorageRecipe::Custom {
            codec_id: self.id.clone(),
            chunks: vec![leaf],
            metadata: serde_json::json!({ "mask": 0xA5 }),
        };
        Ok(DecomposedBlob {
            codec_id: self.id.clone(),
            tree,
            recipe,
            chunks: vec![(hash, transformed)],
        })
    }

    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        let StorageRecipe::Custom { chunks, .. } = recipe else {
            return Err("unexpected recipe".into());
        };
        let mut out = Vec::new();
        for leaf in chunks {
            let chunk = resolver.get_chunk(&leaf.sha512)?;
            out.extend(chunk.into_iter().map(|b| b ^ 0xA5));
        }
        Ok(out)
    }
}

#[test]
fn pluggable_codec_succeeds_when_bit_exact_and_falls_back_fail_closed_on_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(dir.path()).unwrap();
    let payload = deterministic_pseudo_random(256 * 1024, 42);

    let mut good_reg = StorageCodecRegistry::new();
    good_reg.register_codec(Arc::new(XorCustomCodec {
        id: "xor-custom-v1".into(),
        corrupt_roundtrip: false,
    }));
    let blob_ref = store
        .ingest_bytes(
            &payload,
            "application/x-ket-custom",
            Some("scene.kcustom"),
            None,
            &good_reg,
        )
        .unwrap();
    assert_eq!(blob_ref.codec_id, "xor-custom-v1");
    assert_eq!(blob_ref.sha512, sha512_hex(&payload));
    let restored = store
        .reconstruct_blob_with_registry(&blob_ref, &good_reg)
        .unwrap();
    assert_eq!(restored, payload);

    let mut bad_reg = StorageCodecRegistry::new();
    bad_reg.register_codec(Arc::new(XorCustomCodec {
        id: "xor-corrupt-v1".into(),
        corrupt_roundtrip: true,
    }));
    let fallback_ref = store
        .ingest_bytes(
            &payload,
            "application/x-ket-custom",
            Some("scene.kcustom"),
            None,
            &bad_reg,
        )
        .unwrap();
    assert_eq!(
        fallback_ref.codec_id, CODEC_ID_FASTCDC,
        "corrupt custom codec must fail-closed and fall back to FastCDC"
    );
    assert_eq!(fallback_ref.sha512, sha512_hex(&payload));
    let restored_fallback = store
        .reconstruct_blob_with_registry(&fallback_ref, &bad_reg)
        .unwrap();
    assert_eq!(restored_fallback, payload);
}

#[test]
fn fastcdc_variable_chunks_are_bounded_and_localize_small_edits() {
    let dir = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(dir.path()).unwrap();
    let reg = StorageCodecRegistry::default();

    let original = deterministic_pseudo_random(3 * 1024 * 1024, 7);
    let bounds = fastcdc_boundaries(&original);
    assert!(bounds.len() >= 4, "expected multiple FastCDC chunks, got {}", bounds.len());
    for (idx, r) in bounds.iter().enumerate() {
        let len = r.len();
        assert!(len <= FASTCDC_MAX_SIZE, "chunk {idx} exceeded max size: {len}");
        if idx + 1 < bounds.len() {
            assert!(len >= FASTCDC_MIN_SIZE, "chunk {idx} below min size: {len}");
        }
    }

    let ref_v1 = store
        .ingest_bytes(&original, "application/octet-stream", Some("model.bin"), None, &reg)
        .unwrap();
    assert_eq!(ref_v1.codec_id, CODEC_ID_FASTCDC);
    let mf1 = store
        .get_manifest_verified(ref_v1.chunk_manifest.as_deref().unwrap())
        .unwrap();

    let mut edited = original;
    let mid = edited.len() / 2;
    for b in &mut edited[mid..mid + 128] {
        *b ^= 0xFF;
    }
    let ref_v2 = store
        .ingest_bytes(
            &edited,
            "application/octet-stream",
            Some("model.bin"),
            Some(&ref_v1),
            &reg,
        )
        .unwrap();
    assert_eq!(ref_v2.codec_id, CODEC_ID_FASTCDC);
    let mf2 = store
        .get_manifest_verified(ref_v2.chunk_manifest.as_deref().unwrap())
        .unwrap();

    let c1: std::collections::BTreeSet<_> = mf1.referenced_chunks().into_iter().collect();
    let c2: std::collections::BTreeSet<_> = mf2.referenced_chunks().into_iter().collect();
    let newly_added = c2.difference(&c1).count();
    assert!(
        newly_added <= 2,
        "small mid-file edit should create at most 2 new FastCDC chunks, created {newly_added}"
    );
    assert_eq!(
        store.reconstruct_blob_with_registry(&ref_v2, &reg).unwrap(),
        edited
    );
}

#[test]
fn causal_parent_zstd_delta_triggers_on_low_reuse_and_forces_periodic_keyframes() {
    let dir = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(dir.path()).unwrap();
    let reg = StorageCodecRegistry::new().with_max_delta_chain_depth(3);

    let mut payload = deterministic_pseudo_random(512 * 1024, 99);
    let mut current_ref = store
        .ingest_bytes(&payload, "application/octet-stream", Some("pack.dat"), None, &reg)
        .unwrap();
    assert_eq!(current_ref.codec_id, CODEC_ID_FASTCDC);

    for step in 1..=5u32 {
        for offset in (0..payload.len()).step_by(32 * 1024) {
            payload[offset] = payload[offset].wrapping_add(step as u8);
        }
        let next_ref = store
            .ingest_bytes(
                &payload,
                "application/octet-stream",
                Some("pack.dat"),
                Some(&current_ref),
                &reg,
            )
            .unwrap();
        let mf = store
            .get_manifest_verified(next_ref.chunk_manifest.as_deref().unwrap())
            .unwrap();
        if step <= 3 {
            assert_eq!(
                next_ref.codec_id, CODEC_ID_ZSTD_DELTA,
                "low-reuse step {step} must select causal-parent Zstd delta"
            );
            assert_eq!(mf.recipe.delta_chain_depth(), step);
            let StorageRecipe::ZstdCausalDelta { delta_byte_len, .. } = mf.recipe else {
                panic!("expected ZstdCausalDelta recipe");
            };
            assert!(
                delta_byte_len * 4 < payload.len() as u64,
                "delta ({delta_byte_len}) should be much smaller than full payload ({})",
                payload.len()
            );
        } else if step == 4 {
            assert_eq!(
                next_ref.codec_id, CODEC_ID_FASTCDC,
                "reaching max_delta_chain_depth=3 must force a periodic keyframe at step 4"
            );
            assert_eq!(mf.recipe.delta_chain_depth(), 0);
        } else {
            assert_eq!(next_ref.codec_id, CODEC_ID_ZSTD_DELTA);
            assert_eq!(mf.recipe.delta_chain_depth(), 1);
        }
        let reconstructed = store
            .reconstruct_blob_with_registry(&next_ref, &reg)
            .unwrap();
        assert_eq!(reconstructed, payload);
        store
            .verify_manifest_and_chain(next_ref.chunk_manifest.as_deref().unwrap(), &reg)
            .unwrap();
        current_ref = next_ref;
    }
}

#[test]
fn tiny_binary_uses_raw_fallback_and_streaming_handles_over_32_mib() {
    let dir = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(dir.path()).unwrap();
    let reg = StorageCodecRegistry::default();

    let tiny = [0x00u8, 0xFF, 0x13, 0x37, 0x42];
    let tiny_ref = store
        .ingest_bytes(&tiny, "application/octet-stream", Some("tiny.bin"), None, &reg)
        .unwrap();
    assert_eq!(tiny_ref.codec_id, CODEC_ID_RAW);
    assert_eq!(
        store.reconstruct_blob_with_registry(&tiny_ref, &reg).unwrap(),
        tiny
    );

    let large_path = dir.path().join("huge.bin");
    let block = deterministic_pseudo_random(1024 * 1024, 12345);
    let mut f = fs::File::create(&large_path).unwrap();
    let mut expected_hasher = sha2::Sha512::new();
    for i in 0..34u8 {
        let mut page = block.clone();
        page[0] = i;
        page[500_000] = i.wrapping_mul(7);
        std::io::Write::write_all(&mut f, &page).unwrap();
        sha2::Digest::update(&mut expected_hasher, &page);
    }
    drop(f);
    let expected_sha512 = hex::encode(sha2::Digest::finalize(expected_hasher));

    let large_ref = store
        .ingest_file_streaming(&large_path, "huge.bin", None, &reg)
        .unwrap();
    assert_eq!(large_ref.byte_len, 34 * 1024 * 1024);
    assert_eq!(large_ref.sha512, expected_sha512);
    assert_eq!(large_ref.codec_id, CODEC_ID_FASTCDC);

    let out_path = dir.path().join("restored.bin");
    let written = store
        .write_blob_to_file(&large_ref, &out_path, &reg)
        .unwrap();
    assert_eq!(written, 34 * 1024 * 1024);
    let mut out_file = fs::File::open(&out_path).unwrap();
    let mut check_hasher = sha2::Sha512::new();
    std::io::copy(&mut out_file, &mut check_hasher).unwrap();
    assert_eq!(hex::encode(sha2::Digest::finalize(check_hasher)), expected_sha512);
}
