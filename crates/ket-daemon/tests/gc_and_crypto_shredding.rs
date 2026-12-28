//! Integration tests for local reachability-based two-phase GC (`ket gc`),
//! dry-run category reporting, upload-in-progress leases, immediate scope DEK
//! crypto-shredding + physical ciphertext purge, and concurrent land/GC stress safety.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::{SecretValueKind, SemanticGraph, VerificationResult, VerificationTimings, Witness};
use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair, HssParams, LmsReleaseKeyPair};
use ket_daemon::gc::{
    acquire_upload_lease, pin_release_attestation_for_gc, record_retired_proposal,
    record_scope_ciphertext_refs, run_local_gc, write_upload_lease, GcOptions,
    RetiredProposalRecord, ScopeCiphertextRefs, UploadLease,
};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens, open_human_lens, KetWorkspaceServer, McpProfile,
    SetSecretRequest,
};
use ket_lang::{sha512_hex, verify_ts_syntax_and_witnesses};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(
        |graph: &SemanticGraph, witnesses: &[Witness]| {
            verify_ts_syntax_and_witnesses(graph, witnesses).unwrap_or_else(|e| VerificationResult {
                ok: false,
                type_errors: vec![e],
                witness_results: vec![],
                timings: VerificationTimings::default(),
                sandbox: None,
            })
        },
    )));
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let b = s.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn signed_excise_actor(
    ws: &mut KetWorkspaceServer,
    bad_actor: &str,
    requester: &ActorKeyPair,
) -> serde_json::Value {
    let mut args = json!({
        "actorId": bad_actor,
        "requesterId": requester.actor_id,
        "prepareOnly": true
    });
    let prep = ws.call_tool("ket_excise_actor", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let payload = B64
        .decode(prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let sig = requester.sign_bytes(&payload).unwrap();
    args["prepareOnly"] = json!(false);
    args["nonce"] = prep["nonce"].clone();
    args["timestamp"] = prep["timestamp"].clone();
    args["requesterSignature"] = json!(sig);
    ws.call_tool("ket_excise_actor", &args).unwrap()
}

#[test]
fn local_gc_two_phase_mark_sweep_preserves_live_roots_and_categorizes_reclaimable_objects() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, admin_kp) =
        init_ket_workspace_in(src_dir.path(), "admin", Some(key_home.path())).unwrap();

    let live_payload = pseudo_random(128 * 1024, 1001);
    fs::write(src_dir.path().join("live.bin"), &live_payload).unwrap();
    fs::write(
        src_dir.path().join("app.ts"),
        "export function add(a: number, b: number): number { return a + b; }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    attach_fast_ts_verifier(&mut ws);

    let lms_path = src_dir.path().join(".ket").join("lms-release-key.json");
    let mut lms = LmsReleaseKeyPair::create_persisted(
        &lms_path,
        "gc-release-key",
        HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let att = ws
        .sign_release_snapshot(&lms_path, &mut lms, "v1.0.0-gc")
        .unwrap();
    pin_release_attestation_for_gc(src_dir.path(), &att).unwrap();

    let bad_kp = ActorKeyPair::generate("compromised-bot").unwrap();
    ws.enroll_actor(&bad_kp, ket_daemon::workspace::ActorRole::Agent)
        .unwrap();
    ws.update_policy("compromised-bot", |p, _| {
        p.can_land_lens = true;
    })
    .unwrap();
    ws.keys.keys.insert("compromised-bot".to_string(), bad_kp);

    let bad_lens = tempfile::tempdir().unwrap();
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        bad_lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    let excised_payload = pseudo_random(64 * 1024, 2002);
    fs::write(bad_lens.path().join("bad_payload.bin"), &excised_payload).unwrap();
    land_human_lens(
        bad_lens.path(),
        &mut ws,
        "compromised-bot",
        "Inject malicious binary",
    )
    .unwrap();
    let excised_node = ws
        .repo
        .graph
        .find_asset_by_path("bad_payload.bin")
        .unwrap()
        .clone();
    let excised_blob_ref = excised_node.blob_ref.as_ref().unwrap().clone();
    let (excised_manifests, excised_chunks) = ws
        .object_store
        .chunk_store()
        .collect_closure_for_blob_ref(&excised_blob_ref)
        .unwrap();

    let excise_res = signed_excise_actor(&mut ws, "compromised-bot", &admin_kp);
    assert_eq!(excise_res["ok"], true, "{excise_res}");
    ws.persist_all().unwrap();

    let chunk_store = ws.object_store.chunk_store();
    let active_lease_bytes = pseudo_random(32 * 1024, 3003);
    let active_lease_hash = sha512_hex(&active_lease_bytes);
    chunk_store
        .put_chunk(&active_lease_hash, &active_lease_bytes)
        .unwrap();
    let (_active_lease, _guard) = acquire_upload_lease(
        src_dir.path(),
        "concurrent-pusher",
        600,
        BTreeSet::new(),
        BTreeSet::from([active_lease_hash.clone()]),
        BTreeSet::new(),
        Some(1000),
    )
    .unwrap();

    let abandoned_bytes = pseudo_random(24 * 1024, 4004);
    let abandoned_hash = sha512_hex(&abandoned_bytes);
    chunk_store
        .put_chunk(&abandoned_hash, &abandoned_bytes)
        .unwrap();
    write_upload_lease(
        src_dir.path(),
        &UploadLease {
            lease_id: "expired_upload_1".to_string(),
            owner: "crashed-pusher".to_string(),
            created_at_unix: 100,
            expires_at_unix: 500,
            object_hashes: BTreeSet::new(),
            chunk_hashes: BTreeSet::from([abandoned_hash.clone()]),
            manifest_hashes: BTreeSet::new(),
        },
    )
    .unwrap();

    let expired_pv_bytes = pseudo_random(20 * 1024, 5005);
    let expired_pv_hash = sha512_hex(&expired_pv_bytes);
    chunk_store
        .put_chunk(&expired_pv_hash, &expired_pv_bytes)
        .unwrap();
    record_retired_proposal(
        src_dir.path(),
        RetiredProposalRecord {
            slug: "old-proposal".to_string(),
            retired_at_unix: 100,
            patch_ids: vec![],
            chunk_hashes: BTreeSet::from([expired_pv_hash.clone()]),
            manifest_hashes: BTreeSet::new(),
            object_hashes: BTreeSet::new(),
        },
    )
    .unwrap();

    let orphan_bytes = pseudo_random(16 * 1024, 6006);
    let orphan_hash = sha512_hex(&orphan_bytes);
    chunk_store.put_chunk(&orphan_hash, &orphan_bytes).unwrap();

    drop(ws);

    let dry_report = run_local_gc(
        src_dir.path(),
        &GcOptions {
            dry_run: true,
            grace_secs: 300,
            retired_proposal_retention_secs: 500,
            now_unix: Some(1000),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.swept_objects, 0);
    assert_eq!(dry_report.reclaimable.abandoned_uploads.objects, 1);
    assert_eq!(
        dry_report.reclaimable.abandoned_uploads.bytes,
        abandoned_bytes.len() as u64
    );
    assert_eq!(dry_report.reclaimable.expired_proposals.objects, 1);
    assert_eq!(
        dry_report.reclaimable.expired_proposals.bytes,
        expired_pv_bytes.len() as u64
    );
    assert!(dry_report.reclaimable.orphaned_chunks.objects >= 1);
    assert!(dry_report.reclaimable.excised_patches.objects >= 1);
    assert_eq!(dry_report.active_leases, 1);

    let phase1 = run_local_gc(
        src_dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 300,
            retired_proposal_retention_secs: 500,
            now_unix: Some(1000),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(phase1.swept_objects, 0);
    assert!(phase1.pending_grace_objects >= 4);
    assert!(phase1.marked_objects >= 4);

    let mid_grace = run_local_gc(
        src_dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 300,
            retired_proposal_retention_secs: 500,
            now_unix: Some(1200),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(mid_grace.swept_objects, 0);

    let phase2 = run_local_gc(
        src_dir.path(),
        &GcOptions {
            dry_run: false,
            grace_secs: 300,
            retired_proposal_retention_secs: 500,
            now_unix: Some(1301),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(phase2.swept_objects >= 4);
    assert_eq!(phase2.swept.abandoned_uploads.objects, 1);
    assert_eq!(phase2.swept.expired_proposals.objects, 1);
    assert!(phase2.swept.orphaned_chunks.objects >= 1);
    assert!(phase2.swept.excised_patches.objects >= 1);

    let reopened = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full).unwrap();
    let cs = reopened.object_store.chunk_store();
    assert!(
        cs.has_chunk_file(&active_lease_hash),
        "active upload lease chunk must be preserved"
    );
    assert!(!cs.has_chunk_file(&abandoned_hash));
    assert!(!cs.has_chunk_file(&expired_pv_hash));
    assert!(!cs.has_chunk_file(&orphan_hash));
    for ch in &excised_chunks {
        assert!(!cs.has_chunk_file(ch), "excised chunk {ch} must be purged");
    }
    for mf in &excised_manifests {
        assert!(
            !cs.has_manifest_file(mf),
            "excised manifest {mf} must be purged"
        );
    }

    let live_node = reopened.repo.graph.find_asset_by_path("live.bin").unwrap();
    let restored = reopened.read_asset_bytes(live_node).unwrap();
    assert_eq!(sha512_hex(&restored), sha512_hex(&live_payload));

    drop(reopened);
    let fsck_res = fsck(src_dir.path(), false, None).unwrap();
    assert!(fsck_res.starts_with("OK."), "{fsck_res}");
}

#[test]
fn local_gc_shred_scope_destroys_dek_immediately_and_purges_ciphertext_chunks() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, admin_kp) =
        init_ket_workspace_in(src_dir.path(), "admin", Some(key_home.path())).unwrap();
    fs::write(src_dir.path().join("mod.ts"), "export const x = 1;\n").unwrap();

    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    attach_fast_ts_verifier(&mut ws);
    let admin_enc = ActorEncryptionKeyPair::generate_bound(&admin_kp).unwrap();
    ws.register_actor_encryption_key(&admin_enc.public_only(), Some(&admin_kp))
        .unwrap();

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/ephemeral-lens".to_string(),
            key_name: "EPHEMERAL_TOKEN".to_string(),
            env_name: "dev".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Ephemeral private lens token".to_string()),
            plaintext_value: b"top-secret-ephemeral-value".to_vec(),
        },
        Some(&admin_kp),
        Some(&admin_enc),
    )
    .unwrap();

    let before = ws
        .decrypt_track_secrets_in_memory("dev", &admin_enc)
        .unwrap();
    assert_eq!(
        before.get("EPHEMERAL_TOKEN").map(String::as_str),
        Some("top-secret-ephemeral-value")
    );

    let ciphertext_chunk = pseudo_random(16 * 1024, 7777);
    let ct_hash = sha512_hex(&ciphertext_chunk);
    ws.object_store
        .chunk_store()
        .put_chunk(&ct_hash, &ciphertext_chunk)
        .unwrap();
    record_scope_ciphertext_refs(
        src_dir.path(),
        "secrets/ephemeral-lens",
        ScopeCiphertextRefs {
            object_hashes: BTreeSet::new(),
            chunk_hashes: BTreeSet::from([ct_hash.clone()]),
            manifest_hashes: BTreeSet::new(),
        },
    )
    .unwrap();

    let gc_report = ws
        .run_gc(
            &GcOptions {
                dry_run: false,
                grace_secs: 0,
                shred_scopes: vec!["secrets/ephemeral-lens".to_string()],
                shred_reason: Some("ephemeral private lens retired".to_string()),
                ..GcOptions::default()
            },
            Some(&admin_kp),
        )
        .unwrap();
    assert_eq!(gc_report.shredded_scopes.len(), 1);
    assert_eq!(gc_report.shredded_scopes[0].scope_id, "secrets/ephemeral-lens");
    assert_eq!(gc_report.swept.excised_patches.objects, 1);
    assert!(!ws.object_store.chunk_store().has_chunk_file(&ct_hash));

    let manifest = ws.load_verified_keyring().unwrap().unwrap();
    assert!(manifest.is_scope_shredded("secrets/ephemeral-lens"));
    assert!(!manifest.scopes.contains_key("secrets/ephemeral-lens"));
    assert!(manifest
        .unwrap_dek("secrets/ephemeral-lens", 1, &admin_enc)
        .is_err());
    assert!(ws
        .decrypt_track_secrets_in_memory("dev", &admin_enc)
        .is_err());

    drop(ws);
    let fsck_res = fsck(src_dir.path(), false, None).unwrap();
    assert!(fsck_res.starts_with("OK."), "{fsck_res}");
}

#[test]
fn concurrent_local_land_and_gc_stress_preserves_all_chunks_and_fsck_integrity() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();
    fs::write(src_dir.path().join("base.bin"), pseudo_random(32 * 1024, 1)).unwrap();

    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let lens_dir = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_dir.path(), "F0").unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let done_gc = done.clone();
    let store_path = src_dir.path().to_path_buf();
    let gc_thread = thread::spawn(move || {
        let mut sweeps = 0usize;
        while !done_gc.load(Ordering::Relaxed) {
            let res = run_local_gc(
                &store_path,
                &GcOptions {
                    dry_run: false,
                    grace_secs: 0,
                    ..GcOptions::default()
                },
            );
            assert!(res.is_ok(), "concurrent GC failed: {res:?}");
            sweeps += 1;
            thread::yield_now();
        }
        sweeps
    });

    let mut final_payload = Vec::new();
    for round in 0..8u64 {
        let payload = pseudo_random(64 * 1024, 9000 + round);
        let orphan = pseudo_random(4096, 50_000 + round);
        let orphan_hash = sha512_hex(&orphan);
        ws.object_store
            .chunk_store()
            .put_chunk(&orphan_hash, &orphan)
            .unwrap();
        fs::write(lens_dir.path().join("base.bin"), &payload).unwrap();
        land_human_lens(
            lens_dir.path(),
            &mut ws,
            "dev",
            &format!("concurrent binary update {round}"),
        )
        .unwrap();
        final_payload = payload;
    }

    done.store(true, Ordering::Relaxed);
    let sweeps = gc_thread.join().unwrap();
    assert!(sweeps >= 1, "expected at least one concurrent GC pass");

    let node = ws.repo.graph.find_asset_by_path("base.bin").unwrap();
    let restored = ws.read_asset_bytes(node).unwrap();
    assert_eq!(sha512_hex(&restored), sha512_hex(&final_payload));

    drop(ws);
    let fsck_res = fsck(src_dir.path(), false, None).unwrap();
    assert!(fsck_res.starts_with("OK."), "{fsck_res}");
}
