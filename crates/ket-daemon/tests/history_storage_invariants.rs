//! Deterministic tests verifying history storage reduction, sealed audit logs (`.ket/log.klog`),
//! sparse `state.json` `patchCatalog`, compact `latest.prefix` writer references, cumulative
//! base-relative delta checkpoints, historical checkout, ML-DSA-87 signatures, replay, sync,
//! crash recovery, GC, confidentiality/crypto-shredding, and backward compatibility (#346).

use ket_core::{SecretValueKind, VerificationResult, VerificationTimings};
use ket_crypto::{ActorEncryptionKeyPair, HssParams, LmsReleaseKeyPair};
use ket_daemon::gc::{pin_release_attestation_for_gc, run_local_gc, GcOptions};
use ket_daemon::remote;
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens_detailed, open_human_lens, KetWorkspaceServer,
    McpProfile, SetSecretRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Arc;

fn dir_logical_bytes(dir: &Path) -> u64 {
    if !dir.exists() {
        return 0;
    }
    let mut total = 0u64;
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += dir_logical_bytes(&p);
        } else if p.is_file() {
            total += entry.metadata().unwrap().len();
        }
    }
    total
}

fn attach_fast_ok_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn create_rust_fixture(root: &Path, files: usize) -> BTreeMap<String, String> {
    fs::create_dir_all(root).unwrap();
    let mut base = BTreeMap::new();
    for j in 0..files {
        let mut src = String::new();
        for k in 0..6usize {
            let _ = writeln!(src, "pub fn f{j}_{k}() -> i32 {{ {} }}", j + k);
        }
        let rel = format!("file{j:03}.rs");
        fs::write(root.join(&rel), &src).unwrap();
        base.insert(rel, src);
    }
    base
}

#[test]
fn sealed_log_sparse_state_and_cumulative_checkpoints_preserve_history_replay_signatures_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("ket-home");
    let base_files = create_rust_fixture(&root, 40);
    let (_, _, dev_kp) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();

    let mut expected_snapshots: BTreeMap<usize, BTreeMap<String, String>> = BTreeMap::new();
    expected_snapshots.insert(0, base_files.clone());
    let mut current_files = base_files.clone();

    for i in 1..=40usize {
        let idx = if i <= 35 { 20 } else { (i * 3) % 40 };
        let rel = format!("file{idx:03}.rs");
        let updated = format!(
            "{}\npub fn ket_hist_change_{idx}() -> i32 {{ {i} }}\n",
            base_files[&rel]
        );
        fs::write(root.join(&rel), &updated).unwrap();
        current_files.insert(rel, updated);
        let report = land_human_lens_detailed(&root, &mut ws, "dev", &format!("edit {i}")).unwrap();
        assert!(report.ok, "edit {i} failed: {}", report.format_human());
        if matches!(i, 1 | 20 | 33 | 40) {
            expected_snapshots.insert(i, current_files.clone());
        }
    }

    let tip = ws.log.sign_tip(&dev_kp).unwrap();
    let tip_path = tmp.path().join("tip.json");
    fs::write(&tip_path, ket_crypto::schema::encode(&tip).unwrap()).unwrap();
    let expected_dag = ws.repo.dag.clone();
    let expected_root = ws.repo.graph.merkle_root_hex();
    drop(ws);

    let ket_dir = root.join(".ket");
    let state_json: Value = serde_json::from_slice(&fs::read(ket_dir.join("state.json")).unwrap()).unwrap();
    assert!(
        state_json
            .get("patchCatalog")
            .and_then(Value::as_object)
            .is_none_or(serde_json::Map::is_empty),
        "committed patches must not be duplicated in state.json patchCatalog"
    );

    let prefix_json: Value =
        serde_json::from_slice(&fs::read(ket_dir.join("checkpoints/latest.prefix")).unwrap())
            .unwrap();
    assert!(
        prefix_json
            .get("writerPatches")
            .and_then(Value::as_object)
            .is_none_or(serde_json::Map::is_empty),
        "latest.prefix must use writerPatchIndices instead of duplicating signed writerPatches"
    );
    assert!(
        !prefix_json["writerPatchIndices"]
            .as_object()
            .unwrap()
            .is_empty()
    );

    let cp_files: Vec<String> = fs::read_dir(ket_dir.join("checkpoints"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        cp_files.len() <= 8,
        "cumulative checkpoints must not accumulate F1..F39; got {cp_files:?}"
    );

    let pre_total = dir_logical_bytes(&ket_dir);
    let pre_log_jsonl = fs::metadata(ket_dir.join("log.jsonl")).unwrap().len();

    let gc_report = run_local_gc(
        &root,
        &GcOptions {
            dry_run: false,
            grace_secs: 0,
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(gc_report.sealed_log_entries, 40);
    assert!(ket_dir.join("log.klog").is_file());
    assert_eq!(fs::metadata(ket_dir.join("log.jsonl")).unwrap().len(), 0);

    let post_total = dir_logical_bytes(&ket_dir);
    let post_log_klog = fs::metadata(ket_dir.join("log.klog")).unwrap().len();
    assert!(
        post_log_klog < pre_log_jsonl * 75 / 100,
        "log.klog ({post_log_klog} B) must be significantly smaller than log.jsonl ({pre_log_jsonl} B)"
    );
    assert!(
        post_total < pre_total,
        "compacted store ({post_total} B) must be smaller than pre-maintenance ({pre_total} B)"
    );

    let fsck_msg = fsck(&root, false, Some(&tip_path)).unwrap();
    assert!(fsck_msg.contains("signed entries 40"), "{fsck_msg}");
    assert!(fsck_msg.contains("attestation verified"), "{fsck_msg}");

    let mut reopened = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    attach_fast_ok_verifier(&mut reopened);
    assert!(
        reopened.startup_timings.used_prefix_cache,
        "reopen after compaction must still hit the verified prefix cache fast path"
    );
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(reopened.repo.dag, expected_dag);

    reopened.ensure_patch_catalog_hydrated().unwrap();
    let track_ids = reopened.tracks.tracks["dev"].patch_ids.clone();
    assert_eq!(track_ids.len(), 40);
    for (frontier_idx, expected_files) in &expected_snapshots {
        let hist_graph = if *frontier_idx == 0 {
            reopened.genesis_graph.clone()
        } else {
            reopened
                .tracks
                .materialize_graph(&track_ids[..*frontier_idx])
                .unwrap()
        };
        let checkout_dir = tempfile::tempdir().unwrap();
        open_human_lens(
            &reopened.registry,
            &hist_graph,
            checkout_dir.path(),
            &format!("F{frontier_idx}"),
        )
        .unwrap();
        for (rel, expected_src) in expected_files {
            let actual = fs::read_to_string(checkout_dir.path().join(rel)).unwrap();
            assert_eq!(
                actual, *expected_src,
                "historical checkout mismatch at F{frontier_idx} for {rel}"
            );
        }
    }

    for i in 41..=43usize {
        let rel = "file020.rs";
        let updated = format!(
            "{}\npub fn ket_hist_change_20() -> i32 {{ {i} }}\n",
            base_files[rel]
        );
        fs::write(root.join(rel), &updated).unwrap();
        let report =
            land_human_lens_detailed(&root, &mut reopened, "dev", &format!("post-compact {i}"))
                .unwrap();
        assert!(report.ok, "post-compact edit {i} failed");
    }
    let final_root = reopened.repo.graph.merkle_root_hex();
    drop(reopened);

    assert!(fs::metadata(ket_dir.join("log.jsonl")).unwrap().len() > 0);
    let post_tail_fsck = fsck(&root, false, None).unwrap();
    assert!(post_tail_fsck.contains("signed entries 43"), "{post_tail_fsck}");

    let reopened_tail = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(reopened_tail.log.entries.len(), 43);
    assert_eq!(reopened_tail.repo.graph.merkle_root_hex(), final_root);
}

#[test]
fn compaction_preserves_sync_pinned_releases_confidentiality_and_crypto_shredding() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("ket-home");
    let base_files = create_rust_fixture(&root, 12);
    let (_, _, dev_kp) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();

    let enc_kp = ActorEncryptionKeyPair::generate_bound(&dev_kp).unwrap();
    ws.register_actor_encryption_key(&enc_kp.public_only(), Some(&dev_kp))
        .unwrap();
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/dev".to_string(),
            key_name: "API_TOKEN".to_string(),
            env_name: "dev".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("History storage test secret".to_string()),
            plaintext_value: b"super-secret-value-123".to_vec(),
        },
        Some(&dev_kp),
        Some(&enc_kp),
    )
    .unwrap();

    let lms_path = root.join(".ket/lms-release-key.json");
    let mut lms = LmsReleaseKeyPair::create_persisted(
        &lms_path,
        "hist-release-key",
        HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let pinned_frontier = ws.repo.frontier_id();
    let att = ws
        .sign_release_snapshot(&lms_path, &mut lms, "v1.0.0-hist")
        .unwrap();
    pin_release_attestation_for_gc(&root, &att).unwrap();

    for i in 1..=8usize {
        let rel = format!("file{:03}.rs", i % 12);
        let updated = format!(
            "{}\npub fn extra_{i}() -> i32 {{ {i} }}\n",
            base_files[&rel]
        );
        fs::write(root.join(&rel), &updated).unwrap();
        let report = land_human_lens_detailed(&root, &mut ws, "dev", &format!("change {i}")).unwrap();
        assert!(report.ok);
    }

    let gc_report = ws
        .run_gc(
            &GcOptions {
                dry_run: false,
                grace_secs: 0,
                compact: true,
                ..GcOptions::default()
            },
            None,
        )
        .unwrap();
    assert!(gc_report.sealed_log_entries >= 9);

    assert!(
        root.join(format!(".ket/checkpoints/{pinned_frontier}.json"))
            .is_file(),
        "pinned release checkpoint {pinned_frontier} must survive compaction"
    );

    let packs_dir = root.join(".ket/objects/packs");
    if packs_dir.is_dir() {
        for entry in fs::read_dir(&packs_dir).unwrap().flatten() {
            let bytes = fs::read(entry.path()).unwrap();
            assert!(
                !bytes
                    .windows(b"super-secret-value-123".len())
                    .any(|w| w == b"super-secret-value-123"),
                "plaintext secret must never appear inside .kpack"
            );
        }
    }

    let remote_dir = tempfile::tempdir().unwrap();
    remote::push(&ws, remote_dir.path()).unwrap();

    let clone_root = tmp.path().join("clone");
    let clone_home = tmp.path().join("clone-home");
    fs::create_dir_all(&clone_root).unwrap();
    init_ket_workspace_in(&clone_root, "clone-dev", Some(&clone_home)).unwrap();
    let mut clone_ws = KetWorkspaceServer::new_with_key_home(
        &clone_root,
        None,
        McpProfile::Full,
        Some(clone_home),
    )
    .unwrap();
    clone_ws
        .keys
        .register_public_key("dev", &dev_kp.public_key_b64);
    remote::pull(&mut clone_ws, remote_dir.path()).unwrap();
    assert_eq!(clone_ws.log.entries.len(), ws.log.entries.len());
    assert_eq!(
        clone_ws.repo.graph.merkle_root_hex(),
        ws.repo.graph.merkle_root_hex()
    );
    drop(clone_ws);
    fsck(&clone_root, false, None).unwrap();

    let shred_report = ws
        .run_gc(
            &GcOptions {
                dry_run: false,
                grace_secs: 0,
                compact: true,
                shred_scopes: vec!["secrets/dev".to_string()],
                shred_reason: Some("retention expiry".to_string()),
                ..GcOptions::default()
            },
            Some(&dev_kp),
        )
        .unwrap();
    assert_eq!(shred_report.shredded_scopes.len(), 1);
    drop(ws);
    fsck(&root, false, None).unwrap();
}

#[test]
fn sealed_log_crash_overlap_tamper_future_schema_and_legacy_state_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("ket-home");
    let base_files = create_rust_fixture(&root, 8);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();

    for i in 1..=6usize {
        let rel = "file002.rs";
        let updated = format!(
            "{}\npub fn crash_test() -> i32 {{ {i} }}\n",
            base_files[rel]
        );
        fs::write(root.join(rel), &updated).unwrap();
        assert!(land_human_lens_detailed(&root, &mut ws, "dev", &format!("e {i}")).unwrap().ok);
    }
    let expected_root = ws.repo.graph.merkle_root_hex();
    let all_entries_jsonl = fs::read(root.join(".ket/log.jsonl")).unwrap();
    let legacy_full_catalog: BTreeMap<String, _> = ws.tracks.patch_catalog.clone();
    drop(ws);

    run_local_gc(
        &root,
        &GcOptions {
            dry_run: false,
            grace_secs: 0,
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();

    let ket_dir = root.join(".ket");
    let klog_path = ket_dir.join("log.klog");
    let saved_klog = fs::read(&klog_path).unwrap();

    fs::write(ket_dir.join("log.jsonl"), &all_entries_jsonl).unwrap();
    let recovered = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    assert_eq!(recovered.log.entries.len(), 6);
    assert_eq!(recovered.repo.graph.merkle_root_hex(), expected_root);
    drop(recovered);
    fsck(&root, false, None).unwrap();
    fs::write(ket_dir.join("log.jsonl"), b"").unwrap();

    let mut tampered_klog = saved_klog.clone();
    tampered_klog[40] ^= 0xFF;
    fs::write(&klog_path, &tampered_klog).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .is_err()
    );
    assert!(fsck(&root, false, None).is_err());

    let mut future_klog = saved_klog.clone();
    future_klog[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&klog_path, &future_klog).unwrap();
    let err = fsck(&root, false, None).unwrap_err();
    assert!(err.contains("schemaVersion") && err.contains("Upgrade"), "{err}");

    fs::write(&klog_path, &saved_klog).unwrap();

    let state_path = ket_dir.join("state.json");
    let mut state_val: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    state_val["patchCatalog"] = serde_json::to_value(&legacy_full_catalog).unwrap();
    fs::write(&state_path, serde_json::to_vec(&state_val).unwrap()).unwrap();
    fsck(&root, false, None).unwrap();
    let compat_ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(compat_ws.repo.graph.merkle_root_hex(), expected_root);
    drop(compat_ws);

    let first_id = legacy_full_catalog.keys().next().unwrap().clone();
    state_val["patchCatalog"][&first_id]["intent"] = json!("tampered-intent");
    fs::write(&state_path, serde_json::to_vec(&state_val).unwrap()).unwrap();
    let tamper_err = fsck(&root, false, None).unwrap_err();
    assert!(
        tamper_err.contains("Patch catalog disagrees with log"),
        "{tamper_err}"
    );
}
