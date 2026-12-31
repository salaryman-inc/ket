use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, PatchLogStore};
use ket_daemon::workspace::maintenance::{
    classify_ket_rel_path, StoreEntryClass, BACKUP_MANIFEST_FILE,
};
use ket_daemon::{write_atomic, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn ket_with_home(cwd: &Path, home: &Path, args: &[&str], ok: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(cwd)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.success(),
        ok,
        "ket {args:?} in {} expected ok={ok}\nstdout:\n{}\nstderr:\n{}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(if ok { out.stdout } else { out.stderr }).unwrap()
}

fn signed_land(ws: &mut KetWorkspaceServer, mut args: Value, key: &ActorKeyPair) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    ws.call_tool("ket_land", &args).unwrap()
}

fn collect_tree_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(cur).unwrap().flatten().collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel == ".ket" || rel.starts_with(".ket/") || rel == ".ket-lens" || rel.starts_with(".ket-lens/") {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, &mut map);
    map
}

fn collect_all_rel_paths(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, cur: &Path, out: &mut Vec<String>) {
        if !cur.is_dir() {
            return;
        }
        for entry in fs::read_dir(cur).unwrap().flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap().flatten() {
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir_recursive(&from, &to);
        } else if from.is_file() {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn build_rich_workspace() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, ActorKeyPair) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 10\n\ndef tax():\n    return 1\n",
    )
    .unwrap();
    fs::write(root.join("billing.py"), "def bill():\n    return 100\n").unwrap();
    fs::write(root.join("logo.png"), [0x89, b'P', b'N', b'G', 1, 2, 3, 4]).unwrap();

    ket_with_home(&root, &home, &["init"], true);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let bot = ActorKeyPair::generate("bot-worker").unwrap();
    let bot_policy = CapabilityPolicy {
        allowed_nodes: vec![
            "py_fn_pricing_price".into(),
            "py_fn_pricing_tax".into(),
            "py_fn_billing_bill".into(),
        ],
        allow_new_network_effect: false,
        allow_new_db_effect: false,
        protected_witnesses: vec!["test_pricing".into()],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("bot-worker", &bot.public_key_b64, bot_policy);
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_human_public_key(
        "reviewer",
        &reviewer.public_key_b64,
        ws.policies["operator-local"].clone(),
    );

    let r1 = signed_land(
        &mut ws,
        json!({
            "actorId": "bot-worker",
            "module": "pricing",
            "symbol": "price",
            "language": "py",
            "intent": "raise base price to 20",
            "code": "def price():\n    return 20\n",
        }),
        &bot,
    );
    assert_eq!(r1["status"], "collapsed", "{r1}");

    let r2 = signed_land(
        &mut ws,
        json!({
            "actorId": "reviewer",
            "module": "billing",
            "symbol": "bill",
            "language": "py",
            "intent": "update billing constant",
            "code": "def bill():\n    return 250\n",
        }),
        &reviewer,
    );
    assert_eq!(r2["status"], "collapsed", "{r2}");

    // Exercise search index and witness index so derived caches are populated on disk.
    let search = ws
        .call_tool("ket_search", &json!({ "query": "250" }))
        .unwrap();
    assert!(
        search["totalMatching"].as_u64().unwrap_or(0) >= 1,
        "{search}"
    );
    let _status = ws.call_tool("ket_status", &json!({})).unwrap();
    ws.persist_all().unwrap();

    let tip_path = tmp.path().join("trusted-tip.json");
    let att = ws.log.sign_tip(&reviewer).unwrap();
    fs::write(&tip_path, serde_json::to_vec_pretty(&att).unwrap()).unwrap();

    let human_key_out = tmp.path().join("exported-operator-key.json");
    let local_signer = ws.local_signer().unwrap();
    fs::write(
        &human_key_out,
        ket_crypto::schema::encode(&local_signer).unwrap(),
    )
    .unwrap();
    drop(ws);

    // Sync in-place working tree to F2 so the workspace is clean.
    ket_with_home(&root, &home, &["sync", "--local"], true);

    (tmp, root, home, tip_path, bot)
}

#[test]
fn portable_backup_excludes_secrets_derived_caches_and_runtime_and_restores_equivalently_on_clean_machine(
) {
    let (tmp, root, home, tip_path, _bot) = build_rich_workspace();
    let ket_dir = root.join(".ket");

    // Populate representative derived, machine-local runtime, and secret/credential files.
    fs::create_dir_all(ket_dir.join("cache")).unwrap();
    fs::write(ket_dir.join("cache/sample.json"), b"{\"cached\":true}").unwrap();
    fs::write(
        ket_dir.join("daemon.json"),
        r#"{"schemaVersion":1,"addr":"http://127.0.0.1:4173","token":"super-secret-daemon-token","pid":99999}"#,
    )
    .unwrap();
    fs::write(ket_dir.join("daemon.lock"), b"").unwrap();
    fs::write(ket_dir.join("daemon.log"), b"daemon log line\n").unwrap();
    fs::write(ket_dir.join("lenses.json"), r#"{"schemaVersion":1,"lenses":[]}"#).unwrap();
    fs::write(ket_dir.join("advisory.json"), b"[]").unwrap();
    fs::write(ket_dir.join("preview-nonces.json"), b"{}").unwrap();
    fs::write(ket_dir.join("agent.key"), b"private-agent-secret").unwrap();
    fs::write(ket_dir.join("trust-anchor.key"), b"00".repeat(32)).unwrap();
    fs::create_dir_all(ket_dir.join("migration-backup-old")).unwrap();
    fs::write(
        ket_dir.join("migration-backup-old/config.json"),
        b"old-backup",
    )
    .unwrap();
    fs::create_dir_all(ket_dir.join(".staging-objects-old")).unwrap();
    fs::write(ket_dir.join(".staging-objects-old/partial"), b"tmp").unwrap();

    // 1. Storage inventory classifies every category accurately.
    let inv_raw = ket_with_home(&root, &home, &["backup", "inventory", "--json"], true);
    let inv: Value = serde_json::from_str(&inv_raw).unwrap();
    assert!(inv["portableAuthoritativeBytes"].as_u64().unwrap() > 0);
    assert!(inv["derivedRebuildableBytes"].as_u64().unwrap() > 0);
    assert!(inv["machineLocalRuntimeBytes"].as_u64().unwrap() > 0);
    assert!(inv["credentialSecretBytes"].as_u64().unwrap() > 0);

    // Capture original authoritative snapshots for equivalence assertions.
    let orig_log: Value =
        serde_json::from_str(&ket_with_home(&root, &home, &["log", "--json"], true)).unwrap();
    let orig_policy = ket_with_home(&root, &home, &["policy", "show"], true);
    let orig_actors = ket_with_home(&root, &home, &["actor", "list"], true);
    let orig_tracks = ket_with_home(&root, &home, &["track"], true);
    let mut orig_checkouts = BTreeMap::new();
    for frontier in ["F0", "F1", "F2"] {
        let out = tmp.path().join(format!("orig-{frontier}"));
        let summary = ket_with_home(
            &root,
            &home,
            &["checkout", frontier, "--out", out.to_str().unwrap()],
            true,
        );
        orig_checkouts.insert(
            frontier.to_string(),
            (
                summary.lines().next().unwrap().to_string(),
                collect_tree_bytes(&out),
            ),
        );
    }

    // 2. Create consistent portable backup.
    let backup_dir = tmp.path().join("portable-backup");
    let backup_json = ket_with_home(
        &root,
        &home,
        &[
            "backup",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
            "--tip",
            tip_path.to_str().unwrap(),
            "--json",
        ],
        true,
    );
    let backup_report: Value = serde_json::from_str(&backup_json).unwrap();
    assert_eq!(backup_report["manifest"]["containsSecrets"], json!(false));
    assert_eq!(backup_report["manifest"]["frontierId"], json!("F2"));
    assert_eq!(backup_report["manifest"]["logEntryCount"], json!(2));
    assert!(
        backup_report["manifest"]["excludedCounts"]["credentialSecret"]
            .as_u64()
            .unwrap()
            >= 3
    );
    assert!(
        backup_report["manifest"]["excludedCounts"]["derivedRebuildable"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert!(
        backup_report["manifest"]["excludedCounts"]["machineLocalRuntime"]
            .as_u64()
            .unwrap()
            >= 4
    );

    // Ensure ZERO secrets, derived caches, or runtime files exist anywhere in backup_dir.
    let backup_files = collect_all_rel_paths(&backup_dir);
    assert!(backup_files.contains(&BACKUP_MANIFEST_FILE.to_string()));
    for rel in &backup_files {
        if let Some(ket_rel) = rel.strip_prefix(".ket/") {
            assert_eq!(
                classify_ket_rel_path(ket_rel),
                StoreEntryClass::PortableAuthoritative,
                "unexpected non-authoritative file in portable backup: {rel}"
            );
        }
        let raw = fs::read(backup_dir.join(rel)).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.contains("super-secret-daemon-token"),
            "daemon bearer token leaked into {rel}"
        );
        assert!(
            !text.contains("private-agent-secret"),
            "agent secret leaked into {rel}"
        );
        assert!(
            !text.contains("privateKeyB64"),
            "signing secret leaked into {rel}"
        );
    }

    // 3. Verify backup read-only (with detached tip attestation).
    let verify_json = ket_with_home(
        &root,
        &home,
        &[
            "backup",
            "verify",
            backup_dir.to_str().unwrap(),
            "--tip",
            tip_path.to_str().unwrap(),
            "--json",
        ],
        true,
    );
    let verify_report: Value = serde_json::from_str(&verify_json).unwrap();
    assert_eq!(verify_report["tipAttested"], json!(true));
    assert_eq!(verify_report["containsSecrets"], json!(false));
    assert_eq!(verify_report["frontierId"], json!("F2"));

    // 4. Tampered backup and secret-injected backup must fail BEFORE activating target.
    let tampered_backup = tmp.path().join("tampered-backup");
    copy_dir_recursive(&backup_dir, &tampered_backup);
    let cfg_path = tampered_backup.join(".ket/config.json");
    let mut cfg_bytes = fs::read(&cfg_path).unwrap();
    cfg_bytes.push(b' ');
    fs::write(&cfg_path, cfg_bytes).unwrap();
    let clean_home = tmp.path().join("clean-machine-ket-home");
    let refused_target = tmp.path().join("should-not-activate");
    let tamper_err = ket_with_home(
        tmp.path(),
        &clean_home,
        &[
            "restore",
            tampered_backup.to_str().unwrap(),
            "--out",
            refused_target.to_str().unwrap(),
        ],
        false,
    );
    assert!(tamper_err.contains("corruption") || tamper_err.contains("mismatch"), "{tamper_err}");
    assert!(
        !refused_target.exists(),
        "failed restore must never activate target directory"
    );

    let injected_backup = tmp.path().join("injected-backup");
    copy_dir_recursive(&backup_dir, &injected_backup);
    fs::write(injected_backup.join(".ket/signer-key.json"), b"{}").unwrap();
    let inject_err = ket_with_home(
        tmp.path(),
        &clean_home,
        &["backup", "verify", injected_backup.to_str().unwrap()],
        false,
    );
    assert!(inject_err.contains("unexpected undeclared file"), "{inject_err}");

    // 5. Restore on a CLEAN MACHINE (brand-new empty KET_HOME, zero daemon, zero registry).
    let restored = tmp.path().join("clean-machine-restored");
    let restore_json = ket_with_home(
        tmp.path(),
        &clean_home,
        &[
            "restore",
            backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
            "--tip",
            tip_path.to_str().unwrap(),
            "--json",
        ],
        true,
    );
    let restore_report: Value = serde_json::from_str(&restore_json).unwrap();
    assert_eq!(restore_report["frontierId"], json!("F2"));
    assert_eq!(restore_report["containsSecrets"], json!(false));
    assert!(restore_report["checkedOutFiles"].as_u64().unwrap() >= 3);

    // Restored store immediately passes strict `ket fsck` without `--repair` and without daemon!
    let fsck_out = ket_with_home(
        &restored,
        &clean_home,
        &["fsck", "--tip", tip_path.to_str().unwrap()],
        true,
    );
    assert!(fsck_out.contains("Tip attestation verified"), "{fsck_out}");

    // Verify exact equivalence of log/signatures, permissions, actors, tracks, and historical checkouts.
    let restored_log: Value = serde_json::from_str(&ket_with_home(
        &restored,
        &clean_home,
        &["log", "--json"],
        true,
    ))
    .unwrap();
    assert_eq!(restored_log, orig_log);
    assert_eq!(
        ket_with_home(&restored, &clean_home, &["policy", "show"], true),
        orig_policy
    );
    assert_eq!(
        ket_with_home(&restored, &clean_home, &["actor", "list"], true),
        orig_actors
    );
    assert_eq!(
        ket_with_home(&restored, &clean_home, &["track"], true),
        orig_tracks
    );
    for frontier in ["F0", "F1", "F2"] {
        let out = tmp.path().join(format!("restored-{frontier}"));
        let summary = ket_with_home(
            &restored,
            &clean_home,
            &["checkout", frontier, "--out", out.to_str().unwrap()],
            true,
        );
        let (orig_header, orig_files) = &orig_checkouts[frontier];
        assert_eq!(summary.lines().next().unwrap(), orig_header.as_str());
        assert_eq!(collect_tree_bytes(&out), *orig_files);
    }

    // 6. Out-of-band credential recovery on the clean machine enables fresh signed landings.
    let transferred_key = tmp.path().join("exported-operator-key.json");
    ket_with_home(
        &restored,
        &clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            transferred_key.to_str().unwrap(),
        ],
        true,
    );
    fs::write(
        restored.join("pricing.py"),
        "def price():\n    return 30\n\ndef tax():\n    return 1\n",
    )
    .unwrap();
    let land_out = ket_with_home(
        &restored,
        &clean_home,
        &["land", "-m", "post-restore commit"],
        true,
    );
    assert!(land_out.contains("-> F3"), "{land_out}");
    ket_with_home(&restored, &clean_home, &["fsck"], true);
}

#[test]
fn moved_directory_service_uninstall_and_missing_registry_preserve_full_history_and_signing() {
    let (tmp, root, home, tip_path, _bot) = build_rich_workspace();

    // Open an external lens so `.ket/lenses.json` exists, plus stale daemon files.
    let ext_lens = tmp.path().join("ext-lens");
    ket_with_home(
        &root,
        &home,
        &["open", root.to_str().unwrap(), ext_lens.to_str().unwrap()],
        true,
    );
    assert!(root.join(".ket/lenses.json").is_file());

    let orig_log = ket_with_home(&root, &home, &["log", "--json"], true);
    let orig_policy = ket_with_home(&root, &home, &["policy", "show"], true);
    let orig_f1 = tmp.path().join("orig-f1");
    ket_with_home(
        &root,
        &home,
        &["checkout", "F1", "--out", orig_f1.to_str().unwrap()],
        true,
    );

    // Simulate service uninstall + missing registry + all caches removed.
    for rel in [
        ".ket/daemon.json",
        ".ket/daemon.lock",
        ".ket/daemon.start.lock",
        ".ket/daemon.land.lock",
        ".ket/daemon.log",
        ".ket/lenses.json",
        ".ket/lenses.lock",
        ".ket/advisory.json",
        ".ket/witness-index.bin",
    ] {
        let p = root.join(rel);
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    for dir in [".ket/cache", ".ket/search", ".ket/graph"] {
        let p = root.join(dir);
        if p.is_dir() {
            fs::remove_dir_all(p).unwrap();
        }
    }

    // Move the entire workspace to a completely different path.
    let moved = tmp.path().join("relocated/deep/moved-project");
    fs::create_dir_all(moved.parent().unwrap()).unwrap();
    fs::rename(&root, &moved).unwrap();

    ket_with_home(
        &moved,
        &home,
        &["fsck", "--tip", tip_path.to_str().unwrap()],
        true,
    );
    assert_eq!(ket_with_home(&moved, &home, &["log", "--json"], true), orig_log);
    assert_eq!(ket_with_home(&moved, &home, &["policy", "show"], true), orig_policy);

    let moved_f1 = tmp.path().join("moved-f1");
    ket_with_home(
        &moved,
        &home,
        &["checkout", "F1", "--out", moved_f1.to_str().unwrap()],
        true,
    );
    assert_eq!(collect_tree_bytes(&moved_f1), collect_tree_bytes(&orig_f1));

    // Landing continues to work directly from the moved directory (via opaque keyId).
    fs::write(moved.join("billing.py"), "def bill():\n    return 300\n").unwrap();
    let land = ket_with_home(&moved, &home, &["land", "-m", "after move"], true);
    assert!(land.contains("-> F3"), "{land}");
    ket_with_home(&moved, &home, &["fsck"], true);
}

#[test]
fn deleted_and_corrupted_derived_indexes_recover_safely_without_losing_history() {
    let (tmp, root, home, tip_path, _bot) = build_rich_workspace();
    let ket_dir = root.join(".ket");

    let orig_f2 = tmp.path().join("orig-f2");
    ket_with_home(
        &root,
        &home,
        &["checkout", "F2", "--out", orig_f2.to_str().unwrap()],
        true,
    );

    // Corrupt every derived index, cache, pack, prefix cache, stale temp file, and stale daemon.json.
    fs::create_dir_all(ket_dir.join("graph")).unwrap();
    fs::write(
        ket_dir.join(format!("graph/{}.kgraph", "a".repeat(96))),
        b"corrupt-kgraph-bytes",
    )
    .unwrap();
    fs::create_dir_all(ket_dir.join("search")).unwrap();
    fs::write(ket_dir.join("search/index.v1.bin"), b"corrupt-search").unwrap();
    fs::write(ket_dir.join("search/delta.v1.bin"), b"corrupt-delta").unwrap();
    fs::write(ket_dir.join("witness-index.bin"), b"corrupt-witness").unwrap();
    fs::create_dir_all(ket_dir.join("cache")).unwrap();
    fs::write(ket_dir.join("cache/bad.json"), b"{not-json").unwrap();
    fs::create_dir_all(ket_dir.join("objects/packs")).unwrap();
    fs::write(
        ket_dir.join("objects/packs/.ket-pack-tmp-crashed"),
        b"partial-pack",
    )
    .unwrap();
    fs::create_dir_all(ket_dir.join(".staging-objects-crashed")).unwrap();
    fs::write(ket_dir.join(".staging-objects-crashed/part"), b"partial").unwrap();
    fs::write(ket_dir.join("daemon.json"), b"{truncated-daemon-json").unwrap();
    // Use valid non-object JSON `[]` to verify non-schema corruption is repaired cleanly.
    fs::write(ket_dir.join("checkpoints/genesis.pack"), b"[]").unwrap();
    fs::write(ket_dir.join("checkpoints/latest.prefix"), b"[]").unwrap();

    // Plain fsck reports pack/temp issues without mutating.
    let err = ket_with_home(&root, &home, &["fsck"], false);
    assert!(
        err.contains("pack") || err.contains("temp"),
        "expected pack/temp error, got: {err}"
    );

    // `fsck --repair` repairs derived packs/prefix and prunes corrupt non-authoritative indexes & temps.
    let repair_out = ket_with_home(
        &root,
        &home,
        &["fsck", "--repair", "--tip", tip_path.to_str().unwrap()],
        true,
    );
    assert!(repair_out.contains("Derived indexes:"), "{repair_out}");
    assert!(repair_out.contains("pruned"), "{repair_out}");
    assert!(!ket_dir.join("search/index.v1.bin").exists());
    assert!(!ket_dir.join("witness-index.bin").exists());
    assert!(!ket_dir.join("objects/packs/.ket-pack-tmp-crashed").exists());
    assert!(!ket_dir.join(".staging-objects-crashed").exists());
    assert!(!ket_dir.join("daemon.json").exists());

    // Strict fsck now passes and queries rebuild indexes cleanly.
    ket_with_home(
        &root,
        &home,
        &["fsck", "--tip", tip_path.to_str().unwrap()],
        true,
    );
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let search = ws
        .call_tool("ket_search", &json!({ "query": "250" }))
        .unwrap();
    assert!(
        search["totalMatching"].as_u64().unwrap_or(0) >= 1,
        "{search}"
    );
    drop(ws);

    // Also delete latest.json & all derived indexes completely: replay from genesis + log recovers!
    fs::remove_file(ket_dir.join("checkpoints/latest.json")).unwrap();
    fs::remove_file(ket_dir.join("checkpoints/latest.pack")).unwrap();
    fs::remove_file(ket_dir.join("checkpoints/latest.prefix")).unwrap();
    if ket_dir.join("search").is_dir() {
        fs::remove_dir_all(ket_dir.join("search")).unwrap();
    }
    if ket_dir.join("witness-index.bin").is_file() {
        fs::remove_file(ket_dir.join("witness-index.bin")).unwrap();
    }
    ket_with_home(
        &root,
        &home,
        &["fsck", "--tip", tip_path.to_str().unwrap()],
        true,
    );
    let recovered_f2 = tmp.path().join("recovered-f2");
    ket_with_home(
        &root,
        &home,
        &["checkout", "F2", "--out", recovered_f2.to_str().unwrap()],
        true,
    );
    assert_eq!(
        collect_tree_bytes(&recovered_f2),
        collect_tree_bytes(&orig_f2)
    );
}

#[test]
fn disconnected_drives_and_unavailable_paths_fail_closed_without_creating_phantom_stores() {
    let (tmp, root, home, _tip_path, _bot) = build_rich_workspace();

    // Place backing repo under a simulated removable drive mount.
    let mount = tmp.path().join("removable-drive");
    let mounted_repo = mount.join("repo");
    fs::create_dir_all(&mount).unwrap();
    fs::rename(&root, &mounted_repo).unwrap();

    // Open an external lens bound to the mounted repo.
    let lens_dir = tmp.path().join("local-lens");
    ket_with_home(
        &mounted_repo,
        &home,
        &[
            "open",
            mounted_repo.to_str().unwrap(),
            lens_dir.to_str().unwrap(),
        ],
        true,
    );

    // Disconnect the drive (move the repo off the mountpoint, leaving `mount` empty).
    let offline_repo = tmp.path().join("unmounted-repo-storage");
    fs::rename(&mounted_repo, &offline_repo).unwrap();
    assert!(!mounted_repo.exists());

    for args in [
        &["status"][..],
        &["log"][..],
        &["diff"][..],
        &["land", "-m", "should fail"][..],
        &["sync", "--local"][..],
    ] {
        let err = ket_with_home(&lens_dir, &home, args, false);
        assert!(
            err.contains("unavailable") || err.contains("disconnected") || err.contains("moved"),
            "{args:?}: {err}"
        );
        // Critical: never create a phantom `.ket` directory on an unmounted path!
        assert!(
            !mounted_repo.exists(),
            "command {args:?} created phantom path at disconnected mount!"
        );
    }

    // Backup/restore targeting an unavailable/disconnected mount parent must also fail cleanly.
    let missing_mount_backup = tmp.path().join("missing-drive/nested/backup");
    let backup_err = ket_with_home(
        &offline_repo,
        &home,
        &["backup", "create", "--out", missing_mount_backup.to_str().unwrap()],
        false,
    );
    assert!(
        backup_err.contains("unavailable") || backup_err.contains("disconnected"),
        "{backup_err}"
    );
    assert!(!tmp.path().join("missing-drive").exists());

    // Reconnect the drive -> lens immediately works again.
    fs::rename(&offline_repo, &mounted_repo).unwrap();
    ket_with_home(&lens_dir, &home, &["status"], true);
    ket_with_home(&lens_dir, &home, &["log"], true);
}

#[test]
fn upgrade_migration_and_interrupted_transaction_recovery_preserve_committed_history() {
    let (tmp, root, home, _tip_path, bot) = build_rich_workspace();
    let ket_dir = root.join(".ket");

    // 1. Simulate legacy pre-schemaVersion files and run upgrade migration.
    for rel in ["config.json", "state.json", "log.jsonl", "metrics.jsonl"] {
        let p = ket_dir.join(rel);
        let raw = fs::read_to_string(&p).unwrap();
        let legacy = raw.replace("\"schemaVersion\":1,", "");
        assert_ne!(legacy, raw, "{rel}");
        fs::write(&p, legacy).unwrap();
    }
    let migrate_out = ket_with_home(&root, &home, &["migrate"], true);
    assert!(migrate_out.contains("Backup at"), "{migrate_out}");
    ket_with_home(&root, &home, &["fsck"], true);

    // 2. Capture pre-F3 state, land F3, then simulate a crash mid-append with valid transaction.json.
    let pre_config = fs::read_to_string(ket_dir.join("config.json")).unwrap();
    let pre_state = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let pre_log = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap();
    let pre_metrics = fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap();

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let r3 = signed_land(
        &mut ws,
        json!({
            "actorId": "bot-worker",
            "module": "pricing",
            "symbol": "tax",
            "language": "py",
            "intent": "committed F3 before crash",
            "code": "def tax():\n    return 5\n",
        }),
        &bot,
    );
    assert_eq!(r3["status"], "collapsed", "{r3}");
    ws.persist_all().unwrap();
    let expected_f3_root = ws.repo.graph.merkle_root_hex();
    drop(ws);

    let post_config = fs::read_to_string(ket_dir.join("config.json")).unwrap();
    let post_state = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let post_log = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap();
    let post_metrics = fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap();
    let log_suffix = post_log.strip_prefix(&pre_log).unwrap().to_string();
    let metrics_suffix = post_metrics.strip_prefix(&pre_metrics).unwrap().to_string();

    let journal = json!({
        "schemaVersion": 1,
        "config": post_config,
        "state": post_state,
        "log": {
            "prev_len": pre_log.len(),
            "prev_sha512": hex::encode(Sha512::digest(pre_log.as_bytes())),
            "new_sha512": hex::encode(Sha512::digest(post_log.as_bytes())),
            "appended_suffix": log_suffix,
        },
        "metrics": {
            "prev_len": pre_metrics.len(),
            "prev_sha512": hex::encode(Sha512::digest(pre_metrics.as_bytes())),
            "new_sha512": hex::encode(Sha512::digest(post_metrics.as_bytes())),
            "appended_suffix": metrics_suffix,
        }
    });

    // Rewind disk files to simulate crash mid-append (torn log line + old state + pending journal).
    let mut torn_log = pre_log;
    torn_log.push_str(&log_suffix[..log_suffix.len() / 2]);
    write_atomic(&ket_dir.join("config.json"), pre_config.as_bytes()).unwrap();
    write_atomic(&ket_dir.join("state.json"), pre_state.as_bytes()).unwrap();
    write_atomic(&ket_dir.join("log.jsonl"), torn_log.as_bytes()).unwrap();
    write_atomic(&ket_dir.join("metrics.jsonl"), pre_metrics.as_bytes()).unwrap();
    write_atomic(
        &ket_dir.join("transaction.json"),
        serde_json::to_vec(&journal).unwrap().as_slice(),
    )
    .unwrap();

    // `fsck` and `backup create` without `--recover` must refuse without mutating pending journal.
    assert!(ket_with_home(&root, &home, &["fsck"], false).contains("Pending transaction"));
    let backup_dir = tmp.path().join("recovered-backup");
    assert!(ket_with_home(
        &root,
        &home,
        &["backup", "create", "--out", backup_dir.to_str().unwrap()],
        false
    )
    .contains("Pending transaction"));
    assert!(ket_dir.join("transaction.json").is_file());
    assert!(!backup_dir.exists());

    // `backup create --recover` completes the interrupted transaction idempotently and backs up F3!
    let backup_json = ket_with_home(
        &root,
        &home,
        &[
            "backup",
            "create",
            "--recover",
            "--out",
            backup_dir.to_str().unwrap(),
            "--json",
        ],
        true,
    );
    let report: Value = serde_json::from_str(&backup_json).unwrap();
    assert_eq!(report["manifest"]["frontierId"], json!("F3"));
    assert_eq!(report["manifest"]["merkleRootHex"], json!(expected_f3_root));
    assert!(!ket_dir.join("transaction.json").exists());
    ket_with_home(&root, &home, &["fsck"], true);

    // Simulate post-publish crash (transaction.json left after all files already published) -> idempotent!
    write_atomic(
        &ket_dir.join("transaction.json"),
        serde_json::to_vec(&journal).unwrap().as_slice(),
    )
    .unwrap();
    ket_with_home(&root, &home, &["status"], true);
    assert!(!ket_dir.join("transaction.json").exists());
    let log_after: Value =
        serde_json::from_str(&ket_with_home(&root, &home, &["log", "--json"], true)).unwrap();
    assert_eq!(log_after["entries"].as_array().unwrap().len(), 3);

    // Restore from the recovered backup on a clean machine -> exact F3!
    let clean_home = tmp.path().join("clean-home-tx");
    let restored = tmp.path().join("restored-after-tx");
    ket_with_home(
        tmp.path(),
        &clean_home,
        &[
            "restore",
            backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
        true,
    );
    let f3_out = tmp.path().join("restored-f3-export");
    let f3_summary = ket_with_home(
        &restored,
        &clean_home,
        &["checkout", "F3", "--out", f3_out.to_str().unwrap()],
        true,
    );
    assert!(f3_summary.contains(&expected_f3_root), "{f3_summary}");
    assert!(fs::read_to_string(f3_out.join("pricing.py"))
        .unwrap()
        .contains("return 5"));
}

#[test]
fn authoritative_corruption_fails_safely_and_preserves_evidence_for_diagnosis() {
    let (tmp, root, home, _tip_path, _bot) = build_rich_workspace();

    // Helper: copy workspace, corrupt one authoritative file, assert every maintenance command
    // fails safely AND leaves exact corrupt evidence bytes untouched AND emits no backup.
    let assert_corrupt_preserved = |label: &str, corrupt_fn: &dyn Fn(&Path) -> (PathBuf, Vec<u8>)| {
        let copy = tmp.path().join(format!("corrupt-{label}"));
        copy_dir_recursive(&root, &copy);
        let (target_file, corrupt_bytes) = corrupt_fn(&copy);

        ket_with_home(&copy, &home, &["fsck"], false);
        assert_eq!(
            fs::read(&target_file).unwrap(),
            corrupt_bytes,
            "{label}: fsck altered evidence"
        );
        ket_with_home(&copy, &home, &["fsck", "--repair"], false);
        assert_eq!(
            fs::read(&target_file).unwrap(),
            corrupt_bytes,
            "{label}: fsck --repair altered evidence"
        );
        ket_with_home(&copy, &home, &["migrate"], false);
        assert_eq!(
            fs::read(&target_file).unwrap(),
            corrupt_bytes,
            "{label}: migrate altered evidence"
        );
        let bad_backup = tmp.path().join(format!("bad-backup-{label}"));
        ket_with_home(
            &copy,
            &home,
            &["backup", "create", "--out", bad_backup.to_str().unwrap()],
            false,
        );
        assert!(
            !bad_backup.exists(),
            "{label}: backup must not emit directory on authoritative corruption"
        );
        assert_eq!(
            fs::read(&target_file).unwrap(),
            corrupt_bytes,
            "{label}: backup altered evidence"
        );
    };

    // 1. Corrupt object blob (SHA-384 mismatch)
    assert_corrupt_preserved("object-blob", &|ws_root| {
        let mut target = None;
        for shard in fs::read_dir(ws_root.join(".ket/objects")).unwrap().flatten() {
            let p = shard.path();
            if p.is_dir() && shard.file_name().len() == 2 {
                if let Some(obj) = fs::read_dir(&p).unwrap().flatten().next() {
                    target = Some(obj.path());
                    break;
                }
            }
        }
        let target = target.expect("expected loose object blob");
        let bytes = b"CORRUPT-OBJECT-EVIDENCE".to_vec();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });

    // 2. Corrupt log.jsonl (tampered entry)
    assert_corrupt_preserved("log-jsonl", &|ws_root| {
        let target = ws_root.join(".ket/log.jsonl");
        let raw = fs::read_to_string(&target).unwrap();
        let mut first: ket_crypto::LogEntry =
            serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        first.patch.intent = "tampered-intent".into();
        first.entry_hash =
            PatchLogStore::compute_entry_hash(&first.prev_hash, &first.patch).unwrap();
        let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
        lines[0] = ket_crypto::schema::encode(&first).unwrap();
        let bytes = format!("{}\n", lines.join("\n")).into_bytes();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });

    // 3. Corrupt state.json (log tip mismatch)
    assert_corrupt_preserved("state-json", &|ws_root| {
        let target = ws_root.join(".ket/state.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        v["logTip"] = json!("0".repeat(128));
        let bytes = serde_json::to_vec(&v).unwrap();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });

    // 4. Corrupt config.json (trust-anchor HMAC violation)
    assert_corrupt_preserved("config-hmac", &|ws_root| {
        let target = ws_root.join(".ket/config.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        v["policies"]["bot-worker"]["allowNewNetworkEffect"] = json!(true);
        let bytes = serde_json::to_vec(&v).unwrap();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });

    // 5. Corrupt genesis.json (Merkle root mismatch)
    assert_corrupt_preserved("genesis-json", &|ws_root| {
        let target = ws_root.join(".ket/checkpoints/genesis.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        v["merkleRootHex"] = json!("deadbeef");
        let bytes = serde_json::to_vec(&v).unwrap();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });

    // 6. Corrupt transaction.json (preserved untouched on recovery failure)
    assert_corrupt_preserved("transaction-json", &|ws_root| {
        let target = ws_root.join(".ket/transaction.json");
        let bytes = b"{\"schemaVersion\":1,\"config\":\"bad\"}".to_vec();
        fs::write(&target, &bytes).unwrap();
        (target, bytes)
    });
}

#[test]
fn compacted_store_with_klog_kpack_and_revoked_actor_survives_backup_restore_and_kgraph_corruption()
{
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    for i in 0..24 {
        fs::write(
            root.join(format!("m{i}.py")),
            format!("def f{i}():\n    return {i}\n"),
        )
        .unwrap();
    }
    ket_with_home(&root, &home, &["init"], true);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let temp_bot = ActorKeyPair::generate("temp-bot").unwrap();
    ws.register_public_key_agent(
        "temp-bot",
        &temp_bot.public_key_b64,
        CapabilityPolicy::default(),
    );
    let r1 = signed_land(
        &mut ws,
        json!({
            "actorId": "temp-bot",
            "module": "m0",
            "symbol": "f0",
            "language": "py",
            "intent": "edit before revocation",
            "code": "def f0():\n    return 111\n",
        }),
        &temp_bot,
    );
    assert_eq!(r1["status"], "collapsed", "{r1}");
    let r2 = signed_land(
        &mut ws,
        json!({
            "actorId": "temp-bot",
            "module": "m1",
            "symbol": "f1",
            "language": "py",
            "intent": "second edit before revocation",
            "code": "def f1():\n    return 222\n",
        }),
        &temp_bot,
    );
    assert_eq!(r2["status"], "collapsed", "{r2}");
    ws.persist_all().unwrap();
    drop(ws);

    // Revoke temp-bot after its commits: history must remain verifiable while actor stays revoked.
    ket_with_home(&root, &home, &["actor", "revoke", "temp-bot"], true);
    ket_with_home(
        &root,
        &home,
        &["gc", "--compact", "--grace-secs", "0"],
        true,
    );
    assert!(root.join(".ket/log.klog").is_file());

    // Corrupt any generated `.kgraph` companion index and verify `fsck --repair` recovers cleanly.
    let graph_dir = root.join(".ket/graph");
    if graph_dir.is_dir() {
        for entry in fs::read_dir(&graph_dir).unwrap().flatten() {
            if entry.path().extension().and_then(|s| s.to_str()) == Some("kgraph") {
                fs::write(entry.path(), b"corrupt-kgraph-header").unwrap();
            }
        }
        let repair_msg = ket_with_home(&root, &home, &["fsck", "--repair"], true);
        assert!(repair_msg.contains("Derived indexes:"), "{repair_msg}");
    }

    let orig_f1 = tmp.path().join("orig-f1");
    let orig_f2 = tmp.path().join("orig-f2");
    ket_with_home(
        &root,
        &home,
        &["checkout", "F1", "--out", orig_f1.to_str().unwrap()],
        true,
    );
    ket_with_home(
        &root,
        &home,
        &["checkout", "F2", "--out", orig_f2.to_str().unwrap()],
        true,
    );
    let orig_actors = ket_with_home(&root, &home, &["actor", "list"], true);
    assert!(orig_actors.contains("revoked"), "{orig_actors}");

    // Backup compacted store and restore onto a clean machine.
    let backup_dir = tmp.path().join("compacted-backup");
    ket_with_home(
        &root,
        &home,
        &["backup", "create", "--out", backup_dir.to_str().unwrap()],
        true,
    );
    assert!(backup_dir.join(".ket/log.klog").is_file());
    assert!(!backup_dir.join(".ket/graph").exists());

    let clean_home = tmp.path().join("clean-compacted-home");
    let restored = tmp.path().join("restored-compacted");
    ket_with_home(
        tmp.path(),
        &clean_home,
        &[
            "restore",
            backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
        true,
    );
    ket_with_home(&restored, &clean_home, &["fsck"], true);
    assert_eq!(
        ket_with_home(&restored, &clean_home, &["actor", "list"], true),
        orig_actors
    );

    let rest_f1 = tmp.path().join("rest-f1");
    let rest_f2 = tmp.path().join("rest-f2");
    ket_with_home(
        &restored,
        &clean_home,
        &["checkout", "F1", "--out", rest_f1.to_str().unwrap()],
        true,
    );
    ket_with_home(
        &restored,
        &clean_home,
        &["checkout", "F2", "--out", rest_f2.to_str().unwrap()],
        true,
    );
    assert_eq!(collect_tree_bytes(&rest_f1), collect_tree_bytes(&orig_f1));
    assert_eq!(collect_tree_bytes(&rest_f2), collect_tree_bytes(&orig_f2));

    // Confirm revoked actor remains blocked on restored store.
    let mut restored_ws = KetWorkspaceServer::new(&restored, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&clean_home);
    assert!(restored_ws.access.revoked_actors.contains_key("temp-bot"));
    let denied = restored_ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "temp-bot",
                "module": "m2",
                "symbol": "f2",
                "language": "py",
                "prepareOnly": true,
                "code": "def f2():\n    return 999\n",
            }),
        )
        .unwrap();
    assert_eq!(denied["ok"], json!(false), "{denied}");
}
