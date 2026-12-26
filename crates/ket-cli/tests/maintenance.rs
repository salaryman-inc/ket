use ket_crypto::{LogEntry, PatchLogStore};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn ket(root: &Path, args: &[&str], ok: bool) -> String {
    let home = root.parent().unwrap().join("ket-home");
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.success(), ok, "{args:?} {out:?}");
    String::from_utf8(if ok { out.stdout } else { out.stderr }).unwrap()
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("test.py"), "def price():\n    return 0\n").unwrap();
    fs::write(root.join("photo.png"), [255, 0, 123]).unwrap();
    ket(&root, &["init"], true);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("ket-home"));
    ws.ensure_agent("bot").unwrap();
    let result = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId":"bot","module":"test","symbol":"price","language":"py",
                "code":"def price():\n    return 1\n",
            }),
        )
        .unwrap();
    assert_eq!(result["status"], "collapsed", "{result}");
    ws.persist_all().unwrap();
    let att = ws.log.sign_tip(ws.keys.get("bot").unwrap()).unwrap();
    fs::write(root.join("tip.json"), serde_json::to_vec(&att).unwrap()).unwrap();
    (tmp, root)
}

fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn persistence_migrate_preserves_signed_bytes_and_backups_and_is_idempotent() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let files = [
        ".ket/config.json",
        ".ket/state.json",
        ".ket/log.jsonl",
        ".ket/metrics.jsonl",
        ".ket/checkpoints/latest.json",
        ".ket/checkpoints/latest.pack",
        ".ket-lens/manifest.json",
    ];
    let originals: Vec<_> = files
        .iter()
        .map(|name| {
            let path = root.join(name);
            let raw = fs::read_to_string(&path).unwrap();
            let legacy = raw.replace("\"schemaVersion\":1,", "");
            assert_ne!(legacy, raw, "{name}");
            fs::write(&path, legacy).unwrap();
            raw
        })
        .collect();
    fs::remove_file(root.join(".ket/objects/schema.json")).unwrap();
    ket(root, &["fsck", "--tip", "tip.json"], true);
    let log = root.join(".ket/log.jsonl");
    let before = fs::read(&log).unwrap();
    let report = ket(root, &["migrate"], true);
    let backup = Path::new(report.split_once("Backup at ").unwrap().1.trim());
    assert_eq!(fs::read(backup.join(".ket/log.jsonl")).unwrap(), before);
    assert!(!backup.join(".ket/human-key.json").exists());
    for (name, original) in files.iter().zip(originals) {
        assert_eq!(fs::read_to_string(root.join(name)).unwrap(), original);
    }
    assert!(ket(root, &["migrate"], true).contains("No changes"));
    assert!(ket(root, &["fsck", "--tip", "tip.json"], true).contains("attestation verified"));
    ket(root, &["status"], true);
}

#[test]
fn persistence_future_versions_block_open_migration_and_repair_before_writes() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let config = root.join(".ket/config.json");
    let legacy = fs::read_to_string(&config)
        .unwrap()
        .replace("\"schemaVersion\":1,", "");
    fs::write(&config, &legacy).unwrap();
    for name in [
        ".ket/state.json",
        ".ket/metrics.jsonl",
        ".ket/log.jsonl",
        ".ket/checkpoints/genesis.json",
        ".ket/checkpoints/F1.pack",
        ".ket-lens/manifest.json",
        ".ket/objects/schema.json",
    ] {
        let path = root.join(name);
        let raw = fs::read_to_string(&path).unwrap();
        let newer = raw.replacen("\"schemaVersion\":1", "\"schemaVersion\":99", 1);
        assert_ne!(newer, raw);
        fs::write(&path, &newer).unwrap();
        for args in [&["migrate"][..], &["fsck", "--repair"], &["status"]] {
            let error = ket(root, args, false);
            assert!(
                error.contains("schemaVersion") && error.contains("Upgrade"),
                "{name}: {error}"
            );
        }
        assert_eq!(fs::read_to_string(&config).unwrap(), legacy);
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
        fs::write(path, raw).unwrap();
    }
}

#[test]
fn persistence_fsck_checks_raw_blobs_and_all_checkpoints_and_only_repairs_packs() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let pack = root.join(".ket/checkpoints/genesis.pack");
    let expected = fs::read(&pack).unwrap();
    fs::remove_file(&pack).unwrap();
    assert!(ket(root, &["fsck"], false).contains("pack"));
    ket(root, &["fsck", "--repair"], true);
    assert_eq!(fs::read(&pack).unwrap(), expected);
    fs::write(&pack, "broken").unwrap();
    let cp = root.join(".ket/checkpoints/F1.json");
    let original = fs::read(&cp).unwrap();
    let mut manifest = json_file(&cp);
    manifest["merkleRootHex"] = json!("bad");
    fs::write(&cp, manifest.to_string()).unwrap();
    assert!(ket(root, &["fsck", "--repair"], false).contains("Merkle"));
    assert_eq!(fs::read(&pack).unwrap(), b"broken");
    fs::write(&cp, original).unwrap();
    ket(root, &["fsck", "--repair"], true);
    assert_eq!(fs::read(&pack).unwrap(), expected);
    for shard in fs::read_dir(root.join(".ket/objects"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
    {
        for object in fs::read_dir(shard.path()).unwrap().flatten() {
            let path = object.path();
            let data = fs::read(&path).unwrap();
            fs::write(&path, "tamper").unwrap();
            ket(root, &["fsck", "--repair"], false);
            assert_eq!(fs::read(&path).unwrap(), b"tamper");
            fs::remove_file(&path).unwrap();
            ket(root, &["fsck"], false);
            fs::write(path, data).unwrap();
        }
    }
    ket(root, &["fsck"], true);
}

#[test]
fn persistence_fsck_refuses_unsigned_or_forged_rehashed_entries_bad_state_and_torn_tail() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let path = root.join(".ket/log.jsonl");
    let raw = fs::read_to_string(&path).unwrap();
    let mut entry: LogEntry = serde_json::from_str(&raw).unwrap();
    for signature in [None, Some("forged".to_owned())] {
        entry.patch.signature = signature;
        entry.entry_hash = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch);
        fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();
        for args in [&["fsck", "--repair"][..], &["migrate"]] {
            assert!(ket(root, args, false).contains("signature"));
        }
    }
    let torn = format!("{raw}{{\"patch\":");
    fs::write(&path, &torn).unwrap();
    ket(root, &["fsck"], false);
    assert_eq!(fs::read_to_string(&path).unwrap(), torn);
    fs::write(&path, raw).unwrap();
    let mut tip = json_file(&root.join("tip.json"));
    tip["entryCount"] = json!(99);
    fs::write(root.join(".ket/log-tip.json"), tip.to_string()).unwrap();
    assert!(ket(root, &["fsck"], false).contains("attestation"));
    fs::remove_file(root.join(".ket/log-tip.json")).unwrap();
    let state = root.join(".ket/state.json");
    let saved = json_file(&state);
    for pointer in [
        "/frontierTips/F1/0",
        "/environments/dev/patchIds/0",
        "/logTip",
    ] {
        let mut broken = saved.clone();
        *broken.pointer_mut(pointer).unwrap() = json!("unknown");
        fs::write(&state, broken.to_string()).unwrap();
        ket(root, &["fsck"], false);
    }
    let mut broken = saved.clone();
    let id = saved["frontierTips"]["F1"][0].as_str().unwrap();
    broken["finality"]["records"][id]["state"] = json!("excised");
    fs::write(&state, broken.to_string()).unwrap();
    assert!(ket(root, &["fsck"], false).contains("finality"));
    fs::write(&state, saved.to_string()).unwrap();
    ket(root, &["excise", "bot"], true);
    ket(root, &["fsck"], true);
}

#[test]
fn persistence_doctor_reports_missing_tools_busy_lock_and_stale_daemon_without_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    let dir = root.join(".ket");
    fs::create_dir_all(&dir).unwrap();
    let file = fs::File::create(dir.join("lock")).unwrap();
    file.try_lock().unwrap();
    fs::write(
        dir.join("daemon.json"),
        r#"{"addr":"127.0.0.1:0","token":"never-display"}"#,
    )
    .unwrap();
    fs::write(dir.join("human-key.json"), "never-display").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dir.join("human-key.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&root)
        .arg("doctor")
        .env("PATH", "")
        .env("KET_HOME", &home)
        .env_remove("KET_TSC_CMD")
        .env_remove("KET_PYTHON_CMD")
        .env_remove("KET_SIGNING_KEY")
        .output()
        .unwrap();
    assert!(output.status.success());
    let report = String::from_utf8(output.stdout).unwrap();
    for text in [
        "tsc missing",
        "cargo missing",
        "python3 missing",
        "git missing",
        "busy",
        "stale",
        "sandbox",
    ] {
        assert!(report.contains(text), "{report}");
    }
    #[cfg(unix)]
    assert!(report.contains("chmod 600"));
    assert!(!report.contains("never-display"));
}

#[test]
fn persistence_recovery_refuses_to_downgrade_an_unknown_destination() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let dir = root.join(".ket");
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
    let tx = json!({"schemaVersion":1,"config":read("config.json"),"state":read("state.json"),
        "metrics":read("metrics.jsonl"),"log":read("log.jsonl")});
    fs::write(dir.join("transaction.json"), tx.to_string()).unwrap();
    let future = read("config.json").replace("\"schemaVersion\":1", "\"schemaVersion\":99");
    fs::write(dir.join("config.json"), &future).unwrap();
    assert!(ket(root, &["status"], false).contains("schemaVersion"));
    assert_eq!(read("config.json"), future);
    assert_eq!(json_file(&dir.join("transaction.json")), tx);
}

#[test]
fn persistence_fsck_rejects_a_signed_dangling_parent() {
    let (tmp, root) = fixture();
    let root = root.as_path();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("ket-home"));
    ws.ensure_agent("second").unwrap();
    let result = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId":"second","module":"other","language":"py","parents":["missing"],
                "code":"def other():\n    return 3\n"
            }),
        )
        .unwrap();
    assert_eq!(result["status"], "collapsed", "{result}");
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(ket(root, &["fsck"], false).contains("parent"));
}

#[test]
fn persistence_doctor_probes_loopback_without_forwarding_secrets() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let dir = root.join(".ket");
    fs::create_dir_all(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    fs::write(
        dir.join("daemon.json"),
        json!({
            "schemaVersion":1,"addr":format!("http://{addr}"),"token":"never-display"
        })
        .to_string(),
    )
    .unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = [0u8; 1024];
        let mut request = String::new();
        while !request.contains("initialize") {
            let n = stream.read(&mut bytes).unwrap();
            assert!(n > 0);
            request.push_str(&String::from_utf8_lossy(&bytes[..n]));
        }
        assert!(!request.contains("never-display"));
        let body = r#"{"result":{"serverInfo":{"name":"ket-rust"}}}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let report = ket(&root, &["doctor"], true);
    assert!(report.contains("Ket responding"), "{report}");
    assert!(!report.contains("never-display"));
    worker.join().unwrap();
}
