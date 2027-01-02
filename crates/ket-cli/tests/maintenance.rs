use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, LogEntry, PatchLogStore};
use ket_workspace::{KetWorkspaceServer, McpProfile};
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

fn signed_land(
    ws: &mut KetWorkspaceServer,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    ws.call_tool("ket_land", &args).unwrap()
}

fn signed_solve(ws: &mut KetWorkspaceServer, key: &ActorKeyPair) -> Result<Value, String> {
    let prep = ws
        .call_tool("ket_solve", &json!({"actorId": key.actor_id, "prepareOnly": true}))?;
    let payload = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        prep["canonicalPayloadB64"].as_str().unwrap(),
    )
    .unwrap();
    let sig = key.sign_bytes(&payload)?;
    ws.call_tool(
        "ket_solve",
        &json!({
            "actorId": key.actor_id,
            "nonce": prep["nonce"],
            "timestamp": prep["timestamp"],
            "signature": sig,
        }),
    )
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
    let bot = ActorKeyPair::generate("bot").unwrap();
    ws.register_public_key_agent("bot", &bot.public_key_b64, CapabilityPolicy::default());
    let result = signed_land(
        &mut ws,
        json!({
            "actorId":"bot","module":"test","symbol":"price","language":"py",
            "code":"def price():\n    return 1\n",
        }),
        &bot,
    );
    assert_eq!(result["status"], "collapsed", "{result}");
    ws.persist_all().unwrap();
    let att = ws.log.sign_tip(&bot).unwrap();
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
        ".ket/checkpoints/latest.prefix",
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
        ".ket/checkpoints/latest.prefix",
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
            if !path.is_file() {
                continue;
            }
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
        entry.entry_hash = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch).unwrap();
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
        "/tracks/dev/patchIds/0",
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
    let preview: Value =
        serde_json::from_str(&ket(root, &["excise", "bot", "--dry-run", "--json"], true)).unwrap();
    let plan_id = preview["planId"].as_str().unwrap();
    ket(root, &["excise", "bot", "--plan", plan_id], true);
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
        "Witness sandbox backend:",
        "sandbox primitives:",
        "network=",
        "filesystem=",
        "resource_limits=",
        "kill_on_close=",
    ] {
        assert!(report.contains(text), "{report}");
    }
    #[cfg(unix)]
    assert!(report.contains("chmod 600"));
    assert!(!report.contains("never-display"));

    for sub in ["check", "land", "serve", "daemon start"] {
        let help = Command::new(env!("CARGO_BIN_EXE_ket"))
            .args(sub.split_whitespace()).arg("--help")
            .output()
            .unwrap();
        assert!(help.status.success(), "{sub} --help failed");
        let stdout = String::from_utf8_lossy(&help.stdout);
        assert!(
            stdout.contains("--unsafe-unsandboxed-witnesses"),
            "missing --unsafe-unsandboxed-witnesses on `ket {sub}`:\n{stdout}"
        );
    }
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
    ws.persist_all().unwrap();
    let rejected = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId":"second","module":"other","language":"py","parents":["missing"],
                "code":"def other():\n    return 3\n"
            }),
        )
        .unwrap_err();
    assert!(rejected.contains("Invalid causal parent"), "{rejected}");
    assert_eq!(ws.log.entries.len(), 1);
    assert_eq!(ws.repo.frontier_id(), "F1");
    ket(root, &["fsck"], true);

    let prepared = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId":"second","module":"other","language":"py","prepareOnly":true,
                "code":"def other():\n    return 3\n"
            }),
        )
        .unwrap();
    let mut dangling: CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    dangling.parents = vec!["missing".into()];
    let digest = ket_crypto::patch_digest_sha512(&dangling).unwrap();
    if let Some(ref mut auth) = dangling.authorization {
        auth.patch_digest_sha512 = digest;
    }
    let signer = ws.keys.get("second").unwrap().clone();
    sign_patch(&mut dangling, &signer).unwrap();
    ws.log.append(dangling).unwrap();
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(ket(root, &["fsck"], false).contains("parent"));
}

#[test]
fn causal_parent_validation_blocks_invalid_parents_across_direct_queued_signed_and_restart() {
    let (tmp, root) = fixture();
    let root = root.as_path();
    let home = tmp.path().join("ket-home");
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    ws.ensure_agent("direct").unwrap();
    let signed_key = ActorKeyPair::generate("signed").unwrap();
    ws.register_public_key_agent(
        "signed",
        &signed_key.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let bad_cases = [
        json!(["missing"]),
        json!(["p_1_bot", "p_1_bot"]),
        json!(["p_2_direct"]),
        json!([""]),
        json!([123]),
        json!("p_1_bot"),
    ];
    for bad in &bad_cases {
        for (tool, solve) in [("ket_land", true), ("ket_edit", false)] {
            let err = ws
                .call_tool(
                    tool,
                    &json!({
                        "actorId": "direct",
                        "module": "extra",
                        "language": "py",
                        "solve": solve,
                        "parents": bad,
                        "code": "def extra():\n    return 2\n"
                    }),
                )
                .unwrap_err();
            assert!(err.contains("causal parent"), "{tool} {bad}: {err}");
        }
    }
    for bad in [
        json!(["missing"]),
        json!(["p_1_bot", "p_1_bot"]),
        json!(["p_2_signed"]),
    ] {
        let prep_err = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "signed",
                    "module": "extra",
                    "language": "py",
                    "prepareOnly": true,
                    "parents": bad,
                    "code": "def extra():\n    return 2\n"
                }),
            )
            .unwrap_err();
        assert!(prep_err.contains("causal parent"), "prep {bad}: {prep_err}");
    }

    assert_eq!(ws.log.entries.len(), 1);
    assert!(ws.repo.pending_patches.is_empty());
    assert_eq!(ws.repo.frontier_id(), "F1");

    let mut valid_req = json!({
        "actorId": "signed",
        "symbol": "price",
        "language": "py",
        "prepareOnly": true,
        "parents": ["p_1_bot"],
        "code": "def price():\n    return 2\n"
    });
    let prepared = ws.call_tool("ket_land", &valid_req).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    assert_eq!(patch.id, "p_2_signed");
    valid_req["prepareOnly"] = json!(false);
    valid_req["clientSignature"] = json!(sign_patch(&mut patch, &signed_key).unwrap());
    let mut tampered = valid_req.clone();
    tampered["parents"] = json!(["missing"]);
    assert!(ws
        .call_tool("ket_land", &tampered)
        .unwrap_err()
        .contains("causal parent"));

    let landed = ws.call_tool("ket_land", &valid_req).unwrap();
    assert_eq!(landed["status"], "collapsed", "{landed}");
    assert_eq!(landed["patchId"], "p_2_signed");
    drop(ws);

    let mut reopened = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    assert_eq!(reopened.repo.frontier_id(), "F2");
    assert_eq!(reopened.log.entries.len(), 2);
    ket(root, &["fsck"], true);

    let a_key = ActorKeyPair::generate("a").unwrap();
    reopened.register_public_key_agent("a", &a_key.public_key_b64, CapabilityPolicy::default());
    reopened.ensure_agent("b").unwrap();
    let r1 = signed_land(
        &mut reopened,
        json!({
            "actorId": "a", "symbol": "price", "baseFrontier": "F1",
            "parents": ["p_1_bot"],
            "code": "def price():\n    return 10\n"
        }),
        &a_key,
    );
    assert_eq!(r1["status"], "superposition", "{r1}");
    let bad_resolve = reopened
        .call_tool(
            "ket_resolve",
            &json!({
                "actorId": "direct",
                "symbol": "price",
                "parents": ["missing"],
                "code": "def price():\n    return 30\n"
            }),
        )
        .unwrap_err();
    assert!(bad_resolve.contains("causal parent"), "{bad_resolve}");
    let prep_res = reopened
        .call_tool(
            "ket_resolve",
            &json!({
                "actorId": "signed",
                "symbol": "price",
                "prepareOnly": true,
                "code": "def price():\n    return 30\n"
            }),
        )
        .unwrap();
    let mut res_patch: CausalPatch =
        serde_json::from_value(prep_res["unsignedPatch"].clone()).unwrap();
    let res_sig = sign_patch(&mut res_patch, &signed_key).unwrap();
    let resolved = reopened
        .call_tool(
            "ket_resolve",
            &json!({
                "actorId": "signed",
                "symbol": "price",
                "clientSignature": res_sig,
                "code": "def price():\n    return 30\n"
            }),
        )
        .unwrap();
    assert_eq!(resolved["ok"], true, "{resolved}");
    ket(root, &["fsck"], true);

    let mut corrupt_pending = res_patch;
    corrupt_pending.id = "p_99_signed".into();
    corrupt_pending.parents = vec!["missing".into()];
    corrupt_pending.signature = None;
    let digest = ket_crypto::patch_digest_sha512(&corrupt_pending).unwrap();
    if let Some(ref mut auth) = corrupt_pending.authorization {
        auth.patch_digest_sha512 = digest;
    }
    sign_patch(&mut corrupt_pending, &signed_key).unwrap();
    reopened.repo.submit_patch(corrupt_pending);
    reopened.persist_all().unwrap();
    drop(reopened);

    let mut after_restart = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let solve_err = signed_solve(&mut after_restart, &signed_key).unwrap_err();
    assert!(solve_err.contains("causal parent"), "{solve_err}");
}

#[test]
#[allow(deprecated)]
fn legacy_request_signed_history_inspection_backup_and_explicit_resigning() {
    let (tmp, root) = fixture();
    let root = root.as_path();
    let home = tmp.path().join("ket-home");
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let agent_key = ActorKeyPair::generate("legacy-agent").unwrap();
    ws.register_public_key_agent(
        "legacy-agent",
        &agent_key.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let legacy_code = "def price():\n    return 2";
    let prep2 = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "legacy-agent",
                "symbol": "price",
                "language": "py",
                "prepareOnly": true,
                "intent": "legacy update",
                "code": legacy_code
            }),
        )
        .unwrap();
    let mut legacy_patch: CausalPatch =
        serde_json::from_value(prep2["unsignedPatch"].clone()).unwrap();
    let legacy_payload =
        ket_workspace::canonical_client_edit_payload("legacy-agent", "test", legacy_code);
    legacy_patch.signature = Some(agent_key.sign_bytes(&legacy_payload).unwrap());
    let legacy_id = legacy_patch.id.clone();
    ws.log.append(legacy_patch.clone()).unwrap();

    let mut dependent_patch = legacy_patch.clone();
    dependent_patch.id = "p_3_legacy-agent".into();
    dependent_patch.intent = "dependent update".into();
    dependent_patch.parents = vec![legacy_id.clone()];
    dependent_patch.mutates = vec![ket_core::GraphOp::MutateBody {
        node_id: "py_fn_test_price".into(),
        new_body: "def @{self}():\n    return 3".into(),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }];
    dependent_patch.signature = None;
    let digest = ket_crypto::patch_digest_sha512(&dependent_patch).unwrap();
    if let Some(ref mut auth) = dependent_patch.authorization {
        auth.patch_digest_sha512 = digest;
    }
    sign_patch(&mut dependent_patch, &agent_key).unwrap();
    ws.log.append(dependent_patch).unwrap();

    let mut forged_patch = legacy_patch;
    forged_patch.id = "p_4_legacy-agent".into();
    forged_patch.intent = "forged update".into();
    forged_patch.parents = vec!["p_3_legacy-agent".into()];
    forged_patch.mutates = vec![ket_core::GraphOp::MutateBody {
        node_id: "py_fn_test_price".into(),
        new_body: "def @{self}():\n    return 99".into(),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }];
    forged_patch.signature = Some("not-a-valid-signature".into());
    ws.log.append(forged_patch).unwrap();
    drop(ws);

    let original_log = fs::read(root.join(".ket/log.jsonl")).unwrap();
    assert!(ket(root, &["fsck"], false).contains("signature"));
    let log_err = ket(root, &["log"], false);
    assert!(log_err.contains("Audit verification failed"), "{log_err}");
    let bad_export = tmp.path().join("bad-export");
    ket(root, &["git-export", ".", bad_export.to_str().unwrap()], false);

    let inspect_json = ket(root, &["recover-legacy", "inspect", "--json"], true);
    assert_eq!(fs::read(root.join(".ket/log.jsonl")).unwrap(), original_log);
    let report: Value = serde_json::from_str(&inspect_json).unwrap();
    assert_eq!(report["totalEntries"], 4);
    assert_eq!(report["lastVerifiedPrefix"], 1);
    assert_eq!(report["legacyRequestSignedCount"], 1);
    assert_eq!(report["otherUnverifiedCount"], 1);
    assert_eq!(report["dependentEntriesCount"], 1);
    assert_eq!(report["entries"][0]["status"], "verified");
    assert_eq!(report["entries"][1]["status"], "legacy_request_signed");
    assert_eq!(report["entries"][2]["status"], "verified_after_unverified");
    assert_eq!(report["entries"][2]["dependsOnUnverified"], true);
    assert_eq!(report["entries"][3]["status"], "invalid_signature");

    let recovered = tmp.path().join("recovered");
    let backup = tmp.path().join("audit-backup");
    ket(
        root,
        &[
            "recover-legacy",
            "prepare",
            "--out",
            recovered.to_str().unwrap(),
            "--backup",
            backup.to_str().unwrap(),
        ],
        true,
    );

    assert_eq!(fs::read(root.join(".ket/log.jsonl")).unwrap(), original_log);
    assert!(ket(root, &["fsck"], false).contains("signature"));
    assert_eq!(
        fs::read(backup.join(".ket/log.jsonl")).unwrap(),
        original_log
    );
    assert!(!backup.join(".ket/human-key.json").exists());

    ket(&recovered, &["fsck"], true);
    let prefix_export = tmp.path().join("prefix-export");
    ket(
        &recovered,
        &["git-export", ".", prefix_export.to_str().unwrap()],
        true,
    );
    assert!(fs::read_to_string(prefix_export.join("test.py"))
        .unwrap()
        .contains("return 1"));

    let review = json_file(&recovered.join(".ket-recovery/review.json"));
    assert_eq!(review["candidates"].as_array().unwrap().len(), 3);
    assert!(review["candidates"][0]["diff"]
        .as_str()
        .unwrap()
        .contains("+    return 2"));

    let applied1 = ket(
        &recovered,
        &["recover-legacy", "apply", ".", "--entry", &legacy_id],
        true,
    );
    assert!(applied1.contains("Re-signed"), "{applied1}");
    ket(
        &recovered,
        &["recover-legacy", "apply", ".", "--entry", &legacy_id],
        false,
    );

    let applied2 = ket(
        &recovered,
        &["recover-legacy", "apply", ".", "--entry", "p_3_legacy-agent"],
        true,
    );
    assert!(applied2.contains("Re-signed"), "{applied2}");

    ket(&recovered, &["fsck"], true);
    let recovered_log = ket(&recovered, &["log"], true);
    assert_eq!(recovered_log.matches("signature=verified").count(), 3, "{recovered_log}");
    let final_export = tmp.path().join("final-export");
    ket(
        &recovered,
        &["git-export", ".", final_export.to_str().unwrap()],
        true,
    );
    let final_code = fs::read_to_string(final_export.join("test.py")).unwrap();
    assert!(final_code.contains("return 3"), "{final_code}");
    assert!(!final_code.contains("return 99"), "{final_code}");
    assert_eq!(fs::read(root.join(".ket/log.jsonl")).unwrap(), original_log);
}

#[test]
fn signed_landing_authorization_binds_env_mode_workspace_and_persists_through_queue_restart() {
    let (tmp, root) = fixture();
    let root = root.as_path();
    let home = tmp.path().join("ket-home");
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let agent = ActorKeyPair::generate("agent-auth").unwrap();
    ws.register_public_key_agent(
        "agent-auth",
        &agent.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    let human = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_human_public_key(
        "reviewer",
        &human.public_key_b64,
        ws.policies["operator-local"].clone(),
    );
    ws.persist_all().unwrap();

    let mut req = json!({
        "actorId": "agent-auth",
        "symbol": "price",
        "language": "py",
        "targetTrack": "prod",
        "solveMode": "queue",
        "humanCoSignerId": "reviewer",
        "prepareOnly": true,
        "code": "def price():\n    return 11\n"
    });
    let prepared = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prepared["ok"], true, "{prepared}");
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let mut auth: ket_core::LandingAuthorization =
        serde_json::from_value(prepared["authorization"].clone()).unwrap();
    assert_eq!(auth.version, 1);
    assert_eq!(auth.target_track, "prod");
    assert_eq!(auth.solve_mode, "queue");
    assert_eq!(auth.workspace_id, ws.workspace_id());

    let client_sig = sign_patch(&mut patch, &agent).unwrap();
    let human_sig = ket_crypto::sign_landing_approval(&mut auth, &human).unwrap();
    req["prepareOnly"] = json!(false);
    req["clientSignature"] = json!(client_sig);
    req["humanCoSignature"] = json!(human_sig);

    for (field, value) in [
        ("targetTrack", json!("staging")),
        ("solveMode", json!("immediate")),
        ("intent", json!("tampered intent")),
        ("code", json!("def price():\n    return 12\n")),
    ] {
        let mut altered = req.clone();
        altered[field] = value;
        let rejected = ws.call_tool("ket_land", &altered).unwrap();
        assert_eq!(rejected["status"], "security_rejected", "{field}: {rejected}");
    }

    let queued = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(queued["status"], "queued", "{queued}");
    let patch_id = queued["patchId"].as_str().unwrap().to_string();
    drop(ws);

    let mut reopened = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    assert_eq!(reopened.repo.pending_patches.len(), 1);
    let solved = signed_solve(&mut reopened, &human).unwrap();
    assert_eq!(solved["ok"], true, "{solved}");
    assert!(
        reopened.tracks.tracks["prod"]
            .patch_ids
            .contains(&patch_id),
        "{:?}",
        reopened.tracks.tracks["prod"].patch_ids
    );
    assert!(reopened.log.verify_integrity(Some(&reopened.keys)).ok);
    drop(reopened);
    ket(root, &["fsck"], true);

    let other_tmp = tempfile::tempdir().unwrap();
    let other_root = other_tmp.path().join("project");
    fs::create_dir(&other_root).unwrap();
    fs::write(other_root.join("test.py"), "def price():\n    return 9\n").unwrap();
    ket(&other_root, &["init"], true);
    let mut other_ws = KetWorkspaceServer::new(&other_root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(other_tmp.path().join("ket-home"));
    other_ws.register_public_key_agent(
        "agent-auth",
        &agent.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    other_ws.register_human_public_key(
        "reviewer",
        &human.public_key_b64,
        other_ws.policies["operator-local"].clone(),
    );
    assert_ne!(other_ws.workspace_id(), auth.workspace_id);
    let replayed = other_ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(replayed["status"], "security_rejected", "{replayed}");
}

#[test]
fn offline_verification_preserves_legacy_entries_without_landing_authorization() {
    let (tmp, root) = fixture();
    let root = root.as_path();
    let home = tmp.path().join("ket-home");
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let agent = ActorKeyPair::generate("v0-agent").unwrap();
    ws.register_public_key_agent(
        "v0-agent",
        &agent.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();
    let mut old_patch = ws.log.entries[0].patch.clone();
    old_patch.id = "p_2_v0-agent".into();
    old_patch.author = "v0-agent".into();
    old_patch.principal.as_mut().unwrap().actor_id = "v0-agent".into();
    old_patch.parents = vec!["p_1_bot".into()];
    old_patch.authorization = None;
    old_patch.signature = None;
    sign_patch(&mut old_patch, &agent).unwrap();
    assert!(ket_crypto::verify_patch_signature(&old_patch, &agent));
    ws.log.append(old_patch).unwrap();
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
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

#[test]
fn persistence_fsck_validates_and_repairs_prefix_cache_without_hiding_manifest_tampering() {
    let (_tmp, root) = fixture();
    let root = root.as_path();
    let prefix = root.join(".ket/checkpoints/latest.prefix");
    let manifest = root.join(".ket/checkpoints/latest.json");
    let expected_prefix = fs::read(&prefix).unwrap();
    let original_manifest = fs::read(&manifest).unwrap();

    fs::remove_file(&prefix).unwrap();
    assert!(ket(root, &["fsck"], false).contains("prefix cache"));
    ket(root, &["fsck", "--repair"], true);
    assert_eq!(fs::read(&prefix).unwrap(), expected_prefix);

    fs::write(&prefix, b"broken-prefix-cache").unwrap();
    assert!(ket(root, &["fsck"], false).contains("prefix cache"));
    let mut tampered = json_file(&manifest);
    tampered["prefixCacheSha512"] = json!("0".repeat(128));
    fs::write(&manifest, tampered.to_string()).unwrap();
    assert!(ket(root, &["fsck", "--repair"], false).contains("prefix cache digest"));
    assert_eq!(fs::read(&prefix).unwrap(), b"broken-prefix-cache");

    fs::write(&manifest, original_manifest).unwrap();
    ket(root, &["fsck", "--repair"], true);
    assert_eq!(fs::read(&prefix).unwrap(), expected_prefix);
    ket(root, &["fsck"], true);
}

#[test]
fn persistence_fsck_repairs_and_migrates_delta_packed_checkpoints() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    for i in 0..24 {
        fs::write(
            root.join(format!("m{i}.py")),
            format!("def f{i}():\n    return {i}\n"),
        )
        .unwrap();
    }
    ket(&root, &["init"], true);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("ket-home"));
    let bot = ActorKeyPair::generate("bot").unwrap();
    ws.register_public_key_agent("bot", &bot.public_key_b64, CapabilityPolicy::default());
    for (idx, val) in [(0, 100), (1, 200)] {
        let res = signed_land(
            &mut ws,
            json!({
                "actorId": "bot",
                "module": format!("m{idx}"),
                "symbol": format!("f{idx}"),
                "language": "py",
                "code": format!("def f{idx}():\n    return {val}\n"),
            }),
            &bot,
        );
        assert_eq!(res["status"], "collapsed", "{res}");
        ws.persist_all().unwrap();
    }
    let expected_root = ws.repo.graph.merkle_root_hex();
    drop(ws);

    let latest_manifest = json_file(&root.join(".ket/checkpoints/latest.json"));
    assert_eq!(latest_manifest["baseCheckpoint"], json!("genesis"));
    assert_eq!(latest_manifest["deltaPacks"], json!(["F2"]));
    assert!(!root.join(".ket/checkpoints/F1.json").exists());
    assert!(!root.join(".ket/checkpoints/F1.pack").exists());

    ket(&root, &["fsck"], true);

    let f2_pack = root.join(".ket/checkpoints/F2.pack");
    let orig_f2 = fs::read(&f2_pack).unwrap();
    fs::write(&f2_pack, b"broken-delta").unwrap();
    assert!(ket(&root, &["fsck"], false).contains("delta pack"));
    ket(&root, &["fsck", "--repair"], true);
    assert_eq!(fs::read(&f2_pack).unwrap(), orig_f2);
    ket(&root, &["fsck"], true);

    for rel in [
        ".ket/checkpoints/F2.pack",
        ".ket/checkpoints/latest.pack",
        ".ket/checkpoints/latest.json",
    ] {
        let p = root.join(rel);
        let raw = fs::read_to_string(&p).unwrap();
        let legacy = raw.replace("\"schemaVersion\":1,", "");
        assert_ne!(legacy, raw, "{rel}");
        fs::write(&p, legacy).unwrap();
    }
    ket(&root, &["migrate"], true);
    ket(&root, &["fsck"], true);

    let reopened = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("ket-home"));
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
}
