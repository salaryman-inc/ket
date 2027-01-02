use ket_workspace::{
    init_ket_workspace_in, open_human_lens, write_atomic, KetWorkspaceServer, McpProfile,
};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct Fixture {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    home: std::path::PathBuf,
}

impl Fixture {
    fn path(&self) -> &Path {
        &self.root
    }
}

fn open(root: &Path) -> Result<KetWorkspaceServer, String> {
    Ok(
        KetWorkspaceServer::new(root, None, McpProfile::Full)?
            .with_key_home(root.parent().unwrap().join("ket-home")),
    )
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir(&root).unwrap();
    for name in ["left", "right", "daemon"] {
        fs::write(
            root.join(format!("{name}.py")),
            format!("def {name}():\n    return 0\n"),
        )
        .unwrap();
    }
    init_ket_workspace_in(&root, "human-local", Some(&home)).unwrap();
    Fixture {
        _tmp: tmp,
        root,
        home,
    }
}

fn edit(ws: &mut KetWorkspaceServer, name: &str) {
    let bot = ws.keys.get("bot").unwrap().clone();
    let mut req = json!({
        "actorId": "bot", "module": name, "symbol": name,
        "language": "py", "code": format!("def {name}():\n    return 42\n"),
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    req["prepareOnly"] = json!(false);
    req["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &bot).unwrap());
    let result = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(result["status"], "collapsed", "{result}");
}

fn lock_handle(root: &Path) -> File {
    File::options()
        .read(true)
        .write(true)
        .open(root.join(".ket/lock"))
        .unwrap()
}

fn acquire_lock_eventually(lock: &File) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match lock.try_lock() {
            Ok(()) => return,
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(err) => panic!("expected workspace lock to become free: {err:?}"),
        }
    }
}

#[test]
fn persistence_concurrent_cli_lands_and_stale_daemon_preserve_every_edit() {
    let dir = fixture();
    let root = dir.path();
    let mut daemon = open(root).unwrap();
    daemon.ensure_agent("bot").unwrap();
    let stale = open(root).unwrap();
    let lock = lock_handle(root);
    acquire_lock_eventually(&lock);
    let lenses = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let mut children = Vec::new();
    for (name, lens) in ["left", "right"].into_iter().zip(&lenses) {
        open_human_lens(&daemon.registry, &daemon.repo.graph, lens.path(), "F0").unwrap();
        fs::write(
            lens.path().join(format!("{name}.py")),
            format!("def {name}():\n    return 42\n"),
        )
        .unwrap();
        children.push(
            Command::new(env!("CARGO_BIN_EXE_ket"))
                .env("KET_HOME", &dir.home)
                .env_remove("KET_SIGNING_KEY")
                .arg("land")
                .arg(lens.path())
                .arg("--src")
                .arg(root)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    lock.unlock().unwrap();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Landed 1 patch"),
            "{out:?}"
        );
    }
    assert!(stale.persist_all().unwrap_err().contains("Stale workspace"));

    let verified = Arc::new(AtomicBool::new(false));
    let lock_checked = verified.clone();
    daemon.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
        lock.try_lock()
            .expect("verification must run outside exclusive .ket/lock");
        lock.unlock().unwrap();
        lock_checked.store(true, Ordering::SeqCst);
        ket_lang::create_default_language_registry()
            .verify_polyglot_graph(graph, witnesses)
            .unwrap()
    })));
    edit(&mut daemon, "daemon");
    assert!(verified.load(Ordering::SeqCst));
    acquire_lock_eventually(&lock_handle(root));
    let reopened = open(root).unwrap();
    assert_eq!(reopened.checkpoint_replayed_from, 2);
    assert_eq!(reopened.repo.frontier_id(), "F3");
    assert_eq!(reopened.log.entries.len(), 3);
    assert!(reopened.log.verify_integrity(Some(&reopened.keys)).ok);
    assert_eq!(reopened.metrics.summarize().edits_collapsed, 3);
    assert_eq!(reopened.tracks.tracks["dev"].patch_ids.len(), 3);
    for name in ["left", "right", "daemon"] {
        let node = reopened
            .repo
            .graph
            .find_by_module_and_name(name, name)
            .unwrap();
        assert!(node.body.contains("42"), "{node:?}");
    }
}

#[test]
fn persistence_torn_tails_preserve_complete_records_but_corruption_fails_closed() {
    let dir = fixture();
    let root = dir.path();
    let mut ws = open(root).unwrap();
    ws.ensure_agent("bot").unwrap();
    edit(&mut ws, "left");
    assert!(!root.join(".ket/checkpoints/latest.json").exists());
    for name in ["log.jsonl", "metrics.jsonl"] {
        let path = root.join(".ket").join(name);
        let good = fs::read(&path).unwrap();
        assert!(good.ends_with(b"\n"));
        for tail in [b"{\"index\":".as_slice(), b"{\"kind\":\"\xe2\x82"] {
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(tail)
                .unwrap();
            let recovered = open(root).unwrap();
            assert_eq!(recovered.repo.frontier_id(), "F1");
            assert_eq!(recovered.metrics.summarize().edits_collapsed, 1);
            assert_eq!(fs::read(&path).unwrap(), good);
        }
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        open(root).unwrap();
        assert_eq!(fs::read(&path).unwrap(), good);
        for bad in [b"{bad".as_slice(), b"{\"bad\":\n", b"{}", b"{}\n{}\n"] {
            let corrupt = [good.as_slice(), bad].concat();
            fs::write(&path, &corrupt).unwrap();
            assert!(open(root).unwrap_err().contains(name));
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
        fs::write(path, good).unwrap();
    }
    let log = root.join(".ket/log.jsonl");
    let tampered = fs::read_to_string(&log)
        .unwrap()
        .replace("Semantic edit", "changed");
    fs::write(&log, &tampered).unwrap();
    assert!(open(root).unwrap_err().contains("tampered"));
    assert_eq!(fs::read_to_string(log).unwrap(), tampered);
}

#[test]
fn persistence_checkpoint_must_match_the_log_prefix_and_excision_set() {
    let dir = fixture();
    let root = dir.path();
    let mut ws = open(root).unwrap();
    ws.ensure_agent("bot").unwrap();
    edit(&mut ws, "left");
    ws.persist_all().unwrap();
    let manifest = root.join(".ket/checkpoints/latest.json");
    let old = fs::read(&manifest).unwrap();
    let human = ws.local_signer().unwrap();
    let prep = ws
        .call_tool(
            "ket_excise_actor",
            &json!({"actorId": "bot", "requesterId": human.actor_id, "prepareOnly": true}),
        )
        .unwrap();
    let sig = human
        .sign_bytes(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                prep["canonicalPayloadB64"].as_str().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        ws.call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "bot",
                "requesterId": human.actor_id,
                "nonce": prep["nonce"],
                "timestamp": prep["timestamp"],
                "requesterSignature": sig,
            }),
        )
        .unwrap()["ok"],
        true
    );
    write_atomic(&manifest, &old).unwrap();
    let reopened = open(root).unwrap();
    assert_eq!(reopened.checkpoint_replayed_from, 0);
    assert_eq!(
        reopened.repo.graph.merkle_root_hex(),
        ws.genesis_graph.merkle_root_hex()
    );
    fs::write(root.join(".ket/log.jsonl"), "").unwrap();
    assert!(open(root).unwrap_err().contains("truncation"));
}

#[test]
fn persistence_interrupted_publication_finishes_before_next_reader() {
    let dir = fixture();
    let root = dir.path();
    let mut ws = open(root).unwrap();
    ws.ensure_agent("bot").unwrap();
    edit(&mut ws, "left");
    let ket = root.join(".ket");
    let journal = ket.join("transaction.json");
    let read = |name: &str| fs::read_to_string(ket.join(name)).unwrap();
    let committed = json!({
        "config": read("config.json"), "log": read("log.jsonl"),
        "state": read("state.json"), "metrics": read("metrics.jsonl"),
    });
    write_atomic(&journal, &serde_json::to_vec(&committed).unwrap()).unwrap();
    fs::remove_file(ket.join("state.json")).unwrap();
    fs::remove_file(ket.join("metrics.jsonl")).unwrap();
    for _ in 0..2 {
        let restored = open(root).unwrap();
        assert_eq!(restored.log.entries.len(), 1);
        assert_eq!(restored.tracks.tracks["dev"].patch_ids.len(), 1);
        assert_eq!(restored.metrics.summarize().edits_collapsed, 1);
        assert!(!journal.exists());
    }
}

#[test]
fn persistence_atomic_replacement_and_failed_publication_leave_no_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    write_atomic(&path, b"old").unwrap();
    let old = File::open(&path).unwrap();
    write_atomic(&path, b"replacement").unwrap();
    assert_eq!(old.metadata().unwrap().len(), 3);
    assert_eq!(fs::read(path).unwrap(), b"replacement");
    let blocked = dir.path().join("directory");
    fs::create_dir(&blocked).unwrap();
    assert!(write_atomic(&blocked, b"invalid").is_err());
    assert!(blocked.is_dir());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn persistence_simultaneous_stdio_daemons_refresh_without_a_log_advance() {
    let dir = fixture();
    let mut children = Vec::new();
    for _ in 0..2 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
            .env("KET_HOME", &dir.home)
            .env_remove("KET_SIGNING_KEY")
            .arg("serve")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        writeln!(input, "{}", json!({"method":"initialize","id":1})).unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert!(line.contains("serverInfo"), "{line}");
        children.push((child, input, output));
    }
    let ws_meta = open(dir.path()).unwrap();
    let human = ws_meta.local_signer().unwrap();
    let ws_id = ws_meta.workspace_id();
    let frontier = ws_meta.repo.frontier_id();
    drop(ws_meta);
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lock = lock_handle(dir.path());
    acquire_lock_eventually(&lock);
    for ((_, input, _), slug) in children.iter_mut().zip(["one", "two"]) {
        let nonce = ket_workspace::generate_action_nonce().unwrap();
        let sig = ket_workspace::sign_rpc_action(
            "ket_proposal_create",
            &ws_id,
            &frontier,
            &human,
            &json!({"slug": slug, "baseTrack": "prod", "patchIds": []}),
            &nonce,
            now_ts,
        )
        .unwrap();
        writeln!(
            input,
            "{}",
            json!({
                "method":"tools/call", "id":2,
                "params":{
                    "name":"ket_proposal_create",
                    "arguments":{
                        "slug":slug,
                        "author":human.actor_id,
                        "nonce":nonce,
                        "timestamp":now_ts,
                        "signature":sig
                    }
                }
            })
        )
        .unwrap();
    }
    lock.unlock().unwrap();
    for (mut child, input, mut output) in children {
        drop(input);
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert!(child.wait().unwrap().success());
        let result: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(result["result"]["isError"], false, "{line}");
    }
    let ws = open(dir.path()).unwrap();
    assert_eq!(ws.tracks.proposals.len(), 2);
    assert!(ws.log.entries.is_empty());
}

#[test]
fn persistence_log_only_replay_recovers_multi_patch_frontier_and_detects_truncation() {
    let dir = fixture();
    let mut ws = open(dir.path()).unwrap();
    ws.ensure_agent("bot").unwrap();
    let bot = ws.keys.get("bot").unwrap().clone();
    let mut q_req = json!({
        "actorId": "bot", "module": "left", "symbol": "left",
        "language": "py", "code": "def left():\n    return 42\n", "solve": false,
        "prepareOnly": true,
    });
    let q_prep = ws.call_tool("ket_land", &q_req).unwrap();
    let mut q_patch: ket_core::CausalPatch =
        serde_json::from_value(q_prep["unsignedPatch"].clone()).unwrap();
    q_req["prepareOnly"] = json!(false);
    q_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut q_patch, &bot).unwrap());
    let queued = ws.call_tool("ket_land", &q_req).unwrap();
    assert_eq!(queued["status"], "queued");
    edit(&mut ws, "right");
    assert_eq!(ws.log.entries.len(), 2);
    assert_eq!(ws.repo.frontier_id(), "F1");
    fs::remove_file(dir.path().join(".ket/checkpoints/latest.json")).unwrap();
    let restored = open(dir.path()).unwrap();
    assert_eq!(restored.checkpoint_replayed_from, 0);
    assert_eq!(restored.repo.frontier_id(), "F1");
    assert_eq!(restored.repo.frontier_tips, ws.repo.frontier_tips);
    assert_eq!(
        restored.repo.graph.merkle_root_hex(),
        ws.repo.graph.merkle_root_hex()
    );
    let log = dir.path().join(".ket/log.jsonl");
    let first = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    fs::write(log, format!("{first}\n")).unwrap();
    assert!(open(dir.path()).unwrap_err().contains("truncation"));
}

#[test]
fn persistence_verified_prefix_fast_path_replays_suffix_and_preserves_fail_closed_checks() {
    let dir = fixture();
    let root = dir.path();
    let mut ws = open(root).unwrap();
    ws.ensure_agent("bot").unwrap();
    edit(&mut ws, "left");
    edit(&mut ws, "right");
    ws.persist_all().unwrap();
    drop(ws);

    let mut reopened = open(root).unwrap();
    assert!(reopened.startup_timings.used_prefix_cache);
    assert_eq!(reopened.checkpoint_replayed_from, 2);
    assert_eq!(reopened.log.entries.prefix_len(), 2);
    assert!(reopened.log.entries.suffix().is_empty());

    let bot2 = ket_crypto::ActorKeyPair::generate("bot2").unwrap();
    reopened.register_public_key_agent("bot2", &bot2.public_key_b64, ket_crypto::CapabilityPolicy::default());
    let mut s_req = json!({
        "actorId": "bot2", "module": "daemon", "symbol": "daemon",
        "language": "py", "code": "def daemon():\n    return 42\n",
        "prepareOnly": true,
    });
    let s_prep = reopened.call_tool("ket_land", &s_req).unwrap();
    let mut s_patch: ket_core::CausalPatch =
        serde_json::from_value(s_prep["unsignedPatch"].clone()).unwrap();
    s_req["prepareOnly"] = json!(false);
    s_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut s_patch, &bot2).unwrap());
    let suffix_result = reopened.call_tool("ket_land", &s_req).unwrap();
    assert_eq!(suffix_result["status"], "collapsed", "{suffix_result}");
    drop(reopened);

    let replayed = open(root).unwrap();
    assert!(replayed.startup_timings.used_prefix_cache);
    assert_eq!(replayed.checkpoint_replayed_from, 2);
    assert_eq!(replayed.log.entries.prefix_len(), 2);
    assert_eq!(replayed.log.entries.suffix().len(), 1);
    assert_eq!(replayed.repo.frontier_id(), "F3");
    assert_eq!(replayed.log.entries.len(), 3);
    assert!(replayed.log.verify_integrity(Some(&replayed.keys)).ok);
    for name in ["left", "right", "daemon"] {
        let node = replayed
            .repo
            .graph
            .find_by_module_and_name(name, name)
            .unwrap();
        assert!(node.body.contains("42"), "{node:?}");
    }
    drop(replayed);

    let log_path = root.join(".ket/log.jsonl");
    let good_log = fs::read(&log_path).unwrap();
    let mut torn = good_log.clone();
    torn.extend_from_slice(b"{\"schemaVersion\":1,\"index\":3");
    fs::write(&log_path, &torn).unwrap();
    let after_torn = open(root).unwrap();
    assert!(after_torn.startup_timings.used_prefix_cache);
    assert_eq!(after_torn.log.entries.len(), 3);
    assert_eq!(fs::read(&log_path).unwrap(), good_log);
    drop(after_torn);

    let tampered = String::from_utf8(good_log.clone())
        .unwrap()
        .replacen("Semantic edit", "changed", 1);
    fs::write(&log_path, &tampered).unwrap();
    assert!(open(root).unwrap_err().contains("tampered"));

    let truncated = String::from_utf8(good_log)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    fs::write(&log_path, format!("{truncated}\n")).unwrap();
    assert!(open(root).unwrap_err().contains("truncation"));
}

#[test]
fn persistence_large_initial_workspace_creation_passes_fsck_and_reopens_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    for file_idx in 0..120usize {
        use std::fmt::Write as _;
        let mut src = String::new();
        for fn_idx in 0..10usize {
            let _ = writeln!(
                src,
                "def get_value_{file_idx}_{fn_idx}(x):\n    return x + {fn_idx}\n"
            );
        }
        fs::write(root.join(format!("mod_{file_idx:03}.py")), src).unwrap();
    }
    init_ket_workspace_in(&root, "human-local", Some(&home)).unwrap();

    let mut ws = open(&root).unwrap();
    assert_eq!(ws.repo.graph.nodes.len(), 1200);
    let expected_root = ws.repo.graph.merkle_root_hex();
    let search = ws
        .call_tool("ket_search", &json!({"query": "get_value", "limit": 5}))
        .unwrap();
    assert_eq!(search["count"], 5, "{search}");
    drop(ws);

    let fsck_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .arg("fsck")
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        fsck_out.status.success(),
        "ket fsck failed: stdout={} stderr={}",
        String::from_utf8_lossy(&fsck_out.stdout),
        String::from_utf8_lossy(&fsck_out.stderr)
    );

    let mut reopened = open(&root).unwrap();
    assert_eq!(reopened.repo.graph.nodes.len(), 1200);
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    let reopened_search = reopened
        .call_tool("ket_search", &json!({"query": "get_value", "limit": 5}))
        .unwrap();
    assert_eq!(reopened_search["count"], 5, "{reopened_search}");
}
