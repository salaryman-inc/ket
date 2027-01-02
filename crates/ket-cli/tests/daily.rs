use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn key_home(dir: &Path) -> PathBuf {
    dir.ancestors()
        .find(|p| p.file_name() == Some(OsStr::new("project")))
        .and_then(Path::parent)
        .map_or_else(|| dir.join(".test-ket-home"), |p| p.join("ket-home"))
}

fn invoke(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir)
        .env("KET_HOME", key_home(dir))
        .env_remove("KET_SIGNING_KEY")
        .args(args)
        .output()
        .unwrap()
}

fn ket(dir: &Path, args: &[&str]) -> String {
    let output = invoke(dir, args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn fails(dir: &Path, args: &[&str]) -> String {
    let output = invoke(dir, args);
    assert!(!output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stderr).unwrap()
}

struct TestWorkspace {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl TestWorkspace {
    fn path(&self) -> &Path {
        &self.root
    }
}

fn workspace() -> TestWorkspace {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(root.join("nested/deeper")).unwrap();
    fs::write(root.join("nested/a.py"), "def price():\r\n    return 0\r\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 1\n").unwrap();
    ket(&root, &["init", "--actor", "alice"]);
    TestWorkspace { _tmp: tmp, root }
}

fn server(dir: &Path) -> KetWorkspaceServer {
    KetWorkspaceServer::new(dir, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home(dir))
}

#[test]
fn land_and_sync_use_the_active_daemon_and_fail_closed_on_bad_credentials() {
    use ket_daemon::KetHttpDaemon;
    use std::sync::{Arc, Mutex};

    let tmp = workspace();
    let root = tmp.path();
    let shared = Arc::new(Mutex::new(server(root)));
    let mut daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();
    let path = root.join(".ket/daemon.json");
    let original = fs::read(&path).unwrap();
    let mut descriptor: serde_json::Value = serde_json::from_slice(&original).unwrap();
    descriptor["token"] = json!("wrong");
    fs::write(&path, descriptor.to_string()).unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 7\n").unwrap();
    for command in ["land", "sync"] {
        let output = invoke(root, &[command, "--json"]);
        assert_eq!(output.status.code(), Some(6), "{command}: {output:?}");
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "E_PERMISSION_DENIED", "{command}");
    }
    assert!(server(root).log.entries.is_empty());
    fs::write(&path, original).unwrap();
    assert!(!root.join(".ket/human-key.json").exists());
    let policy = |required| {
        ket(root, &["policy", "set", "alice", "--require-approval", required]);
    };
    policy("true");
    assert!(fails(root, &["land"]).contains("approval_required"));
    assert!(server(root).log.entries.is_empty());
    policy("false");
    assert!(ket(root, &["land"]).contains("p_1_alice"));
    {
        let ws = shared.lock().unwrap();
        assert_eq!(ws.repo.frontier_id(), "F1");
        assert!(!ws.keys.has_private_key("alice"));
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    }
    ket(root, &["revert", "p_1_alice"]);
    assert!(ket(root, &["sync"]).contains("F2"));
    assert_eq!(shared.lock().unwrap().repo.frontier_id(), "F2");
    assert!(fs::read_to_string(root.join("b.py")).unwrap().contains("return 1"));
    daemon.stop();
    assert!(!path.exists());
    assert!(ket(root, &["sync"]).contains("F2"));
}

#[test]
fn discover_diff_land_sync_and_browse_from_subdirectory() {
    let tmp = workspace();
    let root = tmp.path();
    let sub = root.join("nested");
    let deep = sub.join("deeper");
    assert!(ket(&deep, &["status"]).contains("Working tree clean"));
    assert_eq!(
        fs::read_to_string(sub.join("a.py")).unwrap(),
        "def price():\r\n    return 0\r\n"
    );
    fs::write(sub.join("a.py"), "def price():\n    return 2\n").unwrap();
    let status = ket(&deep, &["status"]);
    assert!(
        status.contains("M nested/a.py") && status.contains("MutateBody nested__a::price"),
        "{status}"
    );
    let diff = ket(&sub, &["diff", "a.py"]);
    assert!(
        diff.contains("--- a/nested/a.py")
            && diff.contains("-    return 0")
            && diff.contains("+    return 2"),
        "{diff}"
    );
    assert!(ket(&deep, &["land", "-m", "set price"]).contains("p_1_alice"));
    assert!(ket(&deep, &["land"]).contains("Landed 0"));
    assert!(ket(&deep, &["sync"]).contains("F1"));
    assert!(ket(&deep, &["status"]).contains("Working tree clean"));
    assert!(!sub.join(".ket").exists() && !deep.join(".ket").exists());
    fs::write(root.join("b.py"), "def tax(rate=3):\n    return rate\n").unwrap();
    assert!(ket(&deep, &["diff", "tax"]).contains("ChangeContract"));
    ket(&deep, &["land"]);
    let log = ket(&deep, &["log"]);
    assert!(
        log.contains("parents=[p_1_alice]")
            && log.contains("signature=verified")
            && log.contains("set price"),
        "{log}"
    );
    assert!(ket(&deep, &["show", "F1"]).contains("p_1_alice"));
    assert!(ket(&deep, &["show", "p_2_alice"]).contains("ChangeContract"));
    assert!(fails(&deep, &["show", "F999"]).contains("Unknown"));
    assert!(fails(root, &["init"]).contains("Refusing"));
}

#[test]
fn inverse_preserves_unrelated_work_and_checkout_never_overwrites() {
    let tmp = workspace();
    let root = tmp.path();
    let a = root.join("nested/a.py");
    let b = root.join("b.py");
    fs::write(&a, "def price():\n    return 2\n").unwrap();
    ket(root, &["land"]);
    fs::write(&b, "def tax():\n    return 4\n").unwrap();
    ket(root, &["land"]);
    fs::write(&b, "def tax():\n    return 99\n").unwrap();
    let exported = tempfile::tempdir().unwrap();
    let out = exported.path().join("old");
    let path = out.to_str().unwrap();
    ket(root, &["checkout", "F1", "--out", path]);
    assert!(fs::read_to_string(out.join("nested/a.py"))
        .unwrap()
        .contains("return 2"));
    assert!(fs::read_to_string(out.join("b.py"))
        .unwrap()
        .contains("return 1"));
    fails(root, &["checkout", "F0", "--out", path]);
    fails(root, &["checkout", "F0", "--out", "."]);
    fails(root, &["checkout", "../genesis"]);
    assert!(ket(root, &["checkout", "F0"]).contains("price"));
    assert!(ket(root, &["revert", "p_1_alice"]).contains("p_3_alice"));
    let ws = server(root);
    assert_eq!(ws.repo.frontier_id(), "F3");
    assert!(ws.repo.graph.find_by_name("price")[0]
        .body
        .contains("return 0"));
    assert!(ws.repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 4"));
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(ws.excised_patch_ids.is_empty());
    assert!(fails(root, &["revert", "p_1_alice"]).contains("overlapping"));
    assert_eq!(server(root).log.entries.len(), 3);
    ket(root, &["sync"]);
    assert!(fs::read_to_string(&a).unwrap().contains("return 0"));
    assert!(fs::read_to_string(&b).unwrap().contains("return 99"));
}

#[test]
fn revert_refuses_to_break_a_later_contract_reader() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join("b.py"), "def tax(rate):\n    return rate\n").unwrap();
    ket(root, &["land"]);
    fs::write(
        root.join("nested/a.py"),
        "def price():\n    return tax(7)\n",
    )
    .unwrap();
    ket(root, &["land"]);
    let error = fails(root, &["revert", "p_1_alice"]);
    assert!(error.contains("assumption"), "{error}");
    let ws = server(root);
    assert!(ws.repo.pending_patches.is_empty());
    assert_eq!(ws.repo.frontier_id(), "F2");
}

#[test]
fn tracks_approval_and_excision_persist() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join("b.py"), "def tax():\n    return 7\n").unwrap();
    ket(root, &["land"]);
    assert!(ket(root, &["track", "list"]).contains("dev@F1"));
    assert!(ket(root, &["track", "integrate", "dev", "staging"]).contains("staging@F1"));
    fails(root, &["proposal", "create", "test", "bogus"]);
    ket(root, &["track", "proposal", "create", "test", "p_1_alice"]);
    assert!(ket(root, &["proposal", "list"]).contains("proposal:test"));
    assert!(fails(root, &["integrate", "proposal:test", "prod"]).contains("requires approval"));
    assert!(fails(root, &["proposal", "approve", "test"]).contains("cannot self-approve"));
    let mut ws = server(root);
    let reviewer = ket_crypto::ActorKeyPair::generate("reviewer").unwrap();
    ws.register_human_public_key(
        "reviewer",
        &reviewer.public_key_b64,
        ws.policies["alice"].clone(),
    );
    ws.persist_all().unwrap();
    fs::write(
        root.join(".ket/reviewer.json"),
        serde_json::to_vec(&reviewer).unwrap(),
    )
    .unwrap();
    assert!(ket(
        root,
        &[
            "proposal",
            "approve",
            "test",
            "--key-file",
            ".ket/reviewer.json"
        ]
    )
    .contains("prod@F1"));
    assert_eq!(server(root).tracks.tracks["prod"].frontier_index, 1);
    assert!(fails(root, &["excise", "alice"]).contains("cannot excise self"));
    let preview: serde_json::Value = serde_json::from_str(&ket(
        root,
        &[
            "excise",
            "alice",
            "--key-file",
            ".ket/reviewer.json",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let plan_id = preview["planId"].as_str().unwrap();
    assert!(ket(
        root,
        &[
            "excise",
            "alice",
            "--key-file",
            ".ket/reviewer.json",
            "--plan",
            plan_id,
        ]
    )
    .contains("Excised alice"));
    assert!(!ket(root, &["track"]).contains("p_1_alice"));
    assert!(ket(root, &["log"]).contains("excised"));
    assert!(server(root).repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 1"));
    fails(root, &["checkout", "F1"]);
    fails(root, &["revert", "p_1_alice"]);
}

#[test]
fn discovery_ignores_a_user_key_directory_and_recognizes_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dir = home.join(".ket");
    let child = home.join("unrelated");
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::create_dir(&child).unwrap();
    for cmd in ["status", "diff", "land", "sync"] {
        assert!(fails(&child, &[cmd]).contains("No .ket workspace"));
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::write(dir.join("transaction.json"), "invalid recovery journal").unwrap();
    let err = fails(&child, &["status"]);
    assert!(!err.contains("No .ket workspace"), "{err}");
    assert!(dir.join("transaction.json").exists());
}

#[test]
fn discovery_does_not_initialize_by_accident() {
    let tmp = tempfile::tempdir().unwrap();
    for cmd in ["status", "diff", "land", "sync"] {
        assert!(fails(tmp.path(), &[cmd]).contains("No .ket workspace"));
    }
    assert!(!tmp.path().join(".ket").exists());
}

#[test]
fn diff_identifies_moves_and_renames_without_landing() {
    let tmp = workspace();
    let root = tmp.path();
    fs::rename(root.join("nested/a.py"), root.join("moved.py")).unwrap();
    fs::write(root.join("b.py"), "def fee():\n    return 1\n").unwrap();
    let diff = ket(root, &["diff"]);
    assert!(
        diff.contains("MoveNode nested__a::price -> moved"),
        "{diff}"
    );
    assert!(diff.contains("RenameSymbol b::tax -> fee"), "{diff}");
    assert!(server(root).log.entries.is_empty());
}

#[test]
fn checkout_replays_an_intermediate_frontier_without_a_checkpoint() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join("nested/a.py"), "def price():\n    return 2\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 3\n").unwrap();
    ket(root, &["land"]);
    let ws = server(root);
    assert_eq!(ws.repo.frontier_id(), "F2");
    let exported = tempfile::tempdir().unwrap();
    let out = exported.path().join("old");
    ket(root, &["checkout", "F1", "--out", out.to_str().unwrap()]);
    let price = fs::read_to_string(out.join("nested/a.py")).unwrap();
    let tax = fs::read_to_string(out.join("b.py")).unwrap();
    assert_ne!(price.contains("return 2"), tax.contains("return 3"));
    assert_eq!(server(root).repo.frontier_id(), "F2");
}

fn signed_tool(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: serde_json::Value,
    key: &ket_crypto::ActorKeyPair,
) -> Result<serde_json::Value, String> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args)?;
    if prep["ok"] != true {
        return Ok(prep);
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(key.sign_bytes(&payload)?);
    } else {
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, key)?);
    }
    ws.call_tool(tool, &args)
}

fn conflict(root: &Path) {
    let mut ws = server(root);
    for (actor, value, expected) in [("a", 5, "collapsed"), ("b", 8, "superposition")] {
        let kp = ket_crypto::ActorKeyPair::generate(actor).unwrap();
        ws.register_public_key_agent(actor, &kp.public_key_b64, ket_crypto::CapabilityPolicy::default());
        let result = signed_tool(
            &mut ws,
            "ket_land",
            json!({
                "actorId": actor, "symbol": "tax", "baseFrontier": "F0",
                "code": format!("def tax():\n    return {value}\n")
            }),
            &kp,
        )
        .unwrap();
        assert_eq!(result["status"], expected, "{result}");
    }
    ws.persist_all().unwrap();
}

#[test]
fn interactive_selection_lands_the_chosen_variant() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = workspace();
    let root = tmp.path();
    conflict(root);
    let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", key_home(root))
        .env_remove("KET_SIGNING_KEY")
        .args(["resolve", "tax"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"2\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E_INTERACTIVE_REQUIRED"),
        "{output:?}"
    );
    ket(root, &["resolve", "tax", "--take", "2"]);
    let ws = server(root);
    assert!(ws.repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 8"));
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
}

#[test]
fn resolve_agent_conflict_across_processes_with_enrolled_human() {
    let tmp = workspace();
    let root = tmp.path();
    conflict(root);
    let sub = root.join("nested");
    let status = ket(&sub, &["status"]);
    assert!(
        status.contains("Superposition") && status.contains("Pending"),
        "{status}"
    );
    let diff = ket(&sub, &["diff", "tax"]);
    assert!(
        diff.contains("### Base")
            && diff.contains("### Variant 1")
            && diff.contains("### Variant 2")
            && diff.contains("return 5")
            && diff.contains("return 8")
            && diff.contains("Witness Status:")
            && diff.contains("ket resolve tax --from-lens"),
        "{diff}"
    );
    let side_by_side = ket(&sub, &["diff", "tax", "--format", "side-by-side"]);
    assert!(
        side_by_side.contains("return 5")
            && side_by_side.contains("return 8")
            && side_by_side.contains(" | "),
        "{side_by_side}"
    );
    let diff_json: serde_json::Value =
        serde_json::from_str(&ket(&sub, &["diff", "tax", "--format", "json"])).unwrap();
    assert_eq!(diff_json["superpositions"].as_array().unwrap().len(), 1);
    assert_eq!(diff_json["superpositions"][0]["name"], "tax");
    assert_eq!(
        diff_json["superpositions"][0]["variants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    fails(&sub, &["resolve", "tax", "--take", "0"]);
    let answer = tempfile::NamedTempFile::new().unwrap();
    fs::write(answer.path(), "def tax():\n    return 13\n").unwrap();
    ket(
        &sub,
        &[
            "resolve",
            "b::tax",
            "--goal",
            "billing",
            "--session",
            "decision",
            "--meta",
            "issue=42",
            "--file",
            answer.path().to_str().unwrap(),
        ],
    );
    assert!(!ket(&sub, &["status"]).contains("Superposition"));
    let ws = server(root);
    assert!(ws.repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 13"));
    let resolution = &ws.log.entries.last().unwrap().patch;
    assert_eq!(resolution.author, "alice");
    assert_eq!(resolution.goal_id.as_deref(), Some("billing"));
    assert_eq!(resolution.session_id(), Some("decision"));
    assert_eq!(resolution.metadata["issue"], "42");
    assert!(matches!(
        resolution.mutates[0],
        ket_core::GraphOp::ResolveSuperposition { .. }
    ));
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(ket(&sub, &["show", &resolution.id]).contains("ResolveSuperposition"));
    ket(&sub, &["sync"]);
    assert!(fs::read_to_string(root.join("b.py"))
        .unwrap()
        .contains("return 13"));
}

#[test]
fn status_and_diff_use_the_same_assets_and_ignores_as_land() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join(".ketignore"), "excluded.py\n").unwrap();
    fs::write(root.join("excluded.py"), "def ignored(): pass\n").unwrap();
    fs::write(root.join("logo.bin"), [0, 1, 2]).unwrap();
    fs::write(root.join("style.css"), "body {}\n").unwrap();
    let status = ket(root, &["status"]);
    assert!(!status.contains("excluded.py"), "{status}");
    assert!(
        status.contains("A logo.bin") && status.contains("A style.css"),
        "{status}"
    );
    assert!(ket(root, &["diff", "logo.bin"]).contains("Binary files differ"));
    ket(root, &["land"]);
    assert!(ket(root, &["status"]).contains("Working tree clean"));
    fs::write(root.join("style.css"), "body { color: navy; }\n").unwrap();
    let diff = ket(root, &["diff", "style.css"]);
    assert!(
        diff.contains("MutateBody") && diff.contains("-body {}"),
        "{diff}"
    );
    assert!(!diff.contains("RemoveNode"));
}

#[test]
fn revert_git_move_restores_original_path_and_binary_asset() {
    let tmp = workspace();
    let root = tmp.path();
    let repo = tempfile::tempdir().unwrap();
    let git_dir = repo.path().to_str().unwrap();
    ket(root, &["git-export", ".", git_dir]);
    fs::rename(
        repo.path().join("nested/a.py"),
        repo.path().join("moved.py"),
    )
    .unwrap();
    fs::write(repo.path().join("icon.bin"), [0, 255, 77]).unwrap();
    for args in [vec!["add", "-A"], vec!["commit", "-m", "move price"]] {
        assert!(std::process::Command::new("git")
            .current_dir(repo.path())
            .args([
                "-c",
                "user.name=Tester",
                "-c",
                "user.email=test@example.org"
            ])
            .args(args)
            .output()
            .unwrap()
            .status
            .success());
    }
    ket(root, &["git-import", ".", git_dir]);
    let show = ket(root, &["show", "F1"]);
    assert!(
        show.contains("SetProjection") && show.contains("MoveNode"),
        "{show}"
    );
    let ws = server(root);
    let asset = ws
        .repo
        .graph
        .find_asset_by_path("icon.bin")
        .unwrap();
    assert_eq!(ws.read_asset_bytes(asset).unwrap(), [0, 255, 77]);
    let original = ws.genesis_graph.find_by_name("price")[0].clone();
    let id = ws.log.entries[0].patch.id.clone();
    drop(ws);
    ket(root, &["revert", &id]);
    let ws = server(root);
    let restored = ws.repo.graph.get_node(&original.id).unwrap();
    assert_eq!(restored.file_path, original.file_path);
    assert_eq!(restored.module, original.module);
    assert!(ws
        .repo
        .graph
        .find_by_module_and_name("__assets__", "icon.bin")
        .is_none());
}

#[test]
fn proposal_combine_auto_rebase_and_verified_promotion_gate() {
    let tmp = workspace();
    let root = tmp.path();

    fs::write(root.join("nested/a.py"), "def price():\n    return 10\n").unwrap();
    ket(root, &["land"]);
    fs::write(root.join("b.py"), "def tax():\n    return 20\n").unwrap();
    ket(root, &["land"]);

    let mut setup = server(root);
    let operator = ket_crypto::ActorKeyPair::generate("operator").unwrap();
    setup.register_public_key_agent(
        "operator",
        &operator.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    setup
        .policies
        .get_mut("alice")
        .unwrap()
        .can_approve_tracks
        .clear();
    setup.persist_all().unwrap();
    let key = key_home(root).join("operator.json");
    fs::write(&key, serde_json::to_vec(&operator).unwrap()).unwrap();
    drop(setup);
    ket(root, &["proposal", "create", "feat-a", "--base", "staging", "p_1_alice"]);
    ket(root, &["proposal", "create", "feat-b", "--base", "staging", "p_2_alice"]);
    ket(root, &["proposal", "create", "dev-watch", "--base", "dev", "p_1_alice"]);

    let combined = ket(root, &["proposal", "combine", "bundle", "feat-a", "feat-b"]);
    assert!(combined.contains("proposal:bundle"), "{combined}");
    assert!(combined.contains("conflicts=0"), "{combined}");

    let ws_before = server(root);
    let prop = &ws_before.tracks.proposals["bundle"];
    assert!(prop.clean);
    assert_eq!(prop.base_track, "staging");
    assert_eq!(prop.patch_ids, vec!["p_1_alice", "p_2_alice"]);
    assert_eq!(prop.rebase_count, 0);
    drop(ws_before);

    fs::write(root.join("nested/a.py"), "def price():\n    return 15\n").unwrap();
    ket(root, &["land"]);
    let ws_after_dev = server(root);
    assert_eq!(ws_after_dev.tracks.proposals["dev-watch"].rebase_count, 1);
    assert_eq!(ws_after_dev.tracks.proposals["dev-watch"].base_frontier, "dev@F3");
    assert_eq!(ws_after_dev.tracks.proposals["bundle"].rebase_count, 0);
    drop(ws_after_dev);

    ket(
        root,
        &[
            "integrate",
            "dev",
            "staging",
            "--key-file",
            key.to_str().unwrap(),
        ],
    );
    let ws_after_staging = server(root);
    assert_eq!(ws_after_staging.tracks.proposals["bundle"].rebase_count, 1);
    assert_eq!(
        ws_after_staging.tracks.proposals["bundle"].base_frontier,
        "staging@F1"
    );
    assert_eq!(ws_after_staging.tracks.proposals["feat-a"].rebase_count, 1);

    let mut ws = ws_after_staging;

    let bot_a = ket_crypto::ActorKeyPair::generate("bot-a").unwrap();
    let bot_b = ket_crypto::ActorKeyPair::generate("bot-b").unwrap();
    ws.register_public_key_agent("bot-a", &bot_a.public_key_b64, ket_crypto::CapabilityPolicy::default());
    ws.register_public_key_agent("bot-b", &bot_b.public_key_b64, ket_crypto::CapabilityPolicy::default());

    let tax_id = ws.repo.graph.find_by_name("tax")[0].id.clone();
    let witnessed = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-a",
            "symbol": "tax",
            "code": "def tax():\n    return 20\n",
            "witnesses": [{
                "id": "w-promote-gate",
                "description": "tax must equal 20",
                "targetNodes": [tax_id],
                "code": "assert tax() == 20"
            }]
        }),
        &bot_a,
    )
    .unwrap();
    assert_eq!(witnessed["ok"], true, "{witnessed}");
    let integrate_witness = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({"fromTrack": "dev", "toTrack": "staging", "integratedBy": "operator"}),
        &operator,
    )
    .unwrap();
    assert_eq!(integrate_witness["ok"], true, "{integrate_witness}");
    assert_eq!(integrate_witness["verification"]["ok"], true, "{integrate_witness}");
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 2);

    let c1 = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-a",
            "symbol": "tax",
            "baseFrontier": "F0",
            "solve": false,
            "code": "def tax():\n    return 101\n"
        }),
        &bot_a,
    )
    .unwrap();
    let c2 = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-b",
            "symbol": "tax",
            "baseFrontier": "F0",
            "solve": false,
            "code": "def tax():\n    return 202\n"
        }),
        &bot_b,
    )
    .unwrap();
    let p1 = c1["patchId"].as_str().unwrap();
    let p2 = c2["patchId"].as_str().unwrap();
    assert_eq!(
        signed_tool(
            &mut ws,
            "ket_proposal_create",
            json!({"slug": "conf-a", "author": "bot-a", "baseTrack": "prod", "patchIds": [p1]}),
            &bot_a,
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(
        signed_tool(
            &mut ws,
            "ket_proposal_create",
            json!({"slug": "conf-b", "author": "bot-b", "baseTrack": "prod", "patchIds": [p2]}),
            &bot_b,
        )
        .unwrap()["ok"],
        true
    );
    let conflict_combine = signed_tool(
        &mut ws,
        "ket_proposal_combine",
        json!({"slug": "conf-merged", "author": "operator", "sourceSlugs": ["conf-a", "conf-b"]}),
        &operator,
    )
    .unwrap();
    assert_eq!(conflict_combine["proposal"]["clean"], false, "{conflict_combine}");
    assert!(
        !conflict_combine["superpositions"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{conflict_combine}"
    );
    let integrate_conflict = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({"proposalSlug": "conf-merged", "toTrack": "staging", "integratedBy": "operator"}),
        &operator,
    );
    assert!(integrate_conflict.is_err());

    let stale_conflict = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({"proposalSlug": "conf-a", "toTrack": "staging", "integratedBy": "operator"}),
        &operator,
    );
    assert!(
        stale_conflict.is_err(),
        "concurrent F0 proposal must conflict with destination-only staging patch"
    );

    let c_bad = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-a",
            "symbol": "tax",
            "solve": false,
            "code": "def tax():\n    return 101\n"
        }),
        &bot_a,
    )
    .unwrap();
    let p_bad = c_bad["patchId"].as_str().unwrap();
    assert_eq!(
        signed_tool(
            &mut ws,
            "ket_proposal_create",
            json!({"slug": "bad-tax", "author": "bot-a", "baseTrack": "staging", "patchIds": [p_bad]}),
            &bot_a,
        )
        .unwrap()["ok"],
        true
    );

    let blocked = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({"proposalSlug": "bad-tax", "toTrack": "staging", "integratedBy": "operator"}),
        &operator,
    )
    .unwrap();
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert_eq!(blocked["status"], "verification_failed", "{blocked}");
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 2);
    assert!(ws.tracks.proposals.contains_key("bad-tax"));
}

#[test]
fn watch_sync_subscribes_to_daemon_sse_preserves_dirty_bases_and_falls_back_to_polling() {
    use ket_daemon::KetHttpDaemon;
    use ket_workspace::{open_human_lens, LocalLensManifest};
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let initial = "def foo():\n    return 1\n\ndef bar():\n    return 2\n";
    fs::write(root.join("m.py"), initial).unwrap();
    ket(&root, &["init", "--actor", "alice"]);

    let lens_a = tempfile::tempdir().unwrap();
    let lens_b = tempfile::tempdir().unwrap();
    {
        let ws = server(&root);
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), &ws.repo.frontier_id())
            .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &ws.repo.frontier_id())
            .unwrap();
    }

    let shared = Arc::new(Mutex::new(server(&root)));
    let mut daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();

    fs::write(lens_b.path().join("m.py"), initial.replace("return 1", "return 20")).unwrap();

    let mut watcher = Command::new(env!("CARGO_BIN_EXE_ket"))
        .env("KET_HOME", key_home(&root))
        .env_remove("KET_SIGNING_KEY")
        .args([
            "watch",
            root.to_str().unwrap(),
            lens_b.path().to_str().unwrap(),
            "--sync",
            "--interval-ms",
            "60000",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    thread::sleep(Duration::from_millis(200));

    fs::write(
        lens_a.path().join("m.py"),
        initial
            .replace("return 1", "return 10")
            .replace("return 2", "return 22"),
    )
    .unwrap();
    ket(
        &root,
        &[
            "land",
            lens_a.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "agent A updates foo and bar",
        ],
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut synced_via_sse = false;
    while Instant::now() < deadline {
        if let Ok(m) = LocalLensManifest::load(lens_b.path()) {
            if m.base_frontier == "F1" {
                synced_via_sse = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = watcher.kill();
    let _ = watcher.wait();
    assert!(
        synced_via_sse,
        "ket watch --sync should sync F1 via SSE without waiting for 60s poll interval"
    );

    let b_disk = fs::read_to_string(lens_b.path().join("m.py")).unwrap();
    assert!(b_disk.contains("return 20"), "{b_disk}");
    assert!(b_disk.contains("return 22"), "{b_disk}");
    assert_eq!(shared.lock().unwrap().repo.frontier_id(), "F1");

    let m = LocalLensManifest::load(lens_b.path()).unwrap();
    assert_eq!(m.base_frontier, "F1");
    let foo_id = shared.lock().unwrap().repo.graph.find_by_name("foo")[0]
        .id
        .clone();
    assert_eq!(
        m.preserved_node_bases
            .get(&foo_id)
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );

    let land_err = fails(
        &root,
        &[
            "land",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "agent B concurrent foo edit",
        ],
    );
    assert!(
        land_err.contains("Superposition")
            && land_err.contains("m::foo")
            && land_err.contains("ket diff foo")
            && land_err.contains("ket resolve foo --from-lens"),
        "{land_err}"
    );
    assert!(!land_err.contains("did not advance"), "{land_err}");
    {
        let ws = server(&root);
        assert_eq!(ws.repo.frontier_id(), "F1");
        assert_eq!(ws.repo.active_superpositions.len(), 1);
        assert_eq!(ws.repo.active_superpositions[0].node_id, foo_id);
        assert!(ws.repo.active_superpositions[0]
            .variants
            .iter()
            .any(|v| v.body.contains("return 10")));
        assert!(ws.repo.active_superpositions[0]
            .variants
            .iter()
            .any(|v| v.body.contains("return 20")));
    }

    daemon.stop();
    let mut offline_watcher = Command::new(env!("CARGO_BIN_EXE_ket"))
        .env("KET_HOME", key_home(&root))
        .env_remove("KET_SIGNING_KEY")
        .args([
            "watch",
            root.to_str().unwrap(),
            lens_b.path().to_str().unwrap(),
            "--sync",
            "--interval-ms",
            "100",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    fs::write(
        lens_a.path().join("m.py"),
        initial
            .replace("return 1", "return 10")
            .replace("return 2", "return 33"),
    )
    .unwrap();
    ket(
        &root,
        &[
            "land",
            lens_a.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "offline bar update",
        ],
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut synced_offline = false;
    while Instant::now() < deadline {
        if let Ok(m) = LocalLensManifest::load(lens_b.path()) {
            if m.base_frontier == "F2" {
                synced_offline = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = offline_watcher.kill();
    let _ = offline_watcher.wait();
    assert!(
        synced_offline,
        "ket watch --sync should fall back to disk polling when daemon is offline"
    );
    let b_disk_after = fs::read_to_string(lens_b.path().join("m.py")).unwrap();
    assert!(b_disk_after.contains("return 20"), "{b_disk_after}");
    assert!(b_disk_after.contains("return 33"), "{b_disk_after}");
    let m2 = LocalLensManifest::load(lens_b.path()).unwrap();
    assert_eq!(
        m2.preserved_node_bases
            .get(&foo_id)
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );
}

fn snapshot_ket_dir(ket_dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(root).unwrap().to_path_buf();
                if rel == Path::new("lock") {
                    continue;
                }
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(ket_dir, ket_dir, &mut out);
    out
}

#[test]
fn cli_full_conflict_loop_check_land_diff_and_resolve_from_lens_direct_and_daemon() {
    use ket_daemon::KetHttpDaemon;
    use ket_workspace::{open_human_lens, LocalLensManifest};
    use std::sync::{Arc, Mutex};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let initial = "def foo(x):\n    return x + 1\n\ndef bar():\n    return 2\n";
    fs::write(root.join("m.py"), initial).unwrap();
    ket(&root, &["init", "--actor", "alice"]);

    let lens_a = tempfile::tempdir().unwrap();
    let lens_b = tempfile::tempdir().unwrap();
    {
        let ws = server(&root);
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), &ws.repo.frontier_id())
            .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &ws.repo.frontier_id())
            .unwrap();
    }

    fs::write(
        lens_a.path().join("m.py"),
        initial
            .replace("return x + 1", "return x + 10")
            .replace("return 2", "return 22"),
    )
    .unwrap();
    let land_a_json: serde_json::Value = serde_json::from_str(&ket(
        &root,
        &[
            "land",
            lens_a.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "agent A updates foo and bar",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(land_a_json["ok"], true, "{land_a_json}");
    assert_eq!(land_a_json["status"], "landed");
    assert_eq!(land_a_json["frontier"], "F1");

    fs::write(
        lens_b.path().join("m.py"),
        initial.replace("return x + 1", "return x + 20"),
    )
    .unwrap();
    ket(
        &root,
        &[
            "sync",
            root.to_str().unwrap(),
            lens_b.path().to_str().unwrap(),
        ],
    );

    let ket_before_check = snapshot_ket_dir(&root.join(".ket"));
    let manifest_before_check = fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap();

    let check_out = invoke(
        &root,
        &[
            "check",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!check_out.status.success(), "{check_out:?}");
    let check_json: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("valid ket check --json");
    assert_eq!(check_json["ok"], false, "{check_json}");
    assert_eq!(check_json["dryRun"], true);
    assert_eq!(check_json["checkedAgainstFrontier"], true);
    assert_eq!(
        check_json["prospectiveSuperpositions"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "{check_json}"
    );
    assert_eq!(check_json["prospectiveSuperpositions"][0]["symbol"], "m::foo");
    assert_eq!(
        snapshot_ket_dir(&root.join(".ket")),
        ket_before_check,
        "ket check must not mutate .ket/"
    );
    assert_eq!(
        fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap(),
        manifest_before_check,
        "ket check must not mutate .ket-lens/manifest.json"
    );

    ket(
        &root,
        &[
            "check",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "--no-against-frontier",
        ],
    );
    assert_eq!(snapshot_ket_dir(&root.join(".ket")), ket_before_check);

    let land_b_out = invoke(
        &root,
        &[
            "land",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "agent B concurrent foo",
            "--json",
        ],
    );
    assert!(!land_b_out.status.success(), "{land_b_out:?}");
    let second_land_json: serde_json::Value =
        serde_json::from_slice(&land_b_out.stdout).expect("valid ket land --json");
    assert_eq!(second_land_json["ok"], false, "{second_land_json}");
    assert_eq!(second_land_json["status"], "superposition");
    assert_eq!(second_land_json["superpositions"][0]["symbol"], "m::foo");
    assert_eq!(
        second_land_json["superpositions"][0]["variants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let status_json: serde_json::Value =
        serde_json::from_str(&ket(&root, &["status", "--json"])).unwrap();
    assert_eq!(status_json["clean"], false, "{status_json}");
    assert_eq!(status_json["superpositions"].as_array().unwrap().len(), 1);
    assert_eq!(status_json["superpositions"][0]["symbol"], "m::foo");

    let diff_stacked = ket(&root, &["diff", "foo"]);
    assert!(
        diff_stacked.contains("### Base")
            && diff_stacked.contains("return x + 1")
            && diff_stacked.contains("### Variant 1")
            && diff_stacked.contains("return x + 10")
            && diff_stacked.contains("### Variant 2")
            && diff_stacked.contains("return x + 20")
            && diff_stacked.contains("agent A updates foo and bar")
            && diff_stacked.contains("agent B concurrent foo"),
        "{diff_stacked}"
    );

    let dup_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(
        dup_file.path(),
        "def foo(x):\n    return x + 1\n\ndef foo(x):\n    return x + 2\n",
    )
    .unwrap();
    assert!(fails(
        &root,
        &["resolve", "foo", "--from-file", dup_file.path().to_str().unwrap()]
    )
    .contains("Ambiguous"));

    let missing_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(missing_file.path(), "def bar():\n    return 22\n").unwrap();
    assert!(fails(
        &root,
        &[
            "resolve",
            "foo",
            "--from-file",
            missing_file.path().to_str().unwrap()
        ]
    )
    .contains("was not found"));

    let unified_source = fs::read_to_string(lens_b.path().join("m.py"))
        .unwrap()
        .replace("return x + 20", "return x + 30");
    fs::write(lens_b.path().join("m.py"), &unified_source).unwrap();

    let shared = Arc::new(Mutex::new(server(&root)));
    ket(&root, &["daemon", "stop"]);
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();

    let resolved_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(lens_b.path())
        .env("KET_HOME", key_home(&root))
        .env_remove("KET_SIGNING_KEY")
        .args([
            "resolve",
            "foo",
            "--from-lens",
            "--src",
            root.to_str().unwrap(),
            "-m",
            "unify foo from lens",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resolved_out.status.success(), "{resolved_out:?}");
    let resolved_json: serde_json::Value = serde_json::from_slice(&resolved_out.stdout).unwrap();
    assert_eq!(resolved_json["ok"], true, "{resolved_json}");
    assert_eq!(resolved_json["remainingSuperpositions"], 0);
    assert_eq!(resolved_json["lensRefreshed"], true);
    assert_eq!(resolved_json["frontier"], "F2");

    daemon.stop();

    let ws_after = server(&root);
    assert_eq!(ws_after.repo.frontier_id(), "F2");
    assert!(ws_after.repo.active_superpositions.is_empty());
    assert!(ws_after.repo.graph.find_by_name("foo")[0]
        .body
        .contains("return x + 30"));
    assert!(ws_after.repo.graph.find_by_name("bar")[0]
        .body
        .contains("return 22"));
    assert!(ws_after.log.verify_integrity(Some(&ws_after.keys)).ok);

    let m_after = LocalLensManifest::load(lens_b.path()).unwrap();
    assert_eq!(m_after.base_frontier, "F2");
    assert!(
        m_after.preserved_node_bases.is_empty(),
        "preserved base for resolved symbol must be cleared: {:?}",
        m_after.preserved_node_bases
    );

    let clean_status: serde_json::Value =
        serde_json::from_str(&ket(&root, &["status", "--json"])).unwrap();
    assert_eq!(clean_status["superpositions"].as_array().unwrap().len(), 0);
}

#[test]
fn cli_check_and_land_report_causal_conflicts_without_mutating_store() {
    use ket_workspace::open_human_lens;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 2\n").unwrap();
    ket(&root, &["init", "--actor", "alice"]);

    let lens_a = tempfile::tempdir().unwrap();
    let lens_b = tempfile::tempdir().unwrap();
    {
        let ws = server(&root);
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), &ws.repo.frontier_id())
            .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &ws.repo.frontier_id())
            .unwrap();
    }

    fs::write(lens_a.path().join("b.py"), "def tax(rate):\n    return rate\n").unwrap();
    ket(
        &root,
        &[
            "land",
            lens_a.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "change tax signature",
        ],
    );

    fs::write(lens_b.path().join("a.py"), "def price():\n    return tax()\n").unwrap();
    let ket_before = snapshot_ket_dir(&root.join(".ket"));

    let check_out = invoke(
        &root,
        &[
            "check",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!check_out.status.success(), "{check_out:?}");
    let check_json: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["ok"], false, "{check_json}");
    assert_eq!(
        check_json["prospectiveCausalConflicts"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "{check_json}"
    );
    assert_eq!(snapshot_ket_dir(&root.join(".ket")), ket_before);

    let land_err = fails(
        &root,
        &[
            "land",
            lens_b.path().to_str().unwrap(),
            "--src",
            root.to_str().unwrap(),
            "-m",
            "call old tax",
        ],
    );
    assert!(
        land_err.contains("Causal conflict") && land_err.contains("ket sync"),
        "{land_err}"
    );
    assert!(!land_err.contains("did not advance"), "{land_err}");
}

#[test]
fn resolve_from_lens_enforces_both_competing_variants_witnesses() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("m.py"),
        "def calc(x):\n    return x\n\ndef helper():\n    return 1\n",
    )
    .unwrap();
    ket(&root, &["init", "--actor", "alice"]);

    let mut ws = server(&root);
    let calc_id = ws.repo.graph.find_by_name("calc")[0].id.clone();
    let kp_a = ket_crypto::ActorKeyPair::generate("agent-a").unwrap();
    let kp_b = ket_crypto::ActorKeyPair::generate("agent-b").unwrap();
    ws.register_public_key_agent(
        "agent-a",
        &kp_a.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "agent-b",
        &kp_b.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );

    let res_a = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "calc",
            "baseFrontier": "F0",
            "intent": "floor at 10",
            "code": "def calc(x):\n    return max(x, 10)\n",
            "witnesses": [{
                "id": "w_min_10",
                "description": "calc(1) >= 10",
                "targetNodes": [calc_id],
                "code": "assert calc(1) >= 10"
            }]
        }),
        &kp_a,
    )
    .unwrap();
    assert_eq!(res_a["status"], "collapsed", "{res_a}");

    let res_b = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-b",
            "symbol": "calc",
            "baseFrontier": "F0",
            "intent": "cap at 100",
            "code": "def calc(x):\n    return min(x, 100)\n",
            "witnesses": [{
                "id": "w_max_100",
                "description": "calc(500) <= 100",
                "targetNodes": [calc_id],
                "code": "assert calc(500) <= 100"
            }]
        }),
        &kp_b,
    )
    .unwrap();
    assert_eq!(res_b["status"], "superposition", "{res_b}");
    ws.persist_all().unwrap();
    drop(ws);

    fs::write(
        root.join("m.py"),
        "def calc(x):\n    return min(x, 100)\n\ndef helper():\n    return 1\n",
    )
    .unwrap();
    let fail_err = fails(&root, &["resolve", "calc", "--from-lens"]);
    assert!(
        fail_err.contains("w_min_10") || fail_err.contains("verification"),
        "{fail_err}"
    );

    fs::write(
        root.join("m.py"),
        "def calc(x):\n    return min(max(x, 10), 100)\n\ndef helper():\n    return 1\n",
    )
    .unwrap();
    let ok_out = ket(&root, &["resolve", "calc", "--from-lens"]);
    assert!(ok_out.contains("Resolved with"), "{ok_out}");
    let ws_after = server(&root);
    assert!(ws_after.repo.active_superpositions.is_empty());
    assert!(ws_after.repo.graph.find_by_name("calc")[0]
        .body
        .contains("min(max(x, 10), 100)"));
}

#[test]
fn unsupported_asset_diff_and_numbered_hunk_choices() {
    let tmp = workspace();
    let root = tmp.path();
    let path = root.join("Buildfile");
    fs::write(&path, "a\nb\nc\nd\ne").unwrap();
    ket(root, &["land"]);
    let lens = tempfile::tempdir().unwrap();
    let ws = server(root);
    ket_workspace::open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    fs::write(&path, "A\nb\nC\nd\nE").unwrap();
    let diff = ket(root, &["diff", "Buildfile"]);
    assert!(
        diff.contains("--- a/Buildfile") && diff.contains("-a") && diff.contains("+A"),
        "{diff}"
    );
    ket(root, &["land"]);
    fs::write(lens.path().join("Buildfile"), "x\nb\ny\nd\ne").unwrap();
    let src = root.to_str().unwrap();
    let other = lens.path().to_str().unwrap();
    ket(root, &["sync", src, other]);
    fails(root, &["land", other, "--src", src]);
    let diff = ket(root, &["diff", "Buildfile", "--format", "json"]);
    let data: serde_json::Value = serde_json::from_str(&diff).unwrap();
    assert_eq!(
        data["superpositions"][0]["textMerge"]["conflicts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    fails(root, &["resolve", "Buildfile", "--merge", "--hunk", "1"]);
    let manual = root.parent().unwrap().join("hunk");
    fs::write(&manual, "chosen\r\n").unwrap();
    ket(
        root,
        &[
            "resolve",
            "Buildfile",
            "--merge",
            "--hunk",
            "1",
            "--hunk",
            &format!("@{}", manual.display()),
            "--json",
        ],
    );
    let fresh = server(root);
    assert!(fresh.repo.active_superpositions.is_empty());
    assert_eq!(
        fresh
            .repo
            .graph
            .find_asset_by_path("Buildfile")
            .unwrap()
            .body,
        "A\nb\nchosen\r\nd\nE"
    );
}

#[test]
fn disjoint_text_lands_on_two_tracks() {
    let tmp = workspace();
    let root = tmp.path();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(server(root)));
    let mut daemon = ket_daemon::KetHttpDaemon::start(shared.clone(), 0).unwrap();
    fs::write(root.join("lib.zig"), "one\ntwo\nthree\n").unwrap();
    ket(root, &["land"]);
    ket(root, &["track", "create", "topic", "--from", "dev"]);
    let lens = tempfile::tempdir().unwrap();
    let ws = server(root);
    ket_workspace::open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    fs::write(root.join("lib.zig"), "ONE\ntwo\nthree\n").unwrap();
    ket(root, &["land"]);
    ket(root, &["track", "set-default", "topic"]);
    fs::write(lens.path().join("lib.zig"), "one\ntwo\nTHREE\n").unwrap();
    let src = root.to_str().unwrap();
    let other = lens.path().to_str().unwrap();
    ket(root, &["sync", src, other]);
    ket(root, &["land", other, "--src", src]);
    assert!(!shared.lock().unwrap().keys.has_private_key("alice"));
    daemon.stop();
    let fresh = server(root);
    assert_eq!(
        fresh.repo.graph.find_asset_by_path("lib.zig").unwrap().body,
        "ONE\ntwo\nTHREE\n"
    );
    assert!(fresh.repo.active_superpositions.is_empty());
    assert!(fresh.tracks.tracks["topic"]
        .patch_ids
        .iter()
        .any(|id| id.starts_with("p_synth_")));
    assert!(!fresh.tracks.tracks["dev"]
        .patch_ids
        .iter()
        .any(|id| id.starts_with("p_synth_")));
}

#[test]
fn diff_withholds_opaque_and_over_budget_content() {
    let tmp = workspace();
    let root = tmp.path();
    let mut ws = server(root);
    let mut policy = ws.superposition_policy.clone();
    policy.opaque_paths.insert("private.data".into());
    ws.set_superposition_policy(policy).unwrap();
    for (name, bytes) in [
        ("private.data", b"sensitive".to_vec()),
        (
            "oversized.xyz",
            vec![65; ket_lang::text_merge::MAX_BYTES + 1],
        ),
        ("binary.xyz", vec![0xff]),
    ] {
        fs::write(root.join(name), bytes).unwrap();
        let output = ket(root, &["diff", name, "--format", "json"]);
        let diff: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert!(diff["files"][0]["textUnavailable"].is_string(), "{output}");
        assert!(diff["files"][0].get("unifiedDiff").is_none());
        assert!(!output.contains("sensitive"));
    }
}

#[test]
fn proposal_revision_lifecycle_runs_destination_probes_and_replays_after_restart() {
    let tmp = workspace();
    let root = tmp.path();
    for (file, body) in [
        ("nested/a.py", "def price():\n    return 10\n"),
        ("b.py", "def tax():\n    return 20\n"),
        ("discount.py", "def discount():\n    return 15\n"),
    ] {
        fs::write(root.join(file), body).unwrap();
        ket(root, &["land"]);
    }
    let mut ws = server(root);
    let reviewer = ket_crypto::ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    let key = key_home(root).join("reviewer.json");
    fs::write(&key, serde_json::to_vec(&reviewer).unwrap()).unwrap();
    let key = key.to_str().unwrap();
    ws.tests
        .behavioral_probes
        .push(ket_lang::BehavioralProbeConfig {
            id: "tax-policy".into(),
            command: vec![
                if cfg!(windows) { "python" } else { "python3" }.into(),
                "-c".into(),
                "from b import tax; assert tax() == 20".into(),
            ],
            require_on_integrate_tracks: vec!["prod".into()],
            run_as_background_probe: false,
            ..ket_lang::BehavioralProbeConfig::default()
        });
    ws.persist_all().unwrap();
    drop(ws);
    let run = |args: &[&str], trusted: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(root)
            .env("KET_HOME", key_home(root))
            .env_remove("KET_SIGNING_KEY")
            .env("KET_TRUST_PROJECT_RUNNERS", if trusted { "1" } else { "0" })
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let parse = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap();
    run(
        &["proposal", "create", "rates", "--base", "prod", "p_1_alice"],
        false,
    );
    let verify = ["proposal", "verify", "rates", "--expected-revision", "1"];
    let outage = parse(run(&["proposal", "inspect", "rates"], false));
    assert_eq!(outage["state"], "infrastructure_unavailable", "{outage}");
    assert_eq!(outage["events"][1]["payload"]["retryable"], true);
    let failed = parse(run(&verify, true));
    assert_eq!(failed["state"], "checks_failed", "{failed}");
    let feedback = &failed["events"][2]["payload"];
    assert_eq!(feedback["check"], "probe:tax-policy");
    assert!(feedback["durationMs"].is_u64());
    assert!(feedback["durationUs"].is_u64());
    assert_eq!(
        failed["outstandingGates"],
        json!(["review", "verification"])
    );
    let replay = parse(run(&["proposal", "inspect", "rates", "--after", "2"], true));
    assert_eq!(replay["events"][0], failed["events"][2]);
    let second = parse(run(
        &[
            "proposal",
            "revise",
            "rates",
            "--expected-revision",
            "1",
            "p_1_alice",
            "p_2_alice",
        ],
        true,
    ));
    assert_eq!(second["currentRevision"], 2);
    let edits = parse(run(
        &[
            "proposal",
            "request-changes",
            "rates",
            "--expected-revision",
            "2",
            "--instructions",
            "Include a discount of 15",
            "--key-file",
            key,
        ],
        true,
    ));
    assert_eq!(edits["state"], "changes_requested");
    assert_eq!(edits["outcome"], "open");
    run(
        &[
            "proposal",
            "revise",
            "rates",
            "--expected-revision",
            "2",
            "p_1_alice",
            "p_2_alice",
            "p_3_alice",
        ],
        true,
    );
    run(
        &[
            "proposal",
            "approve",
            "rates",
            "--expected-revision",
            "3",
            "--key-file",
            key,
        ],
        true,
    );

    let history = parse(run(
        &["proposal", "inspect", "rates", "--diff-revision", "1"],
        true,
    ));
    assert_eq!(history["outcome"], "integrated", "{history}");
    assert!(history["timings"]["integrationDelayMs"].is_u64());
    assert!(
        history["timings"]["verifiedAtMs"].as_u64() <= history["timings"]["reviewedAtMs"].as_u64()
    );
    assert_eq!(history["revisions"].as_array().unwrap().len(), 3);
    assert_eq!(history["diff"].as_array().unwrap().len(), 1);
    assert_eq!(
        history["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == "proposal.integrated")
            .count(),
        1
    );
    assert_eq!(server(root).tracks.tracks["prod"].frontier_index, 1);
}

#[test]
fn range_diff_exact_refs_and_reverse_history() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join("b.py"), "def tax():\n    return 7\n").unwrap();
    ket(root, &["land", "--session", "run-17", "--meta", "ticket=SHOP-42"]);
    ket(root, &["proposal", "create", "checkout", "p_1_alice"]);
    let diff = |range: &str| -> serde_json::Value {
        serde_json::from_str(&ket(root, &["diff", range, "--json"])).unwrap()
    };
    let forward = diff("F0..F1");
    assert_eq!(forward["patchIds"], json!(["p_1_alice"]));
    for args in [&["log", "--json"][..], &["show", "F1", "--json"][..]] {
        let history: serde_json::Value = serde_json::from_str(&ket(root, args)).unwrap();
        let entry = &history["entries"][0];
        assert_eq!(entry["patchId"], forward["patchIds"][0]);
        assert_eq!(entry["sessionId"], "run-17");
        assert_eq!(entry["metadata"]["ticket"], "SHOP-42");
        assert_eq!(entry["signatureVerified"], true);
    }
    assert_eq!(forward["changes"], diff("prod..dev")["changes"]);
    assert_eq!(
        forward["changes"],
        diff("prod..proposal:checkout")["changes"]
    );
    assert_eq!(diff("F1..dev@F1")["changes"], json!([]));
    assert_eq!(diff("F1..track:dev")["changes"], json!([]));
    assert_eq!(diff("F1..F0")["patchIds"], forward["patchIds"]);
    for invalid in [
        "..F1",
        "F0..dev@F0",
        "F00..F1",
        "F1..F2",
        "dev..proposal:no",
        "release:no..dev",
        "F0..F1..F2",
        "F1..",
    ] {
        fails(root, &["diff", invalid]);
    }
}

#[test]
fn range_diff_moved_text_matches_daemon_and_hosted_reads() {
    use ket_core::GraphOp;
    use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
    use ket_server::{KetServerConfig, KetServerHandle};
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    let tmp = workspace();
    let root = tmp.path();
    let mut ws = server(root);
    let key = ws.local_signer().unwrap();
    let node = ket_lang::asset_node("Buildfile", b"first\r\nold\nend");
    ws.land_ops_patch_with_signer(
        "alice",
        "add",
        "F0".into(),
        vec![],
        vec![GraphOp::AddNode { node }],
        Some(&key),
    )
    .unwrap()
    .unwrap();
    let id = ws
        .repo
        .graph
        .find_asset_by_path("Buildfile")
        .unwrap()
        .id
        .clone();
    let ops = vec![
        GraphOp::MoveNode {
            node_id: id.clone(),
            target_module: "__assets__".into(),
            target_file_path: Some("Moved".into()),
        },
        GraphOp::MutateBody {
            node_id: id.clone(),
            new_body: "first\r\nnew!\nend".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        },
    ];
    ws.land_ops_patch_with_signer(
        "alice",
        "move and edit",
        "F1".into(),
        vec![],
        ops,
        Some(&key),
    )
    .unwrap()
    .unwrap();
    let cli: Value = serde_json::from_str(&ket(root, &["diff", "F1..F2", "--json"])).unwrap();
    let change = &cli["changes"][0];
    assert_eq!(change["nodeId"], id);
    assert_eq!(change["byteDelta"], 1);
    assert_ne!(change["old"]["sha512"], change["new"]["sha512"]);
    let human = ket(root, &["diff", "F1..F2"]);
    assert!(human.contains("--- a/Buildfile\n+++ b/Moved"), "{human}");
    assert!(human.contains(change["hunks"][0].as_str().unwrap()));
    assert!(human.contains("-old\n+new!\n"));
    assert!(!ket(root, &["diff", "F1..F2", "--stat"]).contains("+new!"));
    let srv = tempfile::tempdir().unwrap();
    let hosted = KetServerHandle::start(
        KetServerConfig::local(srv.path(), "127.0.0.1:0", "test-admin").unwrap(),
    )
    .unwrap();
    let mgr = &hosted.manager;
    mgr.create_or_update_org(
        "org",
        "Org",
        OrgCapabilityPolicy::new("org", CapabilityPolicy::operator_full()),
    )
    .unwrap();
    for name in ["one", "two"] {
        mgr.create_repo("org", name, RepoCapabilityOverride::default())
            .unwrap();
    }
    mgr.enroll_repo_actor("org", "one", "alice", &key.public_key_b64, None)
        .unwrap();
    let token = mgr.issue_tenant_token("org", "one", "alice", true).unwrap();
    let reader = mgr
        .issue_tenant_token("org", "one", "alice", false)
        .unwrap();
    let repo = format!("{}/v1/repos/org/one", hosted.addr);
    ket(root, &["push", ".", &repo, "--token", &token]);
    let local = ket_daemon::KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let get = |url: &str, auth: &str| {
        agent
            .get(url)
            .header("Authorization", format!("Bearer {auth}"))
            .call()
            .unwrap()
    };
    let inventory_url = format!("{repo}/inventory?at=F2&limit=1");
    let mut next = None;
    let mut cli_rows = Vec::new();
    let mut hosted_rows = Vec::new();
    let mut cli_cursor = None;
    loop {
        let mut args = vec!["inventory", "--at", "F2", "--limit", "1"];
        if let Some(cursor) = cli_cursor.as_deref() {
            args.extend(["--cursor", cursor]);
        }
        let page: Value = serde_json::from_str(&ket(root, &args)).unwrap();
        let remote: Value = get(next.as_deref().unwrap_or(&inventory_url), &reader)
            .body_mut()
            .read_json()
            .unwrap();
        assert_eq!(page["gaps"], remote["gaps"]);
        cli_rows.extend_from_slice(page["changes"].as_array().unwrap());
        hosted_rows.extend_from_slice(remote["changes"].as_array().unwrap());
        cli_cursor = page["nextCursor"].as_str().map(str::to_owned);
        let Some(cursor) = remote["nextCursor"].as_str() else {
            assert!(cli_cursor.is_none());
            break;
        };
        next = Some(format!("{inventory_url}&cursor={cursor}"));
    }
    assert_eq!(cli_rows, hosted_rows);
    let continuation = next.unwrap();
    let temporary = mgr.issue_tenant_token("org", "one", "alice", false).unwrap();
    assert_eq!(get(&continuation, &temporary).status().as_u16(), 200);
    mgr.revoke_tenant_token("org", "one", &temporary).unwrap();
    assert_eq!(get(&continuation, &temporary).status().as_u16(), 401);
    for (base, auth) in [
        (repo, reader.as_str()),
        (format!("{}/api", local.addr), local.token()),
    ] {
        let url = format!("{base}/diff?from=F1&to=F2");
        assert_eq!(agent.get(&url).call().unwrap().status().as_u16(), 401);
        assert_eq!(
            get(&url, auth).body_mut().read_json::<Value>().unwrap(),
            cli
        );
        for filter in ["file=Buildfile", "file=Moved", "module=__assets__"] {
            assert_eq!(
                get(&format!("{url}&{filter}"), auth)
                    .body_mut()
                    .read_json::<Value>()
                    .unwrap(),
                cli
            );
        }
        for filter in ["file=missing", "module=missing", "goalId=missing"] {
            let value: Value = get(&format!("{url}&{filter}"), auth)
                .body_mut()
                .read_json()
                .unwrap();
            assert_eq!(value["changes"], json!([]));
            assert_eq!(value["patchIds"], json!([]));
        }
        assert_eq!(
            get(&format!("{base}/diff?from=F0&to=F3"), auth)
                .status()
                .as_u16(),
            400
        );
    }
    assert_eq!(
        get(
            &format!("{}/v1/repos/org/two/diff?from=F0&to=F0", hosted.addr),
            &reader
        )
        .status()
        .as_u16(),
        403
    );
    let mut ws = server(root);
    let mut policy = ws.superposition_policy.clone();
    policy.opaque_paths.insert("Buildfile".into());
    ws.set_superposition_policy(policy).unwrap();
    let hidden = ket(root, &["diff", "F1..F2", "--json"]);
    assert!(!hidden.contains("new!"));
    let expected: Value = serde_json::from_str(&hidden).unwrap();
    assert_eq!(expected["changes"][0]["omitted"], "opaque");
    let repo = format!("{}/v1/repos/org/one", hosted.addr);
    ket(root, &["push", ".", &repo, "--token", &token]);
    let hosted_diff: Value = get(&format!("{repo}/diff?from=F1&to=F2"), &reader)
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(expected, hosted_diff);
    assert_eq!(get(&continuation, &reader).status().as_u16(), 400);
    let restricted = get(&format!("{repo}/inventory?at=F2"), &reader)
        .body_mut()
        .read_to_string()
        .unwrap();
    assert!(restricted.contains("restricted") && !restricted.contains("Moved"));
}

#[test]
fn range_diff_crosses_inline_threshold_and_handles_missing_manifest() {
    use serde_json::Value;
    let tmp = workspace();
    let root = tmp.path();
    let padding = "123456789abcdef\n".repeat(65535);
    fs::write(root.join("notes.xyz"), format!("a\n{padding}z")).unwrap();
    ket(root, &["land"]);
    fs::write(
        root.join("notes.xyz"),
        format!("a much longer line\n{padding}z"),
    )
    .unwrap();
    ket(root, &["land"]);
    let ws = server(root);
    let blob = ws
        .repo
        .graph
        .find_asset_by_path("notes.xyz")
        .unwrap()
        .blob_ref
        .as_ref()
        .unwrap();
    let path = ws
        .object_store
        .chunk_store()
        .manifest_path(blob.chunk_manifest.as_deref().unwrap())
        .unwrap();
    let diff =
        || -> Value { serde_json::from_str(&ket(root, &["diff", "F1..F2", "--json"])).unwrap() };
    let before = diff();
    assert!(before["changes"][0]["hunks"][0]
        .as_str()
        .unwrap()
        .contains("-a\n+a much longer line"));
    fs::remove_file(path).unwrap();
    let after = diff();
    assert_eq!(after["changes"][0]["omitted"], "unavailable");
    assert_eq!(after["changes"][0]["hunks"], json!([]));
    assert_eq!(after["changes"][0]["new"], before["changes"][0]["new"]);
}

#[test]
fn goal_switch_completion_and_atomic_discard() {
    let tmp = workspace();
    let root = tmp.path();
    ket(root, &["goal", "policy", "explicit"]);
    fs::write(root.join("b.py"), "def tax():\n    return 3\n").unwrap();
    fails(root, &["land", "-m", "Unknown", "--goal", "missing"]);
    assert!(server(root).goals.is_empty());
    ket(
        root,
        &["goal", "create", "rates", "--title", "Price experiment"],
    );
    ket(root, &["goal", "switch", "rates"]);
    fs::write(root.join("b.py"), "def tax():\n    return 4\n").unwrap();
    ket(root, &["land", "-m", "Try rates"]);
    let view = || {
        serde_json::from_str::<serde_json::Value>(&ket(root, &["goal", "show", "rates"])).unwrap()
    };
    assert_eq!(view()["patchIds"].as_array().unwrap().len(), 1);
    assert_eq!(view()["status"], "open");
    assert!(ket(root, &["goal", "list", "--query", "PRICE"]).contains("rates"));
    fails(root, &["integrate", "dev", "staging"]);
    ket(root, &["goal", "complete", "rates"]);
    assert_eq!(view()["status"], "complete");
    fs::write(root.join("b.py"), "def tax():\n    return 5\n").unwrap();
    ket(root, &["land", "-m", "Late change"]);
    assert_eq!(view()["status"], "open");
    let abort_preview: serde_json::Value =
        serde_json::from_str(&ket(root, &["excise", "--goal", "rates", "--dry-run", "--json"]))
            .unwrap();
    assert!(abort_preview.to_string().contains("malicious"));
    let plan_id = abort_preview["planId"].as_str().unwrap();
    assert_eq!(view()["status"], "open");
    ket(root, &["goal", "abort", "rates", "--plan", plan_id]);
    assert_eq!(view()["status"], "aborted");
    assert_eq!(server(root).excised_patch_ids.len(), 2);
}

#[test]
fn signed_offline_bundle_repairs_failed_probe_across_independent_stores() {
    let source = workspace();
    let upstream = workspace();
    let src = source.path();
    let dst = upstream.path();
    let mut ws = server(dst);
    let reviewer = ket_crypto::ActorKeyPair::generate("reviewer").unwrap();
    ws.register_human_public_key(
        "reviewer",
        &reviewer.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    let key = key_home(dst).join("reviewer.json");
    fs::write(&key, serde_json::to_vec(&reviewer).unwrap()).unwrap();
    let key = key.to_str().unwrap();
    ws.tests.behavioral_probes.push(ket_lang::BehavioralProbeConfig {
        id: "tax-policy".into(),
        command: vec![
            if cfg!(windows) { "python" } else { "python3" }.into(),
            "-c".into(),
            "import os; from b import tax; from nested.a import price; assert 'KET_HOME' not in os.environ and 'KET_SIGNING_KEY' not in os.environ; assert os.path.exists('advance.py') and (price() == 0 or tax() == 20)".into(),
        ],
        require_on_integrate_tracks: vec!["prod".into()],
        run_as_background_probe: false,
        ..ket_lang::BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();
    drop(ws);
    let run = |args: &[&str], trusted: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(dst)
            .env("KET_HOME", key_home(dst))
            .env_remove("KET_SIGNING_KEY")
            .env("KET_TRUST_PROJECT_RUNNERS", if trusted { "1" } else { "0" })
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let parse = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap();
    fs::write(src.join("nested/a.py"), "def price():\n    return 10\n").unwrap();
    ket(src, &["land"]);
    ket(
        src,
        &["proposal", "create", "rates", "--base", "prod", "p_1_alice"],
    );
    let exchange = |name: &str| {
        let file = key_home(src).join(name);
        let path = file.to_str().unwrap();
        ket(src, &["proposal", "export", "rates", "--out", path]);
        parse(run(
            &["proposal", "import", path, "--target", "prod"],
            false,
        ))
    };
    let initial = exchange("first.json");
    let id = initial["bundle"].as_str().unwrap();
    let slug = initial["slug"].as_str().unwrap();
    let inspect = || parse(run(&["proposal", "inspect", slug], false));
    assert!(server(dst).log.entries.is_empty());
    run(&["proposal", "admit", id, "--target", "prod"], true);
    let failed = inspect();
    assert_eq!(failed["verification"], "checks_failed", "{failed}");
    assert!(server(dst).tracks.tracks["prod"].patch_ids.is_empty());
    fs::write(src.join("b.py"), "def tax():\n    return 20\n").unwrap();
    ket(src, &["land"]);
    ket(
        src,
        &[
            "proposal",
            "revise",
            "rates",
            "--expected-revision",
            "1",
            "p_1_alice",
            "p_2_alice",
        ],
    );
    let revised = exchange("second.json");
    assert_eq!(revised["slug"], slug);
    let next = revised["bundle"].as_str().unwrap();
    let before = server(dst).tracks.tracks;
    let unavailable = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dst)
        .env("KET_HOME", key_home(dst))
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", "0")
        .args([
            "proposal",
            "admit",
            next,
            "--target",
            "prod",
            "--expected-revision",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!unavailable.status.success());
    assert_eq!(server(dst).tracks.tracks, before);
    run(
        &[
            "proposal",
            "admit",
            next,
            "--target",
            "prod",
            "--expected-revision",
            "1",
        ],
        true,
    );
    run(&["sync"], true);
    fs::write(dst.join("follow.py"), "def follow():\n    return 5\n").unwrap();
    run(&["land"], true);
    run(
        &[
            "proposal",
            "revise",
            slug,
            "--expected-revision",
            "2",
            "p_2_alice",
            "p_3_alice",
        ],
        true,
    );
    let approve = [
        "proposal",
        "approve",
        slug,
        "--expected-revision",
        "3",
        "--key-file",
        key,
    ];
    run(&approve, false);
    let blocked = inspect();
    assert_eq!(blocked["verification"], "checks_failed", "{blocked}");
    assert!(server(dst).tracks.tracks["prod"].patch_ids.is_empty());
    run(&["sync"], true);
    fs::write(dst.join("advance.py"), "def advance():\n    return True\n").unwrap();
    run(&["land"], true);
    run(
        &[
            "proposal",
            "create",
            "advance",
            "--base",
            "prod",
            "p_4_alice",
        ],
        true,
    );
    run(&["proposal", "approve", "advance", "--key-file", key], true);
    let done = inspect();
    assert_eq!(done["outcome"], "integrated", "{done}");
    assert_eq!(done["revisions"][0]["origin"]["bundle"], id);
    assert_eq!(done["revisions"][1]["origin"]["bundle"], next);
    assert_eq!(
        done["revisions"][1]["origin"]["authors"][0]["patch"],
        "p_1_alice"
    );
    assert_ne!(
        done["revisions"][1]["origin"]["sourceKey"],
        serde_json::Value::Null
    );
    assert_eq!(
        server(dst).tracks.tracks["prod"].patch_ids,
        ["p_4_alice", "p_2_alice", "p_3_alice"]
    );
}
