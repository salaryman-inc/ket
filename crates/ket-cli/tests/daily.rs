use ket_daemon::{KetWorkspaceServer, McpProfile};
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
    assert!(fails(root, &["land"]).contains("401"));
    assert!(fails(root, &["sync"]).contains("401"));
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
fn environments_approval_and_excision_persist() {
    let tmp = workspace();
    let root = tmp.path();
    fs::write(root.join("b.py"), "def tax():\n    return 7\n").unwrap();
    ket(root, &["land"]);
    assert!(ket(root, &["env", "list"]).contains("dev@F1"));
    assert!(ket(root, &["env", "promote", "dev", "staging"]).contains("staging@F1"));
    fails(root, &["preview", "create", "test", "bogus"]);
    ket(root, &["env", "preview", "create", "test", "p_1_alice"]);
    ket(
        root,
        &[
            "preview",
            "deploy",
            "test",
            "ready",
            "--url",
            "https://example.org",
        ],
    );
    assert!(ket(root, &["env"]).contains("https://example.org"));
    assert!(fails(root, &["promote", "preview:test", "prod"]).contains("requires approval"));
    assert!(fails(root, &["preview", "approve", "test"]).contains("cannot self-approve"));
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
            "preview",
            "approve",
            "test",
            "--key-file",
            ".ket/reviewer.json"
        ]
    )
    .contains("approved=[reviewer]"));
    assert!(ket(root, &["promote", "preview:test", "prod"]).contains("prod@F1"));
    assert!(fails(root, &["excise", "alice"]).contains("cannot excise self"));
    assert!(ket(
        root,
        &["excise", "alice", "--key-file", ".ket/reviewer.json"]
    )
    .contains("Excised alice"));
    assert!(!ket(root, &["env"]).contains("p_1_alice"));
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
    assert!(output.status.success(), "{output:?}");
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
        diff.contains("return 5") && diff.contains("return 8") && diff.contains(" | "),
        "{diff}"
    );
    fails(&sub, &["resolve", "tax", "--take", "0"]);
    let answer = tempfile::NamedTempFile::new().unwrap();
    fs::write(answer.path(), "def tax():\n    return 13\n").unwrap();
    ket(
        &sub,
        &[
            "resolve",
            "b::tax",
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
fn preview_combine_auto_rebase_and_verified_promotion_gate() {
    let tmp = workspace();
    let root = tmp.path();

    fs::write(root.join("nested/a.py"), "def price():\n    return 10\n").unwrap();
    ket(root, &["land"]);
    fs::write(root.join("b.py"), "def tax():\n    return 20\n").unwrap();
    ket(root, &["land"]);

    ket(root, &["preview", "create", "feat-a", "--base", "staging", "p_1_alice"]);
    ket(root, &["preview", "create", "feat-b", "--base", "staging", "p_2_alice"]);
    ket(root, &["preview", "create", "dev-watch", "--base", "dev", "p_1_alice"]);

    let combined = ket(root, &["preview", "combine", "bundle", "feat-a", "feat-b"]);
    assert!(combined.contains("preview:bundle"), "{combined}");
    assert!(combined.contains("conflicts=0"), "{combined}");

    let ws_before = server(root);
    let pv = &ws_before.envs.previews["bundle"];
    assert!(pv.clean);
    assert_eq!(pv.base_env, "staging");
    assert_eq!(pv.patch_ids, vec!["p_1_alice", "p_2_alice"]);
    assert_eq!(pv.rebase_count, 0);
    drop(ws_before);

    fs::write(root.join("nested/a.py"), "def price():\n    return 15\n").unwrap();
    ket(root, &["land"]);
    let ws_after_dev = server(root);
    assert_eq!(ws_after_dev.envs.previews["dev-watch"].rebase_count, 1);
    assert_eq!(ws_after_dev.envs.previews["dev-watch"].base_frontier, "dev@F3");
    assert_eq!(ws_after_dev.envs.previews["bundle"].rebase_count, 0);
    drop(ws_after_dev);

    ket(root, &["promote", "dev", "staging"]);
    let ws_after_staging = server(root);
    assert_eq!(ws_after_staging.envs.previews["bundle"].rebase_count, 1);
    assert_eq!(
        ws_after_staging.envs.previews["bundle"].base_frontier,
        "staging@F1"
    );
    assert_eq!(ws_after_staging.envs.previews["feat-a"].rebase_count, 1);

    let mut ws = ws_after_staging;
    let alice = ws.local_signer().unwrap();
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
    let promote_witness = signed_tool(
        &mut ws,
        "ket_promote",
        json!({"fromEnv": "dev", "toEnv": "staging", "promotedBy": "alice"}),
        &alice,
    )
    .unwrap();
    assert_eq!(promote_witness["ok"], true, "{promote_witness}");
    assert_eq!(promote_witness["verification"]["ok"], true, "{promote_witness}");
    assert_eq!(ws.envs.environments["staging"].frontier_index, 2);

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
            "ket_preview_create",
            json!({"slug": "conf-a", "author": "bot-a", "baseEnv": "prod", "patchIds": [p1]}),
            &bot_a,
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(
        signed_tool(
            &mut ws,
            "ket_preview_create",
            json!({"slug": "conf-b", "author": "bot-b", "baseEnv": "prod", "patchIds": [p2]}),
            &bot_b,
        )
        .unwrap()["ok"],
        true
    );
    let conflict_combine = signed_tool(
        &mut ws,
        "ket_preview_combine",
        json!({"slug": "conf-merged", "author": "alice", "sourceSlugs": ["conf-a", "conf-b"]}),
        &alice,
    )
    .unwrap();
    assert_eq!(conflict_combine["preview"]["clean"], false, "{conflict_combine}");
    assert!(
        !conflict_combine["superpositions"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{conflict_combine}"
    );
    let promote_conflict = signed_tool(
        &mut ws,
        "ket_promote",
        json!({"previewSlug": "conf-merged", "toEnv": "staging", "promotedBy": "alice"}),
        &alice,
    );
    assert!(promote_conflict.is_err());

    let blocked = signed_tool(
        &mut ws,
        "ket_promote",
        json!({"previewSlug": "conf-a", "toEnv": "staging", "promotedBy": "alice"}),
        &alice,
    )
    .unwrap();
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert_eq!(blocked["status"], "verification_failed", "{blocked}");
    assert_eq!(ws.envs.environments["staging"].frontier_index, 2);
    assert!(ws.envs.previews.contains_key("conf-a"));
}

#[test]
fn watch_sync_subscribes_to_daemon_sse_preserves_dirty_bases_and_falls_back_to_polling() {
    use ket_daemon::{open_human_lens, KetHttpDaemon, LocalLensManifest};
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
    assert!(land_err.contains("did not advance"), "{land_err}");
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
