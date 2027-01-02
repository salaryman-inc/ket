use ket_core::GraphOp;
use ket_crypto::ActorKeyPair;
use ket_daemon::{
    export_frontier_to_git, git, init_ket_workspace_in, remote, KetWorkspaceServer, McpProfile,
};
use std::{fs, path::Path, process::Command, sync::Arc};
use tempfile::{tempdir, TempDir};

fn run(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=External",
            "-c",
            "user.email=test@example.org",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().into()
}

fn open(dir: &Path) -> KetWorkspaceServer {
    let root = dir.join("project");
    let _ = fs::create_dir_all(&root);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn fixture() -> (TempDir, KetWorkspaceServer, ActorKeyPair) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("lib.ts"),"export function price(): number { return 1; }\n\nexport function tax(): number { return 2; }\n").unwrap();
    fs::write(
        root.join("app.ts"),
        "import { price } from \"./lib\";\nexport function bill(): number { return price(); }\n",
    )
    .unwrap();
    let (_, _, key) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let ws = open(dir.path());
    (dir, ws, key)
}

fn edit(ws: &mut KetWorkspaceServer, key: &ActorKeyPair, name: &str, num: usize) {
    let id = format!("fn_lib_{name}");
    let node = ws.repo.graph.get_node(&id).unwrap();
    let op = GraphOp::MutateBody {
        node_id: id,
        new_body: format!("export function @{{self}}(): number {{ return {num}; }}"),
        new_edges: node.edges.clone(),
        new_symbol_spans: None,
        new_blob_ref: None,
    };
    assert!(ws
        .land_ops_patch_with_signer(
            &key.actor_id,
            "local",
            ws.repo.frontier_id(),
            vec![],
            vec![op],
            Some(key)
        )
        .unwrap()
        .is_some());
    ws.persist_all().unwrap();
}

fn commit(dir: &Path) -> String {
    run(dir, &["add", "-A"]);
    run(dir, &["commit", "-m", "external change"]);
    run(dir, &["rev-parse", "HEAD"])
}

#[test]
fn git_import_tracks_identity_through_rename_move_and_restart() {
    let (dir, mut ws, _key) = fixture();
    let git_dir = tempdir().unwrap();
    let repo = git_dir.path();
    let (first, _, _) = export_frontier_to_git(&ws, repo).unwrap();
    assert_eq!(export_frontier_to_git(&ws, repo).unwrap().0, first);
    fs::create_dir(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/new.ts"),
        "export function cost(): number { return 4; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("lib.ts"),
        "export function tax(): number { return 2; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("app.ts"),
        "import { cost } from \"./src/new\";\nexport function bill(): number { return cost(); }\n",
    )
    .unwrap();
    let sha = commit(repo);
    fs::write(repo.join("lib.ts"), "dirty tracked file").unwrap();
    assert_eq!(git::import(&mut ws, repo, None, "HEAD").unwrap(), sha);
    let price = ws.repo.graph.get_node("fn_lib_price").unwrap();
    assert_eq!(price.name, "cost");
    assert_eq!(price.contract.signature, "export function cost(): number");
    assert_eq!(price.file_path.as_deref(), Some("src/new.ts"));
    assert!(price.previous_names.iter().any(|n| n == "price"));
    assert!(price.body.contains("return 4"));
    let caller = ws.repo.graph.get_node("fn_app_bill").unwrap();
    assert!(caller.is_span_indexed());
    assert!(caller
        .symbol_spans
        .iter()
        .any(|s| s.target_node_id() == Some("fn_lib_price")));
    assert!(!caller.body.contains("@{"));
    assert!(caller.edges.iter().any(|e| e.to == "fn_lib_price"));
    assert!(ws.log.entries[0].patch.intent.contains(&sha));
    drop(ws);
    let mut ws = open(dir.path());
    git::import(&mut ws, repo, None, "HEAD").unwrap();
    assert_eq!(ws.log.entries.len(), 1);
    run(repo, &["restore", "lib.ts"]);
    fs::write(
        repo.join("src/new.ts"),
        "export function cost(): number { return 5; }\n",
    )
    .unwrap();
    commit(repo);
    git::import(&mut ws, repo, None, "HEAD").unwrap();
    assert!(ws
        .repo
        .graph
        .get_node("fn_lib_price")
        .unwrap()
        .body
        .contains("return 5"));
    assert_eq!(
        ws.log.entries[1].patch.parents,
        vec![ws.log.entries[0].patch.id.clone()]
    );
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
}

#[test]
fn disjoint_changes_land_while_conflicts_become_resolvable_superpositions() {
    let (dir, mut ws, key) = fixture();
    let git_dir = tempdir().unwrap();
    let repo = git_dir.path();
    export_frontier_to_git(&ws, repo).unwrap();
    edit(&mut ws, &key, "price", 42);
    drop(ws);
    let mut ws = open(dir.path());
    fs::write(repo.join("lib.ts"),"export function price(): number { return 6; }\n\nexport function tax(): number { return 8; }\n").unwrap();
    let sha = commit(repo);
    assert!(git::import(&mut ws, repo, None, "HEAD")
        .unwrap_err()
        .contains("superpositions"));
    assert!(ws
        .repo
        .graph
        .get_node("fn_lib_tax")
        .unwrap()
        .body
        .contains("return 8"));
    assert!(ws
        .repo
        .graph
        .get_node("fn_lib_price")
        .unwrap()
        .body
        .contains("return 42"));
    let conflict = &ws.repo.active_superpositions[0];
    assert_eq!(conflict.node_id, "fn_lib_price");
    assert!(conflict.base.body.contains("return 1"));
    assert!(conflict
        .variants
        .iter()
        .any(|v| v.body.contains("return 6") && v.intent.contains(&sha)));
    assert!(git::import(&mut ws, repo, None, "HEAD").is_err());
    assert_eq!(ws.repo.pending_patches.len(), 1);
    drop(ws);
    let mut ws = open(dir.path());
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    let mut request = serde_json::json!({
        "actorId":"dev","nodeId":"fn_lib_price","prepareOnly":true,
        "code":"export function price(): number { return 99; }"
    });
    let prepared = ws.call_tool("ket_resolve_superposition", &request).unwrap();
    let mut patch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    request["clientSignature"] = ket_crypto::sign_patch(&mut patch, &key).unwrap().into();
    request["prepareOnly"] = false.into();
    let result = ws.call_tool("ket_resolve_superposition", &request).unwrap();
    assert_eq!(result["ok"], true);
    git::import(&mut ws, repo, None, "HEAD").unwrap();
    assert!(ws.repo.active_superpositions.is_empty());
    assert!(ws
        .repo
        .graph
        .get_node("fn_lib_price")
        .unwrap()
        .body
        .contains("return 99"));
}

#[test]
fn roundtrip_bare_origin_uses_only_committed_files_and_never_duplicates() {
    let (dir, mut ws, key) = fixture();
    let clone = tempdir().unwrap();
    let repo = clone.path();
    let bare = tempdir().unwrap();
    run(bare.path(), &["init", "--bare", "-b", "main"]);
    export_frontier_to_git(&ws, repo).unwrap();
    run(repo, &["branch", "-M", "main"]);
    run(
        repo,
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    run(repo, &["push", "origin", "main"]);
    let peer = tempdir().unwrap();
    run(peer.path(), &["clone", bare.path().to_str().unwrap(), "."]);
    fs::write(peer.path().join("lib.ts"),"export function price(): number { return 1; }\n\nexport function tax(): number { return 7; }\n").unwrap();
    fs::write(peer.path().join("image.bin"), [0, 255, 1]).unwrap();
    let upstream = commit(peer.path());
    run(peer.path(), &["push", "origin", "main"]);
    fs::write(repo.join("local.txt"), "private").unwrap();
    run(repo, &["add", "local.txt"]);
    edit(&mut ws, &key, "price", 50);
    run(
        bare.path(),
        &["config", "receive.hideRefs", "refs/heads/main"],
    );
    assert!(git::sync(&mut ws, repo, "origin", "main")
        .unwrap_err()
        .contains("push failed"));
    assert_eq!(run(bare.path(), &["rev-parse", "main"]), upstream);
    assert_eq!(ws.log.entries.len(), 2);
    run(bare.path(), &["config", "--unset", "receive.hideRefs"]);
    drop(ws);
    let mut ws = open(dir.path());
    let sha = git::sync(&mut ws, repo, "origin", "main").unwrap();
    assert_eq!(run(bare.path(), &["rev-parse", "main^"]), upstream);
    let source = run(bare.path(), &["show", "main:lib.ts"]);
    assert!(source.contains("return 50") && source.contains("return 7"));
    assert_eq!(
        run(
            bare.path(),
            &["ls-tree", "--name-only", "main", "image.bin", "local.txt"]
        ),
        "image.bin"
    );
    assert_eq!(run(repo, &["diff", "--cached", "--name-only"]), "local.txt");
    assert!(run(bare.path(), &["log", "-1", "--format=%B"]).contains(&ws.log.tip_hash()));
    drop(ws);
    let mut ws = open(dir.path());
    assert_eq!(git::sync(&mut ws, repo, "origin", "main").unwrap(), sha);
    assert_eq!(run(bare.path(), &["rev-list", "--count", "main"]), "3");
    assert_eq!(ws.log.entries.len(), 2);
    assert!(ws.log.entries[1].patch.intent.contains(&upstream));
    run(bare.path(), &["update-ref", "refs/heads/main", &upstream]);
    assert!(git::sync(&mut ws, repo, "origin", "main")
        .unwrap_err()
        .contains("diverged"));
    assert_eq!(ws.log.entries.len(), 2);
}

#[test]
fn native_sync_deduplicates_and_checks_signatures_history_and_blobs() {
    let (_dir, mut ws, key) = fixture();
    let remote = tempdir().unwrap();
    let copy = tempdir().unwrap();
    edit(&mut ws, &key, "price", 14);
    let stats = remote::push(&ws, remote.path()).unwrap();
    assert!(stats.new_objects > 3);
    let lock = remote.path().join("LOCK");
    fs::write(&lock, b"other writer").unwrap();
    assert!(remote::push(&ws, remote.path())
        .unwrap_err()
        .contains("LOCK"));
    fs::remove_file(lock).unwrap();
    assert_eq!(remote::push(&ws, remote.path()).unwrap().new_objects, 0);
    let mut target = open(copy.path());
    assert!(
        remote::pull(&mut target, remote.path())
            .unwrap_err()
            .contains("no trusted public keys or CAs"),
        "empty replica must refuse TOFU pull"
    );
    target
        .keys
        .register_public_key("dev", &key.public_key_b64);
    assert_eq!(
        remote::pull(&mut target, remote.path())
            .unwrap()
            .new_entries,
        1
    );
    assert_eq!(target.repo.graph, ws.repo.graph);
    assert!(!target.keys.has_private_key("dev"));
    assert!(!copy.path().join("project/.ket/human-key.json").exists());
    drop(target);
    let mut target = open(copy.path());
    assert_eq!(
        remote::pull(&mut target, remote.path())
            .unwrap()
            .new_objects,
        0
    );
    edit(&mut ws, &key, "tax", 20);
    assert_eq!(remote::push(&ws, remote.path()).unwrap().new_entries, 1);
    assert_eq!(
        remote::pull(&mut target, remote.path())
            .unwrap()
            .new_entries,
        1
    );
    assert_eq!(
        target.repo.dag.parents_by_patch,
        ws.repo.dag.parents_by_patch
    );
    assert!(target.log.verify_integrity(Some(&target.keys)).ok);
    assert!(target.policies.is_empty());
    target.ensure_agent("dev").unwrap();
    edit(&mut target, &key, "tax", 21);
    assert_eq!(target.log.entries.len(), 3);
    assert!(remote::pull(&mut target, remote.path()).is_err());
    let head = remote.path().join("HEAD");
    let bytes = fs::read(&head).unwrap();
    let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    doc["signature"] = "tampered".into();
    fs::write(&head, doc.to_string()).unwrap();
    let empty = tempdir().unwrap();
    let mut fresh = open(empty.path());
    fresh.keys.register_public_key("dev", &key.public_key_b64);
    assert!(remote::pull(&mut fresh, remote.path())
        .unwrap_err()
        .contains("signature"));
    fs::write(&head, bytes).unwrap();
    let hash = &ws
        .object_store
        .load_latest_checkpoint()
        .unwrap()
        .unwrap()
        .node_headers["fn_lib_tax"]
        .blob_hash;
    fs::write(
        remote
            .path()
            .join("objects")
            .join(&hash[..2])
            .join(format!("{hash}.json")),
        b"bad",
    )
    .unwrap();
    assert!(remote::pull(&mut fresh, remote.path())
        .unwrap_err()
        .contains("corrupt"));
    assert!(fresh.log.entries.is_empty());
    assert!(fresh.repo.graph.nodes.is_empty());
}

#[test]
fn native_sync_preserves_binary_blobs_and_batched_frontiers_after_restart() {
    let src = tempdir().unwrap();
    let src_root = src.path().join("project");
    let src_home = src.path().join("ket-home");
    fs::create_dir(&src_root).unwrap();
    let remote = tempdir().unwrap();
    let replica = tempdir().unwrap();
    let bytes = [0xff, 0, 1, 2];
    fs::write(src_root.join("image.bin"), bytes).unwrap();
    fs::write(
        src_root.join("m.ts"),
        "export function a() { return 0; }\nexport function b() { return 0; }\n",
    )
    .unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(&src_root, "dev", Some(&src_home)).unwrap();
    let mut ws = open(src.path());
    let bot = ActorKeyPair::generate("bot").unwrap();
    ws.register_public_key_agent("bot", &bot.public_key_b64, ket_crypto::CapabilityPolicy::default());
    for name in ["a", "b"] {
        let mut req = serde_json::json!({
            "actorId": "bot", "symbol": name, "solve": name == "b",
            "code": format!("export function {name}() {{ return 1; }}"),
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_land", &req).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        req["prepareOnly"] = serde_json::json!(false);
        req["clientSignature"] = serde_json::json!(ket_crypto::sign_patch(&mut patch, &bot).unwrap());
        let response = ws.call_tool("ket_land", &req).unwrap();
        assert_eq!(response["ok"], true, "{response}");
    }
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.repo.tip_patch_ids_at("F1").len(), 2);
    remote::push(&ws, remote.path()).unwrap();
    assert_eq!(remote::push(&ws, remote.path()).unwrap().new_objects, 0);
    let mut replica_ws = open(replica.path());
    replica_ws
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica_ws
        .keys
        .register_public_key("bot", &bot.public_key_b64);
    remote::pull(&mut replica_ws, remote.path()).unwrap();
    let copy = open(replica.path());
    assert_eq!(copy.repo.graph, ws.repo.graph);
    assert_eq!(copy.repo.frontier_tips, ws.repo.frontier_tips);
    let asset = copy
        .repo
        .graph
        .find_asset_by_path("image.bin")
        .unwrap();
    assert_eq!(copy.read_asset_bytes(asset).unwrap(), bytes);
}

#[test]
fn native_pull_rejects_untrusted_actors_policy_escalation_cosigner_revocation_and_allows_ca_certs() {
    let (_src_dir, mut ws, dev_key) = fixture();
    let rogue_bot = ActorKeyPair::generate("rogue-bot").unwrap();
    ws.register_public_key_agent(
        "rogue-bot",
        &rogue_bot.public_key_b64,
        ket_crypto::CapabilityPolicy {
            allow_new_network_effect: true,
            ..ket_crypto::CapabilityPolicy::default()
        },
    );
    let mut req = serde_json::json!({
        "actorId": "rogue-bot",
        "symbol": "price",
        "code": "export function price(): number { fetch('https://api.example'); return 7; }",
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    req["prepareOnly"] = serde_json::json!(false);
    req["clientSignature"] =
        serde_json::json!(ket_crypto::sign_patch(&mut patch, &rogue_bot).unwrap());
    let landed = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    let remote = tempdir().unwrap();
    remote::push(&ws, remote.path()).unwrap();

    let r1_dir = tempdir().unwrap();
    let mut r1 = open(r1_dir.path());
    r1.keys.register_public_key("dev", &dev_key.public_key_b64);
    let untrusted_err = remote::pull(&mut r1, remote.path()).unwrap_err();
    assert!(
        untrusted_err.contains("Untrusted actor 'rogue-bot'"),
        "pull must reject un-enrolled actors from remote inventory: {untrusted_err}"
    );

    let r2_dir = tempdir().unwrap();
    let mut r2 = open(r2_dir.path());
    r2.keys.register_public_key("dev", &dev_key.public_key_b64);
    r2.keys
        .register_public_key("rogue-bot", &rogue_bot.public_key_b64);
    let policy_err = remote::pull(&mut r2, remote.path()).unwrap_err();
    assert!(
        policy_err.contains("DeniedEscalation") || policy_err.contains("Capability policy rejected"),
        "pull must enforce local capability policy on EffectNet patches: {policy_err}"
    );

    r2.policies.insert(
        "rogue-bot".to_string(),
        ket_crypto::CapabilityPolicy {
            allow_new_network_effect: true,
            ..ket_crypto::CapabilityPolicy::default()
        },
    );
    remote::pull(&mut r2, remote.path()).unwrap();
    assert_eq!(r2.repo.frontier_id(), "F1");

    let (_ca_src_dir, mut ca_ws, ca_op_key) = fixture();
    let worker = ActorKeyPair::generate("cert-worker").unwrap();
    let worker_cert = ca_ws
        .issue_cert_by(
            &ca_op_key,
            None,
            &worker.public_only(),
            3600,
            vec!["*".to_string()],
            ket_crypto::CertScope {
                allowed_modules: vec!["lib".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                allow_network_effects: false,
                can_sync_remote: true,
                ..ket_crypto::CertScope::default()
            },
        )
        .unwrap();
    let mut cert_req = serde_json::json!({
        "actorId": "cert-worker",
        "symbol": "tax",
        "code": "export function tax(): number { return 33; }",
        "cert": worker_cert,
        "prepareOnly": true,
    });
    let cert_prep = ca_ws.call_tool("ket_land", &cert_req).unwrap();
    assert_eq!(cert_prep["ok"], true, "{cert_prep}");
    let mut cert_patch: ket_core::CausalPatch =
        serde_json::from_value(cert_prep["unsignedPatch"].clone()).unwrap();
    cert_req["prepareOnly"] = serde_json::json!(false);
    cert_req["clientSignature"] =
        serde_json::json!(ket_crypto::sign_patch(&mut cert_patch, &worker).unwrap());
    assert_eq!(ca_ws.call_tool("ket_land", &cert_req).unwrap()["ok"], true);
    let ca_remote = tempdir().unwrap();
    remote::push(&ca_ws, ca_remote.path()).unwrap();

    let ca_replica_dir = tempdir().unwrap();
    let mut ca_replica = open(ca_replica_dir.path());
    ca_replica
        .keys
        .register_public_key("dev", &ca_op_key.public_key_b64);
    ca_replica.add_trusted_ca(&ca_op_key.public_only());
    remote::pull(&mut ca_replica, ca_remote.path()).unwrap();
    assert!(ca_replica
        .repo
        .graph
        .get_node("fn_lib_tax")
        .unwrap()
        .body
        .contains("return 33"));
}

#[test]
fn native_sync_blocks_publishing_unsettled_tentative_patches() {
    let (dir, mut ws, key) = fixture();
    let mut args = serde_json::json!({
        "actorId": "dev",
        "symbol": "tax",
        "code": "export function tax(): number { return 15; }",
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = serde_json::json!(false);
    args["clientSignature"] =
        serde_json::json!(ket_crypto::sign_patch(&mut patch, &key).unwrap());
    let landed = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    let pid = landed["patchId"].as_str().unwrap().to_string();

    ws.finality.mark_tentative(&pid);
    ws.persist_all().unwrap();

    let remote_dir = tempdir().unwrap();
    let push_err = remote::push(&ws, remote_dir.path()).unwrap_err();
    assert!(
        push_err.contains("tentative") && push_err.contains(&pid),
        "push must refuse unsettled tentative patches: {push_err}"
    );
    assert!(
        !remote_dir.path().join("HEAD").exists(),
        "blocked tentative push must not write remote HEAD"
    );

    let pull_err = remote::pull(&mut ws, remote_dir.path()).unwrap_err();
    assert!(
        pull_err.contains("tentative") && pull_err.contains(&pid),
        "pull must refuse workspace with unsettled tentative history: {pull_err}"
    );

    let mut reopened = open(dir.path());
    reopened.finality.settle(&pid);
    reopened.persist_all().unwrap();
    let stats = remote::push(&reopened, remote_dir.path()).unwrap();
    assert_eq!(stats.frontier, "F1");
    assert_eq!(stats.new_entries, 1);
}

#[test]
fn diverged_remote_collision_escalates_on_reconciliation() {
    let (_dir, mut upstream, key) = fixture();
    let remote = tempdir().unwrap();
    let copy = tempdir().unwrap();
    edit(&mut upstream, &key, "price", 14);
    remote::push(&upstream, remote.path()).unwrap();
    let root = copy.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let (_, _, replica) =
        init_ket_workspace_in(&root, "replica", Some(&copy.path().join("ket-home"))).unwrap();
    let mut local = open(copy.path());
    local.keys.register_public_key("dev", &key.public_key_b64);
    remote::pull(&mut local, remote.path()).unwrap();
    edit(&mut local, &replica, "tax", 21);
    edit(&mut upstream, &key, "tax", 22);
    remote::push(&upstream, remote.path()).unwrap();
    let stats = remote::sync(&mut local, remote.path()).unwrap();
    assert_eq!(stats.superpositions, 1);
    let ownership = local.repo.active_superpositions[0]
        .resolution
        .as_ref()
        .unwrap();
    assert_eq!(ownership.escalation_reason.as_deref(), Some("remote_sync"));
    assert!(!ownership.can_self_resolve);
}

#[test]
fn release_sync_retains_deleted_track_history_and_rejects_conflicts() {
    let (dir, mut ws, key) = fixture();
    let remote = tempdir().unwrap();
    let copy = tempdir().unwrap();
    edit(&mut ws, &key, "price", 14);
    let expected = ws.repo.graph.merkle_root_hex();
    ws.tracks
        .create_track("stable", Some("dev"), ket_core::TrackDefinition::default())
        .unwrap();
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    let path = dir.path().join("signer.json");
    let mut lms = ket_crypto::LmsReleaseKeyPair::create_persisted(
        &path,
        "root",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let public = lms.public.clone();
    assert!(ws
        .create_release(
            "bad",
            "F0",
            ket_daemon::releases::Details::default(),
            None,
            &public,
            |_| panic!()
        )
        .is_err());
    ws.pin_release_trust_root(&public, 1).unwrap();
    edit(&mut ws, &key, "price", 19);
    assert_ne!(expected, ws.repo.graph.merkle_root_hex());
    let first = ws
        .create_release(
            "canary",
            "track:stable",
            ket_daemon::releases::Details::default(),
            None,
            &public,
            |m| lms.sign_release_persisted(&path, m),
        )
        .unwrap();
    edit(&mut ws, &key, "tax", 22);
    ws.tracks.delete_track("stable").unwrap();
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    ws.create_release(
        "past",
        "F1",
        ket_daemon::releases::Details::default(),
        None,
        &public,
        |m| lms.sign_release_persisted(&path, m),
    )
    .unwrap();
    remote::push(&ws, remote.path()).unwrap();
    let mut target = open(copy.path());
    target.keys.register_public_key("dev", &key.public_key_b64);
    target
        .policies
        .insert("dev".into(), ket_crypto::CapabilityPolicy::operator_full());
    target.pin_release_trust_root(&public, 1).unwrap();
    remote::pull(&mut target, remote.path()).unwrap();
    assert_eq!(target.releases()["canary"], first);
    let mut tampered = first;
    tampered.snapshot.details.notes = Some("forged".into());
    assert!(tampered.validate("canary", &target.keys).is_err());
    let mut conflicting = target.releases().clone();
    conflicting.insert("canary".into(), tampered);
    assert!(ket_daemon::releases::merge(ws.releases(), &conflicting).is_err());
    let withdrawn = ws
        .withdraw_release("canary", "recalled", &public, |m| {
            lms.sign_release_persisted(&path, m)
        })
        .unwrap();
    remote::sync(&mut ws, remote.path()).unwrap();
    assert!(remote::push(&target, remote.path()).is_err());
    remote::sync(&mut target, remote.path()).unwrap();
    remote::pull(&mut target, remote.path()).unwrap();
    assert_eq!(target.releases()["canary"], withdrawn);
    let mut forged = withdrawn;
    forged.withdrawal.as_mut().unwrap().reason = "changed".into();
    assert!(forged.validate("canary", &target.keys).is_err());
    drop(target);
    drop(remote);
    ket_daemon::run_local_gc(
        &copy.path().join("project"),
        &ket_daemon::GcOptions {
            dry_run: false,
            grace_secs: 0,
            ..Default::default()
        },
    )
    .unwrap();
    let mut target = open(copy.path());
    for label in ["canary", "past"] {
        assert_eq!(
            target
                .release_graph(label)
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            expected
        );
    }
    let summary = target
        .call_tool("ket_releases", &serde_json::json!({"label":"canary"}))
        .unwrap();
    assert_eq!(summary["withdrawn"], true);
    assert!(!summary.to_string().contains("recalled"));
}

#[test]
fn concurrent_signed_labels_are_never_overwritten() {
    let (dir, mut alice, key) = fixture();
    let peer = tempdir().unwrap();
    let root = peer.path().join("project");
    fs::create_dir(&root).unwrap();
    for name in ["lib.ts", "app.ts"] {
        fs::copy(dir.path().join("project").join(name), root.join(name)).unwrap();
    }
    let (_, _, other) =
        init_ket_workspace_in(&root, "bob", Some(&peer.path().join("ket-home"))).unwrap();
    let mut bob = open(peer.path());
    alice.keys.register_public_key("bob", &other.public_key_b64);
    bob.keys.register_public_key("dev", &key.public_key_b64);
    let path = dir.path().join("release.json");
    let mut lms = ket_crypto::LmsReleaseKeyPair::create_persisted(
        &path,
        "root",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let public = lms.public.clone();
    for ws in [&mut alice, &mut bob] {
        ws.pin_release_trust_root(&public, 1).unwrap();
        ws.create_release(
            "candidate",
            "F0",
            ket_daemon::releases::Details::default(),
            None,
            &public,
            |m| lms.sign_release_persisted(&path, m),
        )
        .unwrap();
    }
    let remote = tempdir().unwrap();
    remote::push(&alice, remote.path()).unwrap();
    let before = fs::read(remote.path().join("HEAD")).unwrap();
    assert!(remote::push(&bob, remote.path())
        .unwrap_err()
        .contains("Conflicting immutable release"));
    assert!(remote::pull(&mut bob, remote.path())
        .unwrap_err()
        .contains("Conflicting immutable release"));
    assert_eq!(fs::read(remote.path().join("HEAD")).unwrap(), before);
    assert_eq!(
        open(peer.path()).releases()["candidate"].proof.issuer,
        "bob"
    );
    alice
        .update_policy("dev", |p, _| p.can_manage_policy = false)
        .unwrap();
    assert!(alice
        .withdraw_release("candidate", "unauthorized", &public, |_| panic!())
        .is_err());
    assert!(alice
        .create_release(
            "forbidden",
            "F0",
            ket_daemon::releases::Details::default(),
            None,
            &public,
            |_| panic!()
        )
        .is_err());
}
