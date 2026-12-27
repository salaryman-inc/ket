//! Integration tests for Issue #172: non-fast-forward algebraic remote sync (`ket pull` / `ket sync`)
//! across both filesystem remotes and hosted `ket-server` repositories.

use ket_core::GraphOp;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy};
use ket_daemon::remote::{self, RemoteAuth};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use tempfile::{tempdir, TempDir};

const SAMPLE_TS: &str = "\
export function price(): number { return 10; }

export function tax(): number { return 2; }

export function shipping(): number { return 5; }
";

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn open_ws(dir: &Path) -> KetWorkspaceServer {
    let root = dir.join("project");
    fs::create_dir_all(&root).unwrap();
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn make_ts_ws(actor: &str) -> (TempDir, KetWorkspaceServer, ActorKeyPair) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("lib.ts"), SAMPLE_TS).unwrap();
    let (_, _, key) = init_ket_workspace_in(&root, actor, Some(&home)).unwrap();
    let ws = open_ws(dir.path());
    (dir, ws, key)
}

fn land_fn_edit(ws: &mut KetWorkspaceServer, key: &ActorKeyPair, func: &str, value: usize) -> String {
    let id = format!("fn_lib_{func}");
    let node = ws.repo.graph.get_node(&id).unwrap().clone();
    let op = GraphOp::MutateBody {
        node_id: id,
        new_body: format!("export function @{{self}}(): number {{ return {value}; }}"),
        new_edges: node.edges,
        new_symbol_spans: None,
    };
    let pid = ws
        .land_ops_patch_with_signer(
            &key.actor_id,
            &format!("Set {func} to {value}"),
            ws.repo.frontier_id(),
            vec![],
            vec![op],
            Some(key),
        )
        .unwrap()
        .expect("patch should land");
    ws.persist_all().unwrap();
    pid
}

fn setup_server_and_repo(
    admin_token: &str,
    org: &str,
    repo: &str,
    actors: &[&ActorKeyPair],
) -> (TempDir, KetServerHandle, String, Vec<String>) {
    let srv_dir = tempdir().unwrap();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let server = KetServerHandle::start(cfg).unwrap();
    let agent = http_agent();

    let baseline = CapabilityPolicy {
        can_sync_remote: true,
        ..CapabilityPolicy::default()
    };
    let mut resp = agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": org,
            "displayName": org,
            "policy": OrgCapabilityPolicy::new(org, baseline.clone()),
        }))
        .unwrap();
    assert!(
        matches!(resp.status().as_u16(), 200 | 201),
        "{}",
        resp.body_mut().read_to_string().unwrap()
    );

    let mut resp = agent
        .post(&format!("{}/v1/orgs/{org}/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": repo }))
        .unwrap();
    assert!(
        matches!(resp.status().as_u16(), 200 | 201),
        "{}",
        resp.body_mut().read_to_string().unwrap()
    );

    let mut tokens = Vec::new();
    for kp in actors {
        let mut resp = agent
            .post(&format!("{}/v1/repos/{org}/{repo}/actors", server.addr))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "actorId": kp.actor_id,
                "publicKeyB64": kp.public_key_b64,
                "policy": baseline,
            }))
            .unwrap();
        assert!(
            matches!(resp.status().as_u16(), 200 | 201),
            "{}",
            resp.body_mut().read_to_string().unwrap()
        );

        let mut tok_resp = agent
            .post(&format!("{}/v1/repos/{org}/{repo}/tokens", server.addr))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "actorId": kp.actor_id,
                "canWrite": true,
            }))
            .unwrap();
        assert!(matches!(tok_resp.status().as_u16(), 200 | 201));
        let body: Value = tok_resp.body_mut().read_json().unwrap();
        tokens.push(body["token"].as_str().unwrap().to_string());
    }

    let repo_url = format!("{}/v1/repos/{org}/{repo}", server.addr);
    (srv_dir, server, repo_url, tokens)
}

#[test]
fn disjoint_offline_divergence_commutes_and_converges_against_ket_server() {
    let (_dir_a, mut ws_a, key_a) = make_ts_ws("alice");
    let (_dir_b, mut ws_b, key_b) = make_ts_ws("bob");

    ws_a.keys.register_public_key(&key_b.actor_id, &key_b.public_key_b64);
    ws_b.keys.register_public_key(&key_a.actor_id, &key_a.public_key_b64);
    ws_a.persist_all().unwrap();
    ws_b.persist_all().unwrap();

    let (_srv_dir, mut server, repo_url, tokens) =
        setup_server_and_repo("adm-172-disjoint", "acme", "shop", &[&key_a, &key_b]);
    let auth_a = RemoteAuth::bearer(&tokens[0]);
    let auth_b = RemoteAuth::bearer(&tokens[1]);

    // Both workspaces start from identical F0 and land disjoint edits offline.
    land_fn_edit(&mut ws_a, &key_a, "price", 99);
    land_fn_edit(&mut ws_b, &key_b, "tax", 15);

    // Bob pushes first (F1 = [bob's tax edit]).
    let push_b = remote::push_url(&ws_b, &repo_url, Some(&auth_b)).unwrap();
    assert_eq!(push_b.frontier, "F1");
    assert_eq!(push_b.new_entries, 1);

    // Alice runs one-command sync: pulls Bob's F1, commutes Alice's price edit onto F2, and pushes!
    let sync_a = remote::sync_url(&mut ws_a, &repo_url, Some(&auth_a)).unwrap();
    assert_eq!(sync_a.new_entries, 1);
    assert_eq!(sync_a.rebased_patches, 1);
    assert_eq!(sync_a.superpositions, 0);
    assert_eq!(sync_a.pushed_entries, 1);
    assert_eq!(sync_a.frontier, "F2");

    // Bob's original signed LogEntry hash and signature are preserved intact at index 0.
    assert_eq!(ws_a.log.entries.len(), 2);
    assert_eq!(ws_a.log.entries[0].entry_hash, ws_b.log.entries[0].entry_hash);
    assert_eq!(ws_a.log.entries[0].patch.signature, ws_b.log.entries[0].patch.signature);
    assert!(ws_a.log.verify_integrity(Some(&ws_a.keys)).ok);

    // Bob syncs and converges to the exact same Merkle root with both edits present.
    let sync_b = remote::sync_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap();
    assert_eq!(sync_b.frontier, "F2");
    assert_eq!(ws_a.repo.graph.merkle_root_hex(), ws_b.repo.graph.merkle_root_hex());
    assert!(ws_b.repo.graph.get_node("fn_lib_price").unwrap().body.contains("99"));
    assert!(ws_b.repo.graph.get_node("fn_lib_tax").unwrap().body.contains("15"));
    assert!(ws_b.log.verify_integrity(Some(&ws_b.keys)).ok);

    server.stop();
}

#[test]
fn colliding_offline_edits_materialize_superposition_and_push_after_resolve() {
    let (_dir_a, mut ws_a, key_a) = make_ts_ws("alice");
    let (_dir_b, mut ws_b, key_b) = make_ts_ws("bob");

    ws_a.keys.register_public_key(&key_b.actor_id, &key_b.public_key_b64);
    ws_b.keys.register_public_key(&key_a.actor_id, &key_a.public_key_b64);
    ws_a.persist_all().unwrap();
    ws_b.persist_all().unwrap();

    let (_srv_dir, mut server, repo_url, tokens) =
        setup_server_and_repo("adm-172-collide", "acme", "billing", &[&key_a, &key_b]);
    let auth_a = RemoteAuth::bearer(&tokens[0]);
    let auth_b = RemoteAuth::bearer(&tokens[1]);

    // Both Alice and Bob edit the SAME symbol `tax` offline from F0.
    land_fn_edit(&mut ws_a, &key_a, "tax", 15);
    land_fn_edit(&mut ws_b, &key_b, "tax", 20);

    // Bob pushes F1.
    remote::push_url(&ws_b, &repo_url, Some(&auth_b)).unwrap();

    // Alice runs pull/sync: detects same-symbol collision and creates an isolated A ⊕ B superposition.
    let sync_a = remote::sync_url(&mut ws_a, &repo_url, Some(&auth_a)).unwrap();
    assert_eq!(sync_a.new_entries, 1);
    assert_eq!(sync_a.superpositions, 1);
    assert_eq!(sync_a.pushed_entries, 0, "must not push unresolved superposition");
    assert_eq!(ws_a.repo.active_superpositions.len(), 1);
    let sup = &ws_a.repo.active_superpositions[0];
    assert_eq!(sup.node_id, "fn_lib_tax");
    assert_eq!(sup.variants.len(), 2);

    // Resolve the A ⊕ B superposition via prepare-sign-submit.
    let prep = ws_a
        .call_tool(
            "ket_resolve_superposition",
            &json!({
                "actorId": "alice",
                "nodeId": "fn_lib_tax",
                "code": "export function tax(): number { return 18; }",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    let mut synth: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut synth, &key_a).unwrap();
    let res = ws_a
        .call_tool(
            "ket_resolve_superposition",
            &json!({
                "actorId": "alice",
                "nodeId": "fn_lib_tax",
                "code": "export function tax(): number { return 18; }",
                "prepareOnly": false,
                "clientSignature": synth.signature.clone().unwrap(),
            }),
        )
        .unwrap();
    assert_eq!(res["ok"].as_bool(), Some(true), "resolve failed: {res}");
    assert!(ws_a.repo.active_superpositions.is_empty());

    // Push resolved Frontier F2 cleanly to ket-server (includes Alice's superseded variant + synthesis patch).
    let pushed = remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();
    assert_eq!(pushed.frontier, "F2");
    assert_eq!(pushed.new_entries, 2);

    // Bob pulls F2 and sees the collapsed value (18) with verified history.
    let pull_b = remote::pull_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap();
    assert_eq!(pull_b.frontier, "F2");
    assert!(ws_b.repo.graph.get_node("fn_lib_tax").unwrap().body.contains("18"));
    assert!(ws_b.log.verify_integrity(Some(&ws_b.keys)).ok);

    server.stop();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn unauthorized_remote_history_rewrite_fails_closed_after_anchor() {
    let (_dir_a, mut ws_a, key_a) = make_ts_ws("alice");
    let (dir_b, mut ws_b, key_b) = make_ts_ws("bob");
    ws_a.keys.register_public_key(&key_b.actor_id, &key_b.public_key_b64);
    ws_b.keys.register_public_key(&key_a.actor_id, &key_a.public_key_b64);
    ws_a.persist_all().unwrap();
    ws_b.persist_all().unwrap();

    // Snapshot Bob's workspace at F0 so we can simulate an alternate F1 signed by Bob's real key.
    let dir_evil = tempdir().unwrap();
    copy_dir_recursive(dir_b.path(), dir_evil.path());

    let remote_dir = tempdir().unwrap();

    // Bob lands tax=20 and pushes to filesystem remote; Alice pulls and anchors F1.
    land_fn_edit(&mut ws_b, &key_b, "tax", 20);
    remote::push(&ws_b, remote_dir.path()).unwrap();
    remote::pull(&mut ws_a, remote_dir.path()).unwrap();
    assert_eq!(ws_a.repo.frontier_id(), "F1");

    // Now simulate an unauthorized remote rewrite: a fresh remote built from F0 with a different F1
    // signed by Bob's real enrolled key replaces HEAD/objects at the same remote path without any
    // signed ExcisionSyncRecord.
    let mut ws_evil = open_ws(dir_evil.path());
    land_fn_edit(&mut ws_evil, &key_b, "tax", 77);
    let rewritten_remote = tempdir().unwrap();
    remote::push(&ws_evil, rewritten_remote.path()).unwrap();
    // Overwrite HEAD and copy rewritten objects into remote_dir.
    fs::copy(rewritten_remote.path().join("HEAD"), remote_dir.path().join("HEAD")).unwrap();
    copy_dir_recursive(&rewritten_remote.path().join("objects"), &remote_dir.path().join("objects"));

    // Alice pulls again: MUST fail closed because remote rewrote previously synced history!
    let err = remote::pull(&mut ws_a, remote_dir.path()).unwrap_err();
    assert!(
        err.contains("rewrote previously synced history"),
        "expected fail-closed rewrite error, got: {err}"
    );
    assert!(ws_a.repo.graph.get_node("fn_lib_tax").unwrap().body.contains("20"));
}

#[test]
fn concurrent_ket_sync_races_converge_via_cas_retries_without_lost_patches() {
    let (_dir_a, mut ws_a, key_a) = make_ts_ws("alice");
    let (_dir_b, mut ws_b, key_b) = make_ts_ws("bob");
    let (_dir_c, mut ws_c, key_c) = make_ts_ws("carol");

    for (ws, others) in [
        (&mut ws_a, [&key_b, &key_c]),
        (&mut ws_b, [&key_a, &key_c]),
        (&mut ws_c, [&key_a, &key_b]),
    ] {
        for other in others {
            ws.keys.register_public_key(&other.actor_id, &other.public_key_b64);
        }
        ws.persist_all().unwrap();
    }

    let (_srv_dir, mut server, repo_url, tokens) =
        setup_server_and_repo("adm-172-race", "acme", "race", &[&key_a, &key_b, &key_c]);

    // Three agents each edit a distinct symbol offline from F0.
    land_fn_edit(&mut ws_a, &key_a, "price", 101);
    land_fn_edit(&mut ws_b, &key_b, "tax", 202);
    land_fn_edit(&mut ws_c, &key_c, "shipping", 303);

    // Release all three syncs simultaneously to race ket-server's atomic CAS.
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for (mut ws, tok) in [(ws_a, tokens[0].clone()), (ws_b, tokens[1].clone()), (ws_c, tokens[2].clone())] {
        let b = barrier.clone();
        let url = repo_url.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let auth = RemoteAuth::bearer(&tok);
            let res = remote::sync_url_with_options(
                &mut ws,
                &url,
                Some(&auth),
                std::time::Duration::from_secs(10),
                std::time::Duration::from_secs(30),
                16,
            )
            .unwrap();
            (ws, res)
        }));
    }

    let mut workspaces = Vec::new();
    for h in handles {
        let (ws, _res) = h.join().unwrap();
        workspaces.push(ws);
    }

    // Final catch-up sync so every workspace sees the converged F3 tip.
    for (ws, tok) in workspaces.iter_mut().zip(tokens.iter()) {
        let auth = RemoteAuth::bearer(tok);
        remote::sync_url(ws, &repo_url, Some(&auth)).unwrap();
    }

    let expected_root = workspaces[0].repo.graph.merkle_root_hex();
    for ws in &workspaces {
        assert_eq!(ws.repo.frontier_id(), "F3");
        assert_eq!(ws.log.entries.len(), 3);
        assert_eq!(ws.repo.graph.merkle_root_hex(), expected_root);
        assert!(ws.repo.graph.get_node("fn_lib_price").unwrap().body.contains("101"));
        assert!(ws.repo.graph.get_node("fn_lib_tax").unwrap().body.contains("202"));
        assert!(ws.repo.graph.get_node("fn_lib_shipping").unwrap().body.contains("303"));
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    }

    server.stop();
}
