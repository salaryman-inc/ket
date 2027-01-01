//! Deterministic correctness, integrity, confidentiality, GC, concurrency, and post-reopen edit
//! tests for file-backed `SemanticGraph` (`.kgraph`), `SearchIndex` v3 (`seg-*.v3.bin`), and
//! `WitnessIndex` v3 (`.ket/witness-index.bin`) (#345).

use ket_core::{
    ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeKind,
    SecretValueKind, SemanticGraph, SemanticNode, VerificationResult, VerificationTimings,
};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::gc::{run_local_gc, GcOptions};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile,
    ReadOnlyWorkspaceSnapshot, SetSecretRequest,
};
use ket_lang::suites::WitnessIndex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn create_packed_fixture_project(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "pub fn handler_{m}_{f}(value: i64) -> i64 {{\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "pub fn caller_of_zero(v: i64) -> i64 {{\n    handler_0_0(v) + handler_0_1(v)\n}}"
            );
            let _ = writeln!(
                src,
                "#[test]\nfn test_handler_zero() {{\n    assert_eq!(handler_0_0(1), 1);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
}

fn http_mcp_call(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
    let resp = client
        .post(url)
        .header("Authorization", auth)
        .header("mcp-session-id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.into_body().read_json().unwrap();
    assert!(body.get("error").is_none(), "rpc error: {body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn reopened_file_backed_graph_search_and_witness_stay_unmaterialized_across_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let expected_root = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let r = ws.repo.graph.merkle_root_hex();
        let s = ws
            .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
            .unwrap();
        assert_eq!(s["totalMatching"], json!(3));
        r
    };

    let kpacks = find_files_with_ext(&root.join(".ket/objects/packs"), "kpack");
    assert!(
        !kpacks.is_empty(),
        "fixture above PACK_OBJECT_THRESHOLD must write a .kpack"
    );

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert!(
        reopened.repo.graph.is_file_backed(),
        "reopened packed workspace must use file-backed SemanticGraph"
    );
    assert!(
        !reopened.repo.graph.is_materialized(),
        "reopened packed workspace must not eagerly materialize all nodes"
    );

    let kgraphs = find_files_with_ext(&root.join(".ket/graph"), "kgraph");
    assert!(!kgraphs.is_empty(), "reopen must create .ket/graph/*.kgraph");

    let search_sub = reopened
        .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(search_sub["totalMatching"], json!(3));
    let search_mod = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "handler_0", "module": "mod_000", "limit": 5 }),
        )
        .unwrap();
    assert!(search_mod["totalMatching"].as_u64().unwrap() >= 18);
    let search_file = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "handler_1_0", "file": "src/mod_001.rs", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(search_file["totalMatching"], json!(1));
    let search_regex = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": r"handler_0_[01]\b", "regex": true, "limit": 10 }),
        )
        .unwrap();
    assert!(search_regex["totalMatching"].as_u64().unwrap() >= 2);
    assert!(
        !reopened.repo.graph.is_materialized(),
        "ket_search must not materialize file-backed SemanticGraph"
    );

    let plain_read = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::handler_0_0", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(plain_read["ok"], json!(true));
    assert!(plain_read["code"]
        .as_str()
        .unwrap()
        .contains("pub fn handler_0_0"));
    assert!(
        !reopened.repo.graph.is_materialized(),
        "plain ket_read must not materialize file-backed SemanticGraph"
    );

    let ctx_read = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::handler_0_0", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(ctx_read["ok"], json!(true));
    let witness_ids: BTreeSet<String> = ctx_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        witness_ids.contains("suite:src/mod_000.rs:test_handler_zero"),
        "contextual read must resolve discovered witness: {ctx_read}"
    );
    assert!(
        !reopened.repo.graph.is_materialized(),
        "contextual ket_read must not materialize file-backed SemanticGraph"
    );

    let witness_loaded =
        WitnessIndex::decode_binary_file(&root.join(".ket/witness-index.bin")).unwrap();
    assert!(
        witness_loaded.is_file_backed(),
        "v3 witness-index.bin must open in file-backed mode"
    );

    drop(reopened);

    let daemon_ws = Arc::new(Mutex::new(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap(),
    ));
    let daemon = KetHttpDaemon::start(Arc::clone(&daemon_ws), 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .unwrap();
    assert_eq!(init.status(), 200);
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let daemon_search = http_mcp_call(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_search",
        &json!({ "query": "handler_0_0", "limit": 5 }),
    );
    assert_eq!(daemon_search["totalMatching"], json!(3));
    let daemon_read = http_mcp_call(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_read",
        &json!({ "symbol": "mod_000::handler_0_0", "includeContext": true }),
    );
    assert_eq!(daemon_read["ok"], json!(true));
    assert!(
        !daemon_ws.lock().unwrap().repo.graph.is_materialized(),
        "managed HTTP daemon ket_search and ket_read must not materialize file-backed SemanticGraph"
    );
    drop(daemon);

    let _ = fs::remove_dir_all(root.join(".ket/graph"));
    let ro = ReadOnlyWorkspaceSnapshot::load(&root).unwrap();
    assert_eq!(ro.graph.merkle_root_hex(), expected_root);
    assert!(
        !root.join(".ket/graph").exists(),
        "ReadOnlyWorkspaceSnapshot must never write derived .ket/graph files"
    );
}

#[test]
fn corrupt_truncated_and_symlinked_backing_files_fail_closed_and_heal_derived_caches() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let expected_root = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _ = ws
            .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
            .unwrap();
        ws.repo.graph.merkle_root_hex()
    };

    {
        let ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        assert!(ws.repo.graph.is_file_backed());
    }

    let kgraph_path = find_files_with_ext(&root.join(".ket/graph"), "kgraph")
        .into_iter()
        .next()
        .expect("kgraph file");
    let valid_kgraph = fs::read(&kgraph_path).unwrap();

    for corrupt in [
        b"short".to_vec(),
        valid_kgraph[..64].to_vec(),
        {
            let mut bad_ver = valid_kgraph.clone();
            bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
            bad_ver
        },
        {
            let mut mid_flip = valid_kgraph.clone();
            let mid = mid_flip.len() / 2;
            mid_flip[mid] ^= 0xff;
            mid_flip
        },
    ] {
        fs::write(&kgraph_path, corrupt).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        assert_eq!(ws.repo.graph.merkle_root_hex(), expected_root);
        let read = ws
            .call_tool(
                "ket_read",
                &json!({ "symbol": "mod_000::handler_0_0", "includeContext": false }),
            )
            .unwrap();
        assert_eq!(read["ok"], json!(true));
    }

    #[cfg(unix)]
    {
        let decoy_dir = tempfile::tempdir().unwrap();
        let decoy = decoy_dir.path().join("decoy.kgraph");
        fs::write(&decoy, b"do-not-follow-symlink").unwrap();
        fs::remove_file(&kgraph_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &kgraph_path).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        assert_eq!(ws.repo.graph.merkle_root_hex(), expected_root);
        let read = ws
            .call_tool(
                "ket_read",
                &json!({ "symbol": "mod_000::handler_0_0", "includeContext": false }),
            )
            .unwrap();
        assert_eq!(read["ok"], json!(true));
        assert_eq!(fs::read(&decoy).unwrap(), b"do-not-follow-symlink");
        let _ = fs::remove_file(&kgraph_path);
    }

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    let segs: Vec<PathBuf> = fs::read_dir(root.join(".ket/search"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("seg-")
                    && (n.ends_with(".v5.bin") || n.ends_with(".v4.bin") || n.ends_with(".v3.bin"))
            })
        })
        .collect();
    assert_eq!(segs.len(), 1, "expected one v5/v4/v3 search segment file");
    let seg_path = &segs[0];
    let mut seg_bytes = fs::read(seg_path).unwrap();
    let tail = seg_bytes.len() - 16;
    seg_bytes[tail] ^= 0xaa;
    fs::write(seg_path, &seg_bytes).unwrap();
    let healed_search = ws
        .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(
        healed_search["totalMatching"],
        json!(3),
        "tampered v3 search segment must recover cleanly and return exact results"
    );
    drop(ws);

    let kpack_path = find_files_with_ext(&root.join(".ket/objects/packs"), "kpack")
        .into_iter()
        .next()
        .expect("kpack file");
    let orig_kpack = fs::read(&kpack_path).unwrap();
    let mut tampered_kpack = orig_kpack.clone();
    let mid = tampered_kpack.len() / 2;
    tampered_kpack[mid] ^= 0xff;
    fs::write(&kpack_path, &tampered_kpack).unwrap();
    let reopen_res =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home));
    assert!(
        reopen_res.is_err(),
        "tampered authoritative .kpack must fail closed on reopen"
    );
    fs::write(&kpack_path, &orig_kpack).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn concurrent_readers_survive_atomic_generation_replacement_and_gc_compaction() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _ = ws
            .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
            .unwrap();
    }

    let reader_ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert!(reader_ws.repo.graph.is_file_backed());
    let old_graph = reader_ws.repo.graph.clone();
    let old_root = old_graph.merkle_root_hex();
    let old_witness =
        WitnessIndex::decode_binary_file(&root.join(".ket/witness-index.bin")).unwrap();
    assert!(old_witness.is_file_backed());
    let sample_node = old_graph
        .find_by_module_and_name_arc("mod_000", "handler_0_0")
        .expect("sample node");
    let sample_id = sample_node.id.clone();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for t in 0..3 {
        let g = old_graph.clone();
        let w = old_witness.clone();
        let b = Arc::clone(&barrier);
        let nid = sample_id.clone();
        let snode = Arc::clone(&sample_node);
        let expected_merkle = old_root.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            for iter in 0..60 {
                assert_eq!(g.merkle_root_hex(), expected_merkle);
                let n = g
                    .get_node_arc(&nid)
                    .expect("old generation node must remain readable during GC/edits");
                assert_eq!(n.name, "handler_0_0");
                let mod_name = format!("mod_{:03}", (iter + t * 17) % 120);
                let mod_nodes = g.get_nodes_by_module_arc(&mod_name);
                assert!(!mod_nodes.is_empty());
                let wits = w
                    .witnesses_for_node_owned(&g, &snode)
                    .expect("old witness generation must remain readable");
                assert!(wits
                    .iter()
                    .any(|x| x.id == "suite:src/mod_000.rs:test_handler_zero"));
            }
        }));
    }

    let mut writer_ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap();
    attach_fast_verifier(&mut writer_ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    writer_ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::default(),
    );
    barrier.wait();

    for i in 0..3 {
        let f = writer_ws.repo.frontier_id();
        let land = signed_land(
            &mut writer_ws,
            json!({
                "actorId": "alice",
                "symbol": format!("mod_001::handler_1_{i}"),
                "baseFrontier": f,
                "intent": format!("concurrent edit {i}"),
                "code": format!("pub fn handler_1_{i}(value: i64) -> i64 {{\n    value + {}\n}}", 9000 + i)
            }),
            &alice,
        );
        assert_eq!(land["ok"], true, "{land}");
        let _ = writer_ws
            .call_tool("ket_search", &json!({ "query": "handler_1_0", "limit": 5 }))
            .unwrap();
    }
    writer_ws.persist_all().unwrap();
    let _gc_report = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            dry_run: false,
            ..GcOptions::default()
        },
    )
    .unwrap();

    for h in handles {
        h.join().expect("reader thread succeeded");
    }
    drop(reader_ws);
    drop(writer_ws);
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn edits_after_reopen_preserve_merkle_root_search_parity_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _ = ws
            .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
            .unwrap();
    }

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert!(ws.repo.graph.is_file_backed());
    assert!(!ws.repo.graph.is_materialized());
    attach_fast_verifier(&mut ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());

    let f0 = ws.repo.frontier_id();
    let land1 = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "mod_000::handler_0_0",
            "baseFrontier": f0,
            "intent": "Edit reopened file-backed function",
            "code": "pub fn handler_0_0(value: i64) -> i64 {\n    let unique_reopen_edit_marker = 42;\n    value + unique_reopen_edit_marker\n}"
        }),
        &alice,
    );
    assert_eq!(land1["ok"], true, "{land1}");

    let f1 = ws.repo.frontier_id();
    let land2 = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "mod_000::handler_0_1",
            "baseFrontier": f1,
            "intent": "Rename symbol on reopened file-backed graph",
            "code": "pub fn handler_zero_one_renamed(value: i64) -> i64 {\n    value + 77\n}"
        }),
        &alice,
    );
    assert_eq!(land2["ok"], true, "{land2}");

    let all_nodes: Vec<SemanticNode> = ws
        .repo
        .graph
        .nodes
        .values()
        .cloned()
        .collect();
    let fresh_graph = SemanticGraph::new(all_nodes);
    assert_eq!(
        ws.repo.graph.merkle_root_hex(),
        fresh_graph.merkle_root_hex(),
        "file-backed incremental Merkle root must match fresh SemanticGraph::new bit-for-bit"
    );

    let search_marker = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "unique_reopen_edit_marker", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(search_marker["totalMatching"], json!(1));
    let search_renamed = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "handler_zero_one_renamed", "limit": 10 }),
        )
        .unwrap();
    assert!(
        search_renamed["totalMatching"].as_u64().unwrap() >= 2,
        "renamed symbol and its caller must both be searchable: {search_renamed}"
    );
    ws.persist_all().unwrap();
    let expected_merkle = ws.repo.graph.merkle_root_hex();
    drop(ws);

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let mut reopened_again =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap();
    assert_eq!(reopened_again.repo.graph.merkle_root_hex(), expected_merkle);
    let read_edited = reopened_again
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::handler_0_0", "includeContext": true }),
        )
        .unwrap();
    assert!(read_edited["code"]
        .as_str()
        .unwrap()
        .contains("unique_reopen_edit_marker"));
}

#[test]
fn confidentiality_acls_preserved_across_file_backed_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let (alice, bob) = (
        ActorKeyPair::generate("alice").unwrap(),
        ActorKeyPair::generate("bob").unwrap(),
    );
    let enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["*".to_string()],
                allowed_secret_scopes: vec!["prod-secrets".to_string(), "opaque-scope".to_string()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "bob",
            &bob.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["mod_000".to_string()],
                allowed_secret_scopes: vec![],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_actor_encryption_key(&enc, Some(&alice)).unwrap();
        ws.set_secret(
            SetSecretRequest {
                scope_id: "prod-secrets".to_string(),
                key_name: "API_SECRET_TOKEN".to_string(),
                env_name: "prod".to_string(),
                plaintext_value: b"SUPER_CONFIDENTIAL_VALUE_999".to_vec(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["prod".to_string()],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: Some("API token".to_string()),
            },
            Some(&alice),
            Some(&enc),
        )
        .unwrap();

        let opaque_node = SemanticNode {
            id: "opaque_secret_fn".to_string(),
            module: "mod_000".into(),
            kind: NodeKind::Function,
            name: "hidden_vault".to_string(),
            language: "rs".into(),
            file_path: Some("src/mod_000.rs".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: "fn hidden_vault()".to_string(),
                behavior_tags: Vec::new(),
                signature_spans: Vec::new(),
            },
            body: "OPAQUE_CIPHERTEXT_PAYLOAD_XYZ".to_string(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: false,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: Some(Box::new(ConfidentialityEnvelope {
                mode: ConfidentialityMode::OpaqueScope,
                scope_id: "opaque-scope".to_string(),
                envelope: EncryptedEnvValue {
                    version: 1,
                    algorithm: "AES-256-GCM".to_string(),
                    workspace_id: "ket-ws-v1:test".to_string(),
                    node_id: "opaque_secret_fn".to_string(),
                    patch_id: "p_opaque".to_string(),
                    scope_id: "opaque-scope".to_string(),
                    dek_epoch: 1,
                    contract_hash: "0".repeat(96),
                    author: "alice".to_string(),
                    nonce_b64: "AAAAAAAAAAAAAAAA".to_string(),
                    ciphertext_b64: "ZHVtbXk=".to_string(),
                    envelope_sha512: "a".repeat(128),
                    signature: None,
                    updated_at_unix: 1000,
                },
            })),
            source_layout: None,
        };
        ws.repo.graph.upsert_node(opaque_node);
        ws.persist_all().unwrap();
    }

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap();
    assert!(reopened.repo.graph.has_secret_nodes());

    let bob_secret_search = reopened
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "SUPER_CONFIDENTIAL_VALUE_999", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(bob_secret_search["totalMatching"], json!(0));

    let bob_opaque_search = reopened
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "hidden_vault", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(bob_opaque_search["totalMatching"], json!(0));
    assert_eq!(bob_opaque_search["filtered"], json!(true));

    let bob_read_denied = reopened
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "mod_001::handler_1_0", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(bob_read_denied["ok"], json!(false));
}
