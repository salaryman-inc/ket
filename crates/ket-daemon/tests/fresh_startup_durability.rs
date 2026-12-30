//! Deterministic integration tests for #350 fresh workspace startup pipeline:
//! verifying file-backed swap after fresh genesis, exact search/read/witness parity with reopen,
//! authorization enforcement on prewarmed indexes, immediate post-startup reads and signed edits,
//! interrupted fresh-creation recovery, corrupt derived-artifact recovery, non-text file fallback,
//! and concurrent `ChunkStore` batch flush visibility.

use ket_core::{NodeKind, VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_lang::chunk_store::ChunkStore;
use ket_lang::storage_codec::StorageCodecRegistry;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static WORKER_GUARD: Mutex<()> = Mutex::new(());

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

fn create_packed_polyglot_fixture(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("web")).unwrap();
    fs::create_dir_all(root.join("i18n")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "pub fn get_value_{m}_{f}(value: i64) -> i64 {{\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "pub fn get_combined(v: i64) -> i64 {{\n    get_value_0_0(v) + get_value_0_1(v)\n}}"
            );
            let _ = writeln!(
                src,
                "#[test]\nfn test_get_value_zero() {{\n    assert_eq!(get_value_0_0(1), 1);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
    fs::write(
        root.join("web/calc.ts"),
        "export function getCalc(x: number): number {\n  return x * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("web/calc.test.ts"),
        "import { getCalc } from './calc';\nconsole.log(getCalc(3));\n",
    )
    .unwrap();
    fs::write(root.join("src/binary_blob.rs"), b"\x00\x01\x02not-utf8-\xff").unwrap();
    fs::write(root.join("i18n/en.json"), r#"{"greeting":"hello","farewell":"bye"}"#).unwrap();
    fs::write(root.join("i18n/fr.json"), r#"{"greeting":"bonjour","farewell":"au revoir"}"#).unwrap();
    fs::write(
        root.join("README.md"),
        "# Fixture\nSee `get_value_0_0` and [calc](web/calc.ts).\n",
    )
    .unwrap();
}

#[test]
fn fresh_packed_startup_swaps_to_file_backed_graph_and_matches_reopen_deterministically() {
    let _serial = WORKER_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_polyglot_fixture(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut fresh =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home.clone()))
            .unwrap();
    let fresh_root = fresh.repo.graph.merkle_root_hex();

    assert!(
        fresh.genesis_graph.is_file_backed(),
        "fresh packed genesis_graph must swap to verified file-backed graph"
    );
    assert!(
        fresh.repo.graph.is_file_backed(),
        "fresh packed repo.graph must be file-backed"
    );
    assert!(
        !fresh.repo.graph.is_materialized(),
        "fresh packed repo.graph must stay unmaterialized before full scans"
    );
    assert_eq!(fresh.genesis_graph.lazy_index_state(), (false, false, false));
    assert_eq!(fresh.repo.graph.lazy_index_state(), (false, false, false));
    assert!(
        !ket_lang::official::has_live_worker("rs")
            && !ket_lang::official::has_live_worker("ts")
            && !ket_lang::official::has_live_worker("py"),
        "fresh startup must retire idle language workers"
    );

    assert!(root.join(".ket/checkpoints/genesis.json").is_file());
    assert!(!find_files_with_ext(&root.join(".ket/objects/packs"), "kpack").is_empty());
    assert!(!find_files_with_ext(&root.join(".ket/graph"), "kgraph").is_empty());
    assert!(!find_files_with_ext(&root.join(".ket/search"), "bin").is_empty());
    assert!(root.join(".ket/witness-index.bin").is_file());

    let fsck_report = fsck(&root, false, None).unwrap();
    assert!(
        fsck_report.starts_with("OK."),
        "fsck failed after fresh genesis: {fsck_report}"
    );

    let fresh_search = fresh
        .call_tool("ket_search", &json!({ "query": "get_value_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(fresh_search["ok"], true);
    assert_eq!(fresh_search["totalMatching"], json!(4));

    let fresh_regex = fresh
        .call_tool(
            "ket_search",
            &json!({ "query": r"get_value_0_[01]\b", "regex": true, "limit": 10 }),
        )
        .unwrap();
    assert_eq!(fresh_regex["ok"], true);
    assert!(fresh_regex["totalMatching"].as_u64().unwrap() >= 2);

    let fresh_read_plain = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(fresh_read_plain["ok"], true);

    let fresh_read_rs_ctx = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(fresh_read_rs_ctx["ok"], true);
    assert!(!fresh_read_rs_ctx["context"]["witnesses"]
        .as_array()
        .unwrap()
        .is_empty());

    let fresh_read_ts_ctx = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "web__calc::getCalc", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(fresh_read_ts_ctx["ok"], true);
    assert!(!fresh_read_ts_ctx["context"]["witnesses"]
        .as_array()
        .unwrap()
        .is_empty());

    assert!(
        !fresh.repo.graph.is_materialized(),
        "search and reads after fresh startup must not materialize file-backed graph"
    );

    let binary_asset = fresh
        .repo
        .graph
        .get_nodes_by_module("__assets__")
        .into_iter()
        .find(|n| n.kind == NodeKind::Asset && n.file_path.as_deref() == Some("src/binary_blob.rs"));
    assert!(
        binary_asset.is_some(),
        "non-text .rs file must fall back to binary Asset node"
    );
    drop(fresh);

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), fresh_root);
    assert!(reopened.repo.graph.is_file_backed());

    let reopen_search = reopened
        .call_tool("ket_search", &json!({ "query": "get_value_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(reopen_search["totalMatching"], fresh_search["totalMatching"]);
    assert_eq!(reopen_search["matches"], fresh_search["matches"]);

    let reopen_read_rs_ctx = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(
        reopen_read_rs_ctx["context"]["witnesses"],
        fresh_read_rs_ctx["context"]["witnesses"]
    );

    let reopen_read_ts_ctx = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "web__calc::getCalc", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(
        reopen_read_ts_ctx["context"]["witnesses"],
        fresh_read_ts_ctx["context"]["witnesses"]
    );
}

#[test]
fn fresh_startup_immediate_signed_edit_and_restart_persists_cleanly() {
    let _serial = WORKER_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_polyglot_fixture(&root, 120, 18);
    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut fresh =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut fresh);
    assert!(fresh.repo.graph.is_file_backed());

    let read_before = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": false }),
        )
        .unwrap();
    let rs_node_id = read_before["nodeId"].as_str().unwrap().to_owned();
    let landed = signed_land(
        &mut fresh,
        json!({
            "actorId": "dev",
            "nodeId": rs_node_id,
            "code": "pub fn get_value_0_0(value: i64) -> i64 {\n    value + 9999\n}",
            "intent": "immediate post-fresh-startup edit",
        }),
        &signer,
    );
    assert_eq!(landed["ok"], true, "immediate signed land failed: {landed}");

    let post_edit_search = fresh
        .call_tool("ket_search", &json!({ "query": "9999", "limit": 5 }))
        .unwrap();
    assert_eq!(post_edit_search["ok"], true);
    assert_eq!(post_edit_search["totalMatching"], json!(1));
    let expected_root = fresh.repo.graph.merkle_root_hex();
    drop(fresh);

    let fsck_report = fsck(&root, false, None).unwrap();
    assert!(
        fsck_report.starts_with("OK."),
        "fsck failed after immediate edit: {fsck_report}"
    );

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    let read_after = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": false }),
        )
        .unwrap();
    assert!(read_after["code"].as_str().unwrap().contains("value + 9999"));
    let search_after = reopened
        .call_tool("ket_search", &json!({ "query": "9999", "limit": 5 }))
        .unwrap();
    assert_eq!(search_after["totalMatching"], json!(1));
}

#[test]
fn fresh_startup_authorization_enforced_on_prewarmed_search() {
    let _serial = WORKER_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_polyglot_fixture(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let bob = ActorKeyPair::generate("bob").unwrap();
    let bob_policy = CapabilityPolicy {
        allowed_read_modules: vec!["mod_000".to_string()],
        ..CapabilityPolicy::default()
    };

    let mut fresh =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home.clone()))
            .unwrap();
    fresh.register_public_key_agent("bob", &bob.public_key_b64, bob_policy.clone());
    let s_denied = fresh
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "get_value_1_0", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(s_denied["ok"], true);
    assert_eq!(
        s_denied["totalMatching"],
        json!(0),
        "prewarmed search index must enforce CapabilityPolicy denials"
    );
    let s_allowed = fresh
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "get_value_0_0", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(s_allowed["totalMatching"], json!(3));
    drop(fresh);

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    reopened.register_public_key_agent("bob", &bob.public_key_b64, bob_policy);
    let s_denied_reopen = reopened
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "get_value_1_0", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(s_denied_reopen["totalMatching"], json!(0));
    let s_allowed_reopen = reopened
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "get_value_0_0", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(s_allowed_reopen["totalMatching"], s_allowed["totalMatching"]);
}

#[test]
fn interrupted_fresh_creation_recovers_cleanly_from_partial_artifacts() {
    let _serial = WORKER_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let clean_root = tmp.path().join("clean");
    let crashed_root = tmp.path().join("crashed");
    let clean_home = tmp.path().join("home-clean");
    let crashed_home = tmp.path().join("home-crashed");

    create_packed_polyglot_fixture(&clean_root, 120, 18);
    create_packed_polyglot_fixture(&crashed_root, 120, 18);
    init_ket_workspace_in(&clean_root, "dev", Some(&clean_home)).unwrap();
    init_ket_workspace_in(&crashed_root, "dev", Some(&crashed_home)).unwrap();

    let clean_ws = KetWorkspaceServer::new_with_key_home(
        &clean_root,
        None,
        McpProfile::Agent,
        Some(clean_home),
    )
    .unwrap();
    let expected_merkle = clean_ws.repo.graph.merkle_root_hex();
    drop(clean_ws);

    let ket_dir = crashed_root.join(".ket");
    fs::create_dir_all(ket_dir.join(".staging-999999")).unwrap();
    fs::write(ket_dir.join(".staging-999999/partial.blob"), b"stale").unwrap();
    fs::create_dir_all(ket_dir.join(".staging-chunks-999999")).unwrap();
    fs::write(ket_dir.join(".staging-chunks-999999/partial.chunk"), b"stale").unwrap();
    fs::create_dir_all(ket_dir.join("graph")).unwrap();
    fs::create_dir_all(ket_dir.join("search")).unwrap();
    fs::write(
        ket_dir.join("graph/orphan.kgraph"),
        b"KGR1truncated-interrupted-graph",
    )
    .unwrap();
    fs::write(ket_dir.join("search/index.v1.bin"), b"truncated-search").unwrap();
    fs::write(ket_dir.join("witness-index.bin"), b"KETWIDX\0truncated").unwrap();
    assert!(!ket_dir.join("checkpoints/genesis.json").exists());

    let mut recovered = KetWorkspaceServer::new_with_key_home(
        &crashed_root,
        None,
        McpProfile::Agent,
        Some(crashed_home),
    )
    .unwrap();
    assert_eq!(
        recovered.repo.graph.merkle_root_hex(),
        expected_merkle,
        "recovered workspace after interrupted genesis must match clean Merkle root"
    );
    assert!(recovered.repo.graph.is_file_backed());
    let fsck_report = fsck(&crashed_root, false, None).unwrap();
    assert!(
        fsck_report.starts_with("OK."),
        "fsck must pass after interrupted genesis recovery: {fsck_report}"
    );
    let search = recovered
        .call_tool("ket_search", &json!({ "query": "get_value_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(search["totalMatching"], json!(4));
    let ctx_read = recovered
        .call_tool(
            "ket_read",
            &json!({ "symbol": "web__calc::getCalc", "includeContext": true }),
        )
        .unwrap();
    assert!(!ctx_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn corrupt_derived_kgraph_search_and_witness_recover_on_reopen() {
    let _serial = WORKER_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_polyglot_fixture(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let expected_root = {
        let ws = KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Agent,
            Some(home.clone()),
        )
        .unwrap();
        ws.repo.graph.merkle_root_hex()
    };

    for kgraph in find_files_with_ext(&root.join(".ket/graph"), "kgraph") {
        let mut bytes = fs::read(&kgraph).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        fs::write(&kgraph, bytes).unwrap();
    }
    for seg in find_files_with_ext(&root.join(".ket/search"), "bin") {
        fs::write(&seg, b"corrupt-search-segment").unwrap();
    }
    fs::write(root.join(".ket/witness-index.bin"), b"corrupt-witness-index").unwrap();

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert!(reopened.repo.graph.is_file_backed());

    let search = reopened
        .call_tool("ket_search", &json!({ "query": "get_value_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(search["totalMatching"], json!(4));

    let ctx_read = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::get_value_0_0", "includeContext": true }),
        )
        .unwrap();
    assert!(!ctx_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .is_empty());

    let fsck_report = fsck(&root, false, None).unwrap();
    assert!(
        fsck_report.starts_with("OK."),
        "fsck must pass after recovering derived artifacts: {fsck_report}"
    );
}

#[test]
fn concurrent_chunk_store_batch_flush_preserves_visibility() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(ChunkStore::open(tmp.path()).unwrap().with_write_batch());
    let codecs = Arc::new(StorageCodecRegistry::default());
    let thread_count = 8usize;
    let items_per_thread = 12usize;
    let barrier = Arc::new(Barrier::new(thread_count));

    let mut handles = Vec::with_capacity(thread_count);
    for tid in 0..thread_count {
        let store = Arc::clone(&store);
        let codecs = Arc::clone(&codecs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut refs = Vec::with_capacity(items_per_thread);
            for i in 0..items_per_thread {
                let mut payload = vec![0u8; 70 * 1024];
                for (idx, b) in payload.iter_mut().enumerate() {
                    *b = ((idx.wrapping_mul(31) ^ tid.wrapping_mul(97) ^ i) & 0xff) as u8;
                }
                let path = format!("assets/t{tid}_{i}.bin");
                let blob = store
                    .ingest_bytes(
                        &payload,
                        "application/octet-stream",
                        Some(&path),
                        None,
                        &codecs,
                    )
                    .unwrap();
                let read_back = store.reconstruct_blob_with_registry(&blob, &codecs).unwrap();
                assert_eq!(read_back, payload, "immediate visibility failed for {path}");
                refs.push((blob, payload));
            }
            refs
        }));
    }

    let all_refs: Vec<_> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();

    store.flush_batch().unwrap();
    let ro = ChunkStore::open_readonly(tmp.path());
    for (blob, expected) in &all_refs {
        let actual = ro.reconstruct_blob_with_registry(blob, &codecs).unwrap();
        assert_eq!(&actual, expected);
    }
}
