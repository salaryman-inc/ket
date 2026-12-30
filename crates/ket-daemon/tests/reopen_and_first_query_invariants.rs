//! Deterministic correctness tests for accelerated workspace reopening and first-query paths (#331):
//! hardware SHA-2 parity, lazy secondary index COW snapshot isolation, fast canonical checkpoint
//! metadata validation & fail-closed corruption handling, fused `.kpack` and parallel legacy `.pack`
//! hydration, pipelined search index verification, concurrent witness index decoding, and ACL/history
//! preservation.

use ket_core::{
    Contract, Edge, EdgeKind, GraphOp, NodeKind, QueryKind, SemanticGraph, SemanticNode,
};
use ket_crypto::{
    fast_sha256, fast_sha384, fast_sha512, ActorKeyPair, CapabilityPolicy, FastSha256,
};
use ket_daemon::{init_ket_workspace_in, ContentObjectStore, KetWorkspaceServer, McpProfile};
use ket_lang::suites::WitnessIndex;
use serde_json::json;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn make_synthetic_node(idx: usize, module: &str, name: &str, calls: Option<&str>) -> SemanticNode {
    let edges = calls.map_or_default(|to| {
        vec![Edge {
            to: to.into(),
            kind: EdgeKind::Calls,
        }]
    });
    SemanticNode {
        id: format!("n_{module}_{idx:05}"),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "ts".into(),
        file_path: Some(format!("src/{module}.ts").into()),
        directive: None,
        order_rank: Some((idx as i64 + 1) * 10),
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(x: number): number"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: format!("export function {name}(x: number): number {{ return x + {idx}; }}"),
        edges,
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn create_packed_project(root: &Path, modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "export function fn_{m}_{f}(x: number): number {{\n  return x + {};\n}}",
                m * 100 + f
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.ts")), src).unwrap();
    }
    fs::write(
        root.join("src/secret_mod.ts"),
        "export function secretCompute(x: number): number { return x * 42; }\n",
    )
    .unwrap();
}

#[test]
fn fast_sha2_helpers_match_sha2_crate_bit_for_bit() {
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        b"ket-cnsa-2.0-reopen-benchmark-payload".to_vec(),
        (0..4096usize).map(|i| (i * 31 + 7) as u8).collect(),
        (0..(3 * 1024 * 1024 + 137)).map(|i| (i * 17 + 3) as u8).collect(),
    ];

    for data in &inputs {
        let expected_256: [u8; 32] = Sha256::digest(data).into();
        let expected_384: [u8; 48] = Sha384::digest(data).into();
        let expected_512: [u8; 64] = Sha512::digest(data).into();
        assert_eq!(fast_sha256(data), expected_256);
        assert_eq!(fast_sha384(data), expected_384);
        assert_eq!(fast_sha512(data), expected_512);

        let mut inc = FastSha256::new();
        for chunk in data.chunks(16384) {
            inc.update(chunk);
        }
        assert_eq!(inc.finalize(), expected_256);
    }
}

#[test]
fn lazy_secondary_indexes_preserve_cow_snapshots_and_mutations() {
    let mut nodes = Vec::with_capacity(4300);
    nodes.push(make_synthetic_node(0, "core", "root_target", None));
    for i in 1..4200usize {
        let module = if i <= 100 {
            "large_mod".to_string()
        } else {
            format!("mod_{:03}", i / 10)
        };
        let target = (i % 25 == 0).then_some("n_core_00000");
        nodes.push(make_synthetic_node(
            i,
            &module,
            &format!("sym_{i:04}"),
            target,
        ));
    }

    let base_graph = SemanticGraph::new(nodes);
    let snap_before_init = base_graph.clone();
    let mut mutated_uninit = base_graph;

    mutated_uninit
        .apply_op(&GraphOp::RenameSymbol {
            node_id: "n_core_00000".to_string(),
            new_name: "renamed_root".to_string(),
        })
        .unwrap();
    mutated_uninit
        .apply_op(&GraphOp::MoveNode {
            node_id: "n_mod_011_00110".to_string(),
            target_module: "moved_mod".to_string(),
            target_file_path: Some("src/moved_mod.ts".to_string()),
        })
        .unwrap();
    mutated_uninit.apply_link_batch(
        vec![make_synthetic_node(
            9999,
            "linked_mod",
            "linked_fn",
            Some("n_core_00000"),
        )],
        vec![(
            "n_mod_012_00120".to_string(),
            Edge {
                to: "n_core_00000".into(),
                kind: EdgeKind::Calls,
            },
        )],
        vec![],
    );

    assert_eq!(
        snap_before_init
            .find_by_module_and_name("core", "root_target")
            .unwrap()
            .id,
        "n_core_00000"
    );
    assert!(snap_before_init
        .find_by_module_and_name("core", "renamed_root")
        .is_none());
    assert_eq!(
        snap_before_init
            .find_by_module_and_name("large_mod", "sym_0050")
            .unwrap()
            .id,
        "n_large_mod_00050"
    );
    assert!(snap_before_init.get_nodes_by_module("moved_mod").is_empty());
    assert!(!snap_before_init
        .incoming_referrers("n_core_00000")
        .contains("n_linked_mod_09999"));

    assert_eq!(
        mutated_uninit
            .find_by_module_and_name("core", "renamed_root")
            .unwrap()
            .id,
        "n_core_00000"
    );
    assert!(mutated_uninit
        .find_by_module_and_name("core", "root_target")
        .is_none());
    assert_eq!(mutated_uninit.get_nodes_by_module("moved_mod").len(), 1);
    assert_eq!(
        mutated_uninit.query_node_ids(&QueryKind::ModuleNodes, "moved_mod"),
        vec!["n_mod_011_00110".to_string()]
    );
    let mutated_refs = mutated_uninit.incoming_referrers("n_core_00000");
    assert!(mutated_refs.contains("n_linked_mod_09999"));
    assert!(mutated_refs.contains("n_mod_012_00120"));

    let mut mutated_after_init = snap_before_init.clone();
    assert!(mutated_after_init.remove_node("n_mod_012_00125"));
    assert!(!mutated_after_init
        .incoming_referrers("n_core_00000")
        .contains("n_mod_012_00125"));
    assert!(snap_before_init
        .incoming_referrers("n_core_00000")
        .contains("n_mod_012_00125"));
}

#[test]
fn packed_reopen_meta_fast_path_acls_corruption_and_search_witness_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("ket-home");
    create_packed_project(&root, 120, 20);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let expected_root = ws.repo.graph.merkle_root_hex();
    let expected_count = ws.repo.graph.nodes.len();
    assert!(expected_count >= 2048);

    let reader = ActorKeyPair::generate("restricted-reader").unwrap();
    let restricted_policy = CapabilityPolicy {
        allowed_read_modules: vec!["src__mod_000".to_string()],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("restricted-reader", &reader.public_key_b64, restricted_policy);
    ws.persist_all().unwrap();

    let search_unrestricted = ws
        .call_tool("ket_search", &json!({ "query": "secretCompute", "limit": 5 }))
        .unwrap();
    assert_eq!(search_unrestricted["totalMatching"], json!(1));
    let search_restricted = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "secretCompute", "limit": 5, "actorId": "restricted-reader" }),
        )
        .unwrap();
    assert_eq!(search_restricted["totalMatching"], json!(0));
    assert_eq!(search_restricted["filtered"], json!(true));
    drop(ws);

    let genesis_json = root.join(".ket/checkpoints/genesis.json");
    assert!(
        fs::metadata(&genesis_json).unwrap().len() >= 64 * 1024,
        "genesis.json must exceed 64 KiB to exercise fast canonical base meta reader"
    );

    let mut reopened = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(reopened.repo.graph.nodes.len(), expected_count);

    let reopened_search = reopened
        .call_tool("ket_search", &json!({ "query": "fn_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(reopened_search["totalMatching"], json!(1));
    let reopened_restricted = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "secretCompute", "limit": 5, "actorId": "restricted-reader" }),
        )
        .unwrap();
    assert_eq!(reopened_restricted["totalMatching"], json!(0));
    assert_eq!(reopened_restricted["filtered"], json!(true));

    let read_noctx = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "src__mod_000::fn_0_0", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(read_noctx["ok"], json!(true));
    let read_ctx = reopened
        .call_tool("ket_read", &json!({ "symbol": "src__mod_000::fn_0_0" }))
        .unwrap();
    assert_eq!(read_ctx["ok"], json!(true));
    drop(reopened);

    let index_path = root.join(".ket/search/index.v1.bin");
    assert!(index_path.is_file());
    let mut tampered_index = fs::read(&index_path).unwrap();
    let idx_mid = tampered_index.len() / 2;
    tampered_index[idx_mid] ^= 0xff;
    fs::write(&index_path, &tampered_index).unwrap();

    let mut after_bad_index = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    let rebuilt_search = after_bad_index
        .call_tool("ket_search", &json!({ "query": "fn_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(rebuilt_search["totalMatching"], json!(1));
    drop(after_bad_index);

    let witness_path = root.join(".ket/witness-index.bin");
    assert!(witness_path.is_file());
    let valid_witness = WitnessIndex::decode_binary_file_with_hasher(&witness_path, fast_sha512);
    assert!(valid_witness.is_ok());
    let original_witness = fs::read(&witness_path).unwrap();
    let mut bad_witness_end = original_witness.clone();
    let last = bad_witness_end.len() - 1;
    bad_witness_end[last] ^= 0xff;
    fs::write(&witness_path, &bad_witness_end).unwrap();
    assert!(WitnessIndex::decode_binary_file_with_hasher(&witness_path, fast_sha512).is_err());
    fs::write(&witness_path, &original_witness).unwrap();

    let original_genesis_compact = fs::read(&genesis_json).unwrap();
    assert!(
        original_genesis_compact.starts_with(b"KETCP1\0\0"),
        "large base genesis.json should use compact KETCP1 format"
    );
    let mut truncated_compact = original_genesis_compact.clone();
    truncated_compact.truncate(truncated_compact.len() - 20);
    fs::write(&genesis_json, &truncated_compact).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .is_err(),
        "truncated compact KETCP1 genesis.json must fail closed"
    );

    fs::write(&genesis_json, &original_genesis_compact).unwrap();
    let store = ContentObjectStore::open(&root).unwrap();
    let full_cp = store.load_named_checkpoint("genesis").unwrap().unwrap();
    let legacy_genesis_json = ket_crypto::schema::encode(&full_cp).unwrap();
    assert!(
        legacy_genesis_json.len() >= 64 * 1024,
        "legacy JSON genesis.json must exceed 64 KiB to exercise fast canonical base meta reader"
    );
    fs::write(&genesis_json, legacy_genesis_json.as_bytes()).unwrap();
    let reopened_legacy_manifest = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    assert_eq!(reopened_legacy_manifest.repo.graph.merkle_root_hex(), expected_root);
    drop(reopened_legacy_manifest);

    let mut truncated_legacy = legacy_genesis_json.as_bytes().to_vec();
    truncated_legacy.truncate(truncated_legacy.len() - 20);
    fs::write(&genesis_json, &truncated_legacy).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .is_err(),
        "truncated large legacy genesis.json must fail closed"
    );

    let trailing_dup = legacy_genesis_json
        .strip_suffix('}')
        .unwrap()
        .to_string()
        + r#","schemaVersion":999}"#;
    fs::write(&genesis_json, trailing_dup.as_bytes()).unwrap();
    let dup_err =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap_err();
    assert!(
        dup_err.contains("schemaVersion") || dup_err.contains("duplicate"),
        "trailing duplicate schemaVersion must fail closed, got: {dup_err}"
    );
    fs::write(&genesis_json, &original_genesis_compact).unwrap();
}

#[test]
fn parallel_legacy_pack_hydration_and_corrupt_pack_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("legacy-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..8usize {
        let mut src = String::new();
        for f in 0..10usize {
            let _ = writeln!(
                src,
                "export function leg_{m}_{f}(n: number): number {{ return n + {}; }}",
                m * 10 + f
            );
        }
        fs::write(root.join(format!("src/leg_{m}.ts")), src).unwrap();
    }

    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    let expected_root = ws.repo.graph.merkle_root_hex();
    let expected_count = ws.repo.graph.nodes.len();
    drop(ws);

    let genesis_pack = root.join(".ket/checkpoints/genesis.pack");
    let raw_pack = fs::read_to_string(&genesis_pack).unwrap();
    assert!(
        raw_pack.contains(r#""nodes":["#),
        "small repo should write canonical full legacy .pack"
    );

    let mut reopened = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(reopened.repo.graph.nodes.len(), expected_count);
    let search_res = reopened
        .call_tool("ket_search", &json!({ "query": "leg_3_4", "limit": 5 }))
        .unwrap();
    assert_eq!(search_res["totalMatching"], json!(1));
    let read_res = reopened
        .call_tool("ket_read", &json!({ "symbol": "src__leg_3::leg_3_4" }))
        .unwrap();
    assert_eq!(read_res["ok"], json!(true));
    drop(reopened);

    let store = ContentObjectStore::open(&root).unwrap();
    fs::write(&genesis_pack, r#"{"schemaVersion":1,"merkleRootHex":"bad","nodes":[{corrupt]}"#)
        .unwrap();
    let ws_fallback = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    assert_eq!(ws_fallback.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(ws_fallback.repo.graph.nodes.len(), expected_count);
    drop(ws_fallback);
    drop(store);
}
