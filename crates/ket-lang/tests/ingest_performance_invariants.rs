//! Deterministic correctness and fidelity invariants for full-repository ingestion
//! optimizations (#332): parallel discovery, staged worker IPC, bulk link application,
//! and fast-path contract/resource linkers.

use ket_core::{
    Assumption, Contract, Edge, EdgeKind, NodeKind, SemanticGraph, SemanticNode,
};
use ket_lang::{
    create_default_language_registry, create_default_resource_registry, link_env_contracts,
    link_graphql_contracts, link_openapi_contracts, link_sql_prisma_contracts,
    link_tauri_commands, project_files, try_asset_node_from_file, LanguageAdapter, ProjectIgnores,
    RustLanguageAdapter, StorageCodecRegistry, TypeScriptLanguageAdapter,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn sample_node(id: &str, module: &str, name: &str, kind: NodeKind, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind,
        name: name.to_string(),
        language: "ts".into(),
        file_path: Some(format!("src/{module}.ts").into()),
        directive: None,
        order_rank: Some(100),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}()"),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: body.to_string(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

#[test]
fn apply_link_batch_matches_sequential_mutations_and_merkle_root() {
    let base_nodes = vec![
        sample_node("fn_a", "mod_a", "alpha", NodeKind::Function, "export function alpha() {}"),
        sample_node("fn_b", "mod_b", "beta", NodeKind::Function, "export function beta() {}"),
        sample_node("fn_c", "mod_c", "gamma", NodeKind::Function, "export function gamma() {}"),
    ];

    let mut seq = SemanticGraph::new(base_nodes.clone());
    let mut batched = SemanticGraph::new(base_nodes);

    let mut res_v1 = sample_node("http_route_get_items", "__openapi__", "GET /items", NodeKind::HttpRoute, "v1");
    res_v1.language = "openapi".into();
    res_v1.file_path = None;
    let mut res_v2 = res_v1.clone();
    res_v2.contract.signature = "openapi:GET /items v2".to_string();
    res_v2.body = "v2".to_string();

    let mut res_gql = sample_node("gql_type_item", "__graphql__", "Item", NodeKind::GraphQlType, "type Item");
    res_gql.language = "graphql".into();
    res_gql.file_path = None;

    let added_nodes = vec![res_v1, res_v2, res_gql];
    let added_edges = vec![
        ("fn_a".to_string(), Edge { to: "http_route_get_items".into(), kind: EdgeKind::UsesResource }),
        ("fn_a".to_string(), Edge { to: "http_route_get_items".into(), kind: EdgeKind::UsesResource }),
        ("fn_a".to_string(), Edge { to: "gql_type_item".into(), kind: EdgeKind::UsesResource }),
        ("fn_b".to_string(), Edge { to: "http_route_get_items".into(), kind: EdgeKind::Implements }),
        ("missing_node".to_string(), Edge { to: "gql_type_item".into(), kind: EdgeKind::UsesResource }),
    ];
    let added_assumptions = vec![
        (
            "fn_a".to_string(),
            Assumption::Contract {
                node_id: "http_route_get_items".to_string(),
                expected_contract_hash: "h1".to_string(),
                expected_summary: "s1".to_string(),
            },
        ),
        (
            "fn_a".to_string(),
            Assumption::Contract {
                node_id: "http_route_get_items".to_string(),
                expected_contract_hash: "h2".to_string(),
                expected_summary: "s2".to_string(),
            },
        ),
        (
            "fn_a".to_string(),
            Assumption::Contract {
                node_id: "gql_type_item".to_string(),
                expected_contract_hash: "hg".to_string(),
                expected_summary: "sg".to_string(),
            },
        ),
    ];

    let mut seq_nodes = 0usize;
    let mut seq_edges = 0usize;
    for n in added_nodes.clone() {
        seq.upsert_node(n);
        seq_nodes += 1;
    }
    for (from, edge) in added_edges.clone() {
        if seq.add_edge(&from, edge) {
            seq_edges += 1;
        }
    }
    for (nid, a) in added_assumptions.clone() {
        seq.add_assumption(&nid, a);
    }

    let (batch_nodes, batch_edges) =
        batched.apply_link_batch(added_nodes, added_edges, added_assumptions);

    assert_eq!(batch_nodes, seq_nodes);
    assert_eq!(batch_edges, seq_edges);
    assert_eq!(batched.merkle_root_hex(), seq.merkle_root_hex());
    assert_eq!(batched, seq);
    assert_eq!(
        batched.incoming_referrers("http_route_get_items"),
        seq.incoming_referrers("http_route_get_items")
    );
    assert_eq!(
        batched.assumption_dependents("http_route_get_items"),
        seq.assumption_dependents("http_route_get_items")
    );
    assert_eq!(
        batched.nodes_with_assumptions(),
        seq.nodes_with_assumptions()
    );
    assert_eq!(
        batched.polyglot_resource_nodes().into_iter().map(|n| n.id.clone()).collect::<BTreeSet<_>>(),
        seq.polyglot_resource_nodes().into_iter().map(|n| n.id.clone()).collect::<BTreeSet<_>>()
    );
}

#[test]
fn parallel_project_files_preserves_ignores_symlinks_and_determinism() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(root.join(".gitignore"), "*.log\nignored_dir/\n!keep.log\n").unwrap();
    fs::create_dir_all(root.join("ignored_dir/sub")).unwrap();
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(root.join(".git/objects")).unwrap();
    fs::create_dir_all(root.join(".claude")).unwrap();
    fs::write(root.join("root.log"), "ignored").unwrap();
    fs::write(root.join("keep.log"), "kept").unwrap();
    fs::write(root.join("ignored_dir/sub/x.ts"), "export const x = 1;").unwrap();
    fs::write(root.join("node_modules/pkg/index.js"), "module.exports = 1;").unwrap();
    fs::write(root.join(".git/objects/abc"), "raw").unwrap();
    fs::write(root.join(".claude/settings.local.json"), "{}").unwrap();
    fs::write(root.join(".claude/team.json"), "{}").unwrap();

    for i in 0..16usize {
        let sub = root.join(format!("pkg_{i:02}/nested/leaf"));
        fs::create_dir_all(&sub).unwrap();
        if i % 3 == 0 {
            fs::write(
                root.join(format!("pkg_{i:02}/.ketignore")),
                "*.tmp\n!keep.tmp\n",
            )
            .unwrap();
        }
        fs::write(sub.join("mod.ts"), format!("export const v{i} = {i};\n")).unwrap();
        fs::write(sub.join("scratch.tmp"), "tmp").unwrap();
        fs::write(sub.join("keep.tmp"), "keep").unwrap();
        fs::write(sub.join("trace.log"), "ignored by root").unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(root.join("pkg_00/nested/leaf/mod.ts"), root.join("pkg_01/link.ts")).unwrap();
        symlink(root.join("pkg_00"), root.join("pkg_link")).unwrap();
    }

    let first = project_files(root).unwrap();
    let second = project_files(root).unwrap();
    assert_eq!(first, second);

    let mut oracle_ignores = ProjectIgnores::new(root);
    let mut stack = vec![root.to_path_buf()];
    let mut oracle_files = Vec::new();
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let rel = path.strip_prefix(root).unwrap();
            if oracle_ignores.ignored(rel, kind.is_dir()).unwrap() {
                continue;
            }
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                oracle_files.push(path);
            }
        }
    }
    oracle_files.sort();
    assert_eq!(first, oracle_files);
    assert!(!first.iter().any(|p| p.ends_with("settings.local.json")));
    assert!(first.iter().any(|p| p.ends_with(".claude/team.json")));
    assert!(first.iter().any(|p| p.ends_with("pkg_00/nested/leaf/keep.tmp")));
    assert!(!first.iter().any(|p| p.ends_with("pkg_00/nested/leaf/scratch.tmp")));
    assert!(first.iter().any(|p| p.ends_with("pkg_01/nested/leaf/scratch.tmp")));
}

#[test]
fn polyglot_contracts_and_resource_linkers_preserve_exact_identities_and_order() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("i18n")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();
    fs::create_dir_all(root.join("assets")).unwrap();

    fs::write(
        root.join("openapi.json"),
        r#"{
  "openapi": "3.0.0",
  "paths": {
    "/api/foo-bar": {
      "get": {
        "operationId": "getFooDashBar",
        "responses": { "200": { "description": "dash" } }
      }
    },
    "/api/foo_bar": {
      "get": {
        "operationId": "getFooUnderBar",
        "responses": { "200": { "description": "under" } }
      }
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        root.join("schema.graphql"),
        "type Query {\n  getOrder(id: ID!): Order\n}\ntype Order {\n  id: ID!\n}\ntype User {\n  id: ID!\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE orders (id INT PRIMARY KEY, total_cents INT NOT NULL);\n",
    )
    .unwrap();
    fs::write(root.join(".env.example"), "API_URL=https://example.test\n").unwrap();
    fs::write(
        root.join("i18n/en.json"),
        "{\"greeting\": \"Hello\", \"farewell\": \"Bye\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("i18n/ja.json"),
        "{\"greeting\": \"Konnichiwa\", \"farewell\": \"Sayonara\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("config/app.schema.json"),
        "{\"type\":\"object\",\"required\":[\"port\"],\"properties\":{\"port\":{\"type\":\"integer\"}}}\n",
    )
    .unwrap();
    fs::write(root.join("config/app.json"), "{\"port\": 8080}\n").unwrap();
    fs::write(root.join("config/unrelated.json"), "{\"noise\": [1, 2, 3]}\n").unwrap();
    fs::write(
        root.join("docs/guide.md"),
        "See [app](../config/app.json) and `src__client::fetchData` and `Order`.\n",
    )
    .unwrap();
    fs::write(root.join("assets/logo.bin"), [0u8, 1, 2, 3, 255, 254]).unwrap();

    fs::write(
        root.join("src/client.ts"),
        r#"export async function fetchData() {
  const url = process.env.API_URL;
  const a = await fetch("/api/foo-bar");
  const b = await fetch("/api/foo_bar");
  const q = "query { getOrder(id: \"1\") { id } }";
  const sql = "SELECT total_cents FROM orders";
  const userProfile = "UserProfile";
  return { url, a, b, q, sql, userProfile };
}
"#,
    )
    .unwrap();

    let reg = create_default_language_registry();
    let first = reg.ingest_polyglot_repo(root).unwrap();
    let second = reg.ingest_polyglot_repo(root).unwrap();

    assert_eq!(first.graph.merkle_root_hex(), second.graph.merkle_root_hex());
    assert_eq!(first.nodes_extracted, second.nodes_extracted);
    assert_eq!(first.edges_resolved, second.edges_resolved);
    assert_eq!(
        first.polyglot_resources_linked,
        second.polyglot_resources_linked
    );

    let client = first
        .graph
        .nodes
        .values()
        .find(|n| n.name == "fetchData")
        .expect("fetchData node");
    let linked_targets: BTreeSet<&str> = client.edges.iter().map(|e| e.to.as_str()).collect();
    assert!(linked_targets.contains("http_route_get_api_foo_bar"));
    assert!(linked_targets.contains("gql_op_query_getorder"));
    assert!(
        !linked_targets.contains("gql_type_user"),
        "User must not match identifier substring UserProfile"
    );
    assert!(linked_targets.contains("db_table_orders"));
    assert!(linked_targets.contains("db_col_orders_total_cents"));
    assert!(linked_targets.contains("env_var_API_URL"));

    let openapi = link_openapi_contracts(&first.graph);
    assert_eq!(openapi.added_nodes.len(), 2);
    let gql = link_graphql_contracts(&first.graph);
    assert!(gql.added_nodes.len() >= 3);
    let sql = link_sql_prisma_contracts(&first.graph);
    assert!(sql.added_nodes.len() >= 3);
    let env_res = link_env_contracts(&first.graph);
    assert_eq!(env_res.added_nodes.len(), 1);
    assert!(link_tauri_commands(&first.graph).added_nodes.is_empty());

    let res_reg = create_default_resource_registry();
    let contracts = res_reg.extract_contracts(&first.graph).unwrap();
    assert!(
        contracts.added_nodes.iter().any(|n| n.name == "locale_parity:i18n"),
        "expected locale parity schema contract"
    );
    assert!(
        contracts
            .added_nodes
            .iter()
            .any(|n| n.name == "json_schema:config/app.schema.json"),
        "expected sibling JSON schema contract"
    );
    assert!(
        contracts
            .added_edges
            .iter()
            .any(|(_, e)| e.kind == EdgeKind::UsesResource || e.kind == EdgeKind::References),
        "expected markdown links and symbol references"
    );

    let codecs = StorageCodecRegistry::default();
    let bin_node = try_asset_node_from_file(
        &root.join("assets/logo.bin"),
        "assets/logo.bin",
        None,
        None,
        &codecs,
    )
    .unwrap();
    assert!(bin_node.blob_ref.is_some());
    assert!(bin_node.body.is_empty());
    let text_node = try_asset_node_from_file(
        &root.join("config/app.json"),
        "config/app.json",
        None,
        None,
        &codecs,
    )
    .unwrap();
    assert!(text_node.blob_ref.is_none());
    assert_eq!(text_node.body, "{\"port\": 8080}\n");
}

#[test]
fn staged_multi_chunk_ts_and_rust_ingestion_is_deterministic_and_preserves_links() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("ts_mod")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("ts_mod/base.ts"),
        "export function sharedBase(x: number): number {\n  return x + 1;\n}\n",
    )
    .unwrap();
    let padding = " ".repeat(2048);
    for i in 0..270usize {
        fs::write(
            root.join(format!("ts_mod/m{i:03}.ts")),
            format!(
                "import {{ sharedBase }} from \"./base\";\nexport function fn{i:03}(v: number): number {{\n  {padding}return sharedBase(v) + {i};\n}}\n"
            ),
        )
        .unwrap();
    }

    fs::write(
        root.join("src/common.rs"),
        "pub fn shared_rs(v: usize) -> usize {\n    v + 1\n}\n",
    )
    .unwrap();
    for i in 0..270usize {
        fs::write(
            root.join(format!("src/r{i:03}.rs")),
            format!(
                "use crate::common::shared_rs;\npub fn rfn_{i:03}(v: usize) -> usize {{\n{padding}shared_rs(v) + {i}\n}}\n"
            ),
        )
        .unwrap();
    }

    let reg = create_default_language_registry();
    let first = reg.ingest_polyglot_repo(root).unwrap();
    let second = reg.ingest_polyglot_repo(root).unwrap();

    assert_eq!(first.files_ingested, 542);
    assert_eq!(first.graph.merkle_root_hex(), second.graph.merkle_root_hex());
    assert_eq!(first.nodes_extracted, second.nodes_extracted);
    assert_eq!(first.edges_resolved, second.edges_resolved);

    let ts_base_id = first
        .graph
        .nodes
        .values()
        .find(|n| n.name == "sharedBase")
        .map(|n| n.id.clone())
        .expect("sharedBase node");
    let ts_last = first
        .graph
        .nodes
        .values()
        .find(|n| n.name == "fn269")
        .expect("fn269 node");
    assert!(
        ts_last.edges.iter().any(|e| e.to == ts_base_id),
        "staged multi-chunk TS parse must resolve cross-chunk imports"
    );

    let rs_base_id = first
        .graph
        .nodes
        .values()
        .find(|n| n.name == "shared_rs")
        .map(|n| n.id.clone())
        .expect("shared_rs node");
    let rs_last = first
        .graph
        .nodes
        .values()
        .find(|n| n.name == "rfn_269")
        .expect("rfn_269 node");
    assert!(
        rs_last.edges.iter().any(|e| e.to == rs_base_id),
        "staged multi-chunk Rust parse must resolve cross-chunk crate imports"
    );

    let ts_files: Vec<_> = project_files(&root.join("ts_mod")).unwrap();
    let ts_adapter = TypeScriptLanguageAdapter;
    let via_nodes = ts_adapter.ingest_files_nodes(root, &ts_files).unwrap();
    let via_graph = ts_adapter.ingest_files(root, &ts_files).unwrap();
    assert_eq!(
        SemanticGraph::new(via_nodes.nodes).merkle_root_hex(),
        via_graph.graph.merkle_root_hex()
    );

    let rs_files: Vec<_> = project_files(&root.join("src")).unwrap();
    let rs_adapter = RustLanguageAdapter;
    let via_nodes = rs_adapter.ingest_files_nodes(root, &rs_files).unwrap();
    let via_graph = rs_adapter.ingest_files(root, &rs_files).unwrap();
    assert_eq!(
        SemanticGraph::new(via_nodes.nodes).merkle_root_hex(),
        via_graph.graph.merkle_root_hex()
    );

    let exported = tempfile::tempdir().unwrap();
    reg.export_polyglot_graph(&first.graph, exported.path())
        .unwrap();
    assert_eq!(
        fs::read_to_string(exported.path().join(Path::new("ts_mod/m269.ts"))).unwrap(),
        fs::read_to_string(root.join("ts_mod/m269.ts")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(exported.path().join(Path::new("src/r269.rs"))).unwrap(),
        fs::read_to_string(root.join("src/r269.rs")).unwrap()
    );
}
