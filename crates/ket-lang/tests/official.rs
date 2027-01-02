use ket_lang::{
    create_default_language_registry, ExternalLanguagePluginPin, ExternalPluginAdapter,
    LanguageAdapter, LanguageBindRequest, SandboxPolicy,
};
use std::fmt::Write as _;
use std::path::PathBuf;

fn worker_binary(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let mut dir = exe.parent().unwrap();
    if dir.ends_with("deps") {
        dir = dir.parent().unwrap();
    }
    if dir.ends_with("out") && dir.ancestors().nth(3).is_some_and(|p| p.ends_with("build")) {
        dir = dir.ancestors().nth(4).unwrap();
    }
    dir.join(format!("ket-lang-{name}{}", std::env::consts::EXE_SUFFIX))
}

fn official_adapter_with_policy(
    id: &str,
    name: &str,
    extensions: &[&str],
    policy: SandboxPolicy,
) -> ExternalPluginAdapter {
    let path = worker_binary(name);
    let bytes = std::fs::read(&path).unwrap();
    ExternalPluginAdapter::new(
        ExternalLanguagePluginPin {
            id: id.into(),
            extensions: extensions.iter().map(|e| (*e).into()).collect(),
            entry_path: path.display().to_string(),
            expected_sha512: ket_lang::sha512_hex(&bytes),
        },
        policy,
    )
    .unwrap()
}
#[test]
fn warm_edits_with_five_hundred_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("batch");
    for (id, ext, src) in [
        ("ts", "ts", "export function fNUM(){return NUM;}"),
        ("rs", "rs", "pub fn fNUM()->usize{NUM}"),
        ("py", "py", "def fNUM():\n    return NUM"),
        (
            "svelte",
            "svelte",
            "<script lang=\"ts\">export function fNUM(){return NUM;}</script>",
        ),
    ] {
        std::fs::create_dir(&root).unwrap();
        for n in 0..500 {
            std::fs::write(
                root.join(format!("m{n}.{ext}")),
                src.replace("NUM", &n.to_string()),
            )
            .unwrap();
        }
        let reg = create_default_language_registry();
        let a = reg.get_adapter(id).unwrap();
        let graph = a.ingest(&root).unwrap().graph;
        let node = graph.nodes.values().find(|n| n.name == "f0").unwrap();
        let mut input = LanguageBindRequest {
            module: node.module.to_string(),
            target_node_id: Some(node.id.clone()),
            behavior_tags: vec![],
            code: String::new(),
        };
        let mut times = vec![];
        for n in 0..501 {
            input.code = node
                .body
                .replace('0', "NUM")
                .replace("fNUM", "f0")
                .replace("NUM", &(n + 1).to_string());
            let start = std::time::Instant::now();
            assert!(!a.bind_edit(&graph, &input).unwrap().ops.is_empty());
            if n > 0 {
                times.push(start.elapsed().as_micros());
            }
        }
        times.sort_unstable();
        println!("{id}: p50={}us p95={}us", times[250], times[475]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn javascript_extensions_and_changed_bind_context() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, ext) in ["ts", "tsx", "js", "jsx", "mjs", "cjs"].iter().enumerate() {
        std::fs::write(
            tmp.path().join(format!("f{name}.{ext}")),
            format!("export function fn{name}(){{return {name};}}"),
        )
        .unwrap();
    }
    let registry = create_default_language_registry();
    let a = registry.get_adapter("ts").unwrap();
    let mut graph = registry.ingest_polyglot_repo(tmp.path()).unwrap().graph;
    let output = a.project(&graph).unwrap();
    assert_eq!(output.len(), 6);
    for module in output {
        assert!(tmp.path().join(module.file_path.unwrap()).is_file());
    }
    let request = LanguageBindRequest {
        module: "f0".into(),
        target_node_id: None,
        behavior_tags: vec![],
        code: "export function sum(){return fn1();}".into(),
    };
    let mut target = graph.find_by_name("fn1")[0].clone();
    assert_eq!(
        a.bind_edit(&graph, &request).unwrap().bound_symbols[0].resolved_node_id,
        target.id
    );
    graph.remove_node(&target.id);
    assert!(a
        .bind_edit(&graph, &request)
        .unwrap()
        .bound_symbols
        .is_empty());
    target.id.push_str("_new");
    graph.upsert_node(target.clone());
    assert_eq!(
        a.bind_edit(&graph, &request).unwrap().bound_symbols[0].resolved_node_id,
        target.id
    );
}

#[test]
fn pooled_worker_bind_delta_does_not_leak_phantom_tombstones_and_syncs_real_tombstones() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();
    let adapter = official_adapter_with_policy("ts", "ts", &[".ts"], SandboxPolicy::default());
    let base_graph = adapter.ingest(tmp.path()).unwrap().graph;

    let add_g = LanguageBindRequest {
        module: "m".into(),
        target_node_id: None,
        behavior_tags: vec![],
        code: "export function g() { return 2; }".into(),
    };
    let expected_first = base_graph.allocate_deterministic_id("fn", "m", "g");

    let first_bind = adapter.bind_edit(&base_graph, &add_g).unwrap();
    let first_node = match &first_bind.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(first_node.id, expected_first);

    let mut other_workspace_graph = base_graph.clone();
    other_workspace_graph.upsert_node(first_node.clone());
    let edit_other = LanguageBindRequest {
        module: "m".into(),
        target_node_id: Some(first_node.id.clone()),
        behavior_tags: vec![],
        code: "export function g() { return 9; }".into(),
    };
    assert!(!adapter
        .bind_edit(&other_workspace_graph, &edit_other)
        .unwrap()
        .ops
        .is_empty());

    let second_bind = adapter.bind_edit(&base_graph, &add_g).unwrap();
    let second_id = match &second_bind.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(
        second_id, expected_first,
        "evicting another graph's node during worker mirror delta must not tombstone its ID"
    );

    let mut tombstoned_graph = other_workspace_graph;
    assert!(tombstoned_graph.remove_node(&first_node.id));
    let expected_after_delete = tombstoned_graph.allocate_deterministic_id("fn", "m", "g");
    assert_ne!(expected_after_delete, expected_first);

    let warm_after_delete = adapter.bind_edit(&tombstoned_graph, &add_g).unwrap();
    let warm_after_delete_id = match &warm_after_delete.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(warm_after_delete_id, expected_after_delete);

    assert!(adapter.retire_idle_worker());
    let cold_after_delete = adapter.bind_edit(&tombstoned_graph, &add_g).unwrap();
    let cold_after_delete_id = match &cold_after_delete.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(cold_after_delete_id, expected_after_delete);

    let back_to_clean = adapter.bind_edit(&base_graph, &add_g).unwrap();
    let back_to_clean_id = match &back_to_clean.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(
        back_to_clean_id, expected_first,
        "switching back to a graph without the tombstone must clear it in the worker"
    );
}

#[test]
fn package_larger_than_the_response_limit_preserves_every_file() {
    let tmp = tempfile::tempdir().unwrap();
    let padding = "x".repeat(40_000);
    for i in 0..60 {
        let code = format!("export function f{i}() {{ return '{padding}'; }}");
        std::fs::write(tmp.path().join(format!("m{i}.ts")), code).unwrap();
    }
    let registry = create_default_language_registry();
    let graph = registry
        .get_adapter("ts")
        .unwrap()
        .ingest(tmp.path())
        .unwrap()
        .graph;
    for i in 0..60 {
        assert!(graph.find_by_name(&format!("f{i}"))[0]
            .body
            .contains(&padding));
    }
}

#[test]
fn oversized_single_file_multi_node_result_pages_losslessly() {
    let policy = SandboxPolicy::default().with_max_output_bytes(64 * 1024);

    let ts_dir = tempfile::tempdir().unwrap();
    let pad = "a".repeat(3_500);
    let mut ts_src = String::new();
    for i in 0..40 {
        if i == 39 {
            let _ = writeln!(ts_src, "export function f39() {{ return f0() + '{pad}'; }}");
        } else {
            let _ = writeln!(ts_src, "export function f{i}() {{ return '{pad}'; }}");
        }
    }
    std::fs::write(ts_dir.path().join("big.ts"), &ts_src).unwrap();
    let ts_adapter = official_adapter_with_policy("ts", "ts", &[".ts"], policy.clone());
    let g1 = ts_adapter.ingest(ts_dir.path()).unwrap().graph;
    let g2 = ts_adapter.ingest(ts_dir.path()).unwrap().graph;
    assert_eq!(g1, g2, "single-file multi-page TS ingest must be deterministic");
    assert_eq!(g1.nodes.len(), 40);
    let f0_id = g1.find_by_name("f0")[0].id.clone();
    let f39 = g1.find_by_name("f39")[0];
    assert!(f39.edges.iter().any(|e| e.to == f0_id));

    let rs_dir = tempfile::tempdir().unwrap();
    let mut rs_src = String::new();
    for i in 0..40 {
        if i == 39 {
            let _ = writeln!(
                rs_src,
                "pub fn f39() -> &'static str {{ let _ = f0(); \"{pad}\" }}"
            );
        } else {
            let _ = writeln!(rs_src, "pub fn f{i}() -> &'static str {{ \"{pad}\" }}");
        }
    }
    std::fs::write(rs_dir.path().join("big.rs"), &rs_src).unwrap();
    let rs_adapter = official_adapter_with_policy("rs", "rust", &[".rs"], policy);
    let rg1 = rs_adapter.ingest(rs_dir.path()).unwrap().graph;
    let rg2 = rs_adapter.ingest(rs_dir.path()).unwrap().graph;
    assert_eq!(rg1, rg2, "single-file multi-page Rust ingest must be deterministic");
    assert_eq!(rg1.nodes.len(), 40);
    let rf0_id = rg1.find_by_name("f0")[0].id.clone();
    assert!(rg1.find_by_name("f39")[0]
        .edges
        .iter()
        .any(|e| e.to == rf0_id));
}

#[test]
fn oversized_single_declaration_streams_within_output_limit() {
    let policy = SandboxPolicy::default().with_max_output_bytes(64 * 1024);
    let huge = "z".repeat(180_000);

    let ts_dir = tempfile::tempdir().unwrap();
    let ts_src = format!("export function hugeTs() {{ return '{huge}'; }}\n");
    std::fs::write(ts_dir.path().join("huge.ts"), &ts_src).unwrap();
    let ts_adapter = official_adapter_with_policy("ts", "ts", &[".ts"], policy.clone());
    let ts_graph = ts_adapter.ingest(ts_dir.path()).unwrap().graph;
    assert_eq!(ts_graph.nodes.len(), 1);
    let node = ts_graph.find_by_name("hugeTs")[0];
    assert!(node.body.contains(&huge));

    let rs_dir = tempfile::tempdir().unwrap();
    let rs_src = format!("pub fn huge_rs() -> &'static str {{ \"{huge}\" }}\n");
    std::fs::write(rs_dir.path().join("huge.rs"), &rs_src).unwrap();
    let rs_adapter = official_adapter_with_policy("rs", "rust", &[".rs"], policy);
    let rust_graph = rs_adapter.ingest(rs_dir.path()).unwrap().graph;
    assert_eq!(rust_graph.nodes.len(), 1);
    let rnode = rust_graph.find_by_name("huge_rs")[0];
    assert!(rnode.body.contains(&huge));
}

#[test]
fn staged_multi_chunk_import_preserves_cross_file_resolution_and_determinism() {
    let ts_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        ts_dir.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
    )
    .unwrap();
    let src_dir = ts_dir.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();
    std::fs::write(
        src_dir.join("m000.ts"),
        "import { fn269 } from '@/m269';\nexport function fn000() { return fn269(); }\n",
    )
    .unwrap();
    for i in 1..269 {
        std::fs::write(
            src_dir.join(format!("m{i:03}.ts")),
            format!("export function fn{i:03}() {{ return {i}; }}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        src_dir.join("m269.ts"),
        "import { fn000 } from './m000';\nexport function fn269() { return fn000(); }\n",
    )
    .unwrap();

    let registry = create_default_language_registry();
    let ts = registry.get_adapter("ts").unwrap();
    let out1 = ts.ingest(&src_dir).unwrap();
    let out2 = ts.ingest(&src_dir).unwrap();
    assert_eq!(out1.files_ingested, 270);
    assert_eq!(out1.graph, out2.graph);
    let id0 = out1.graph.find_by_name("fn000")[0].id.clone();
    let id269 = out1.graph.find_by_name("fn269")[0].id.clone();
    assert!(
        out1.graph.get_node(&id0).unwrap().edges.iter().any(|e| e.to == id269),
        "chunk 0 must resolve tsconfig alias import from final chunk"
    );
    assert!(
        out1.graph.get_node(&id269).unwrap().edges.iter().any(|e| e.to == id0),
        "final chunk must resolve relative import from chunk 0"
    );

    let rs_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(rs_dir.path().join("src")).unwrap();
    std::fs::write(
        rs_dir.path().join("src/m000.rs"),
        "use crate::m269::fn269;\npub fn fn000() -> usize { fn269() }\n",
    )
    .unwrap();
    for i in 1..269 {
        std::fs::write(
            rs_dir.path().join(format!("src/m{i:03}.rs")),
            format!("pub fn fn{i:03}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        rs_dir.path().join("src/m269.rs"),
        "use crate::m000::fn000;\npub fn fn269() -> usize { fn000() }\n",
    )
    .unwrap();
    std::fs::write(
        rs_dir.path().join("src/dup-mod.rs"),
        "pub fn main() -> usize { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        rs_dir.path().join("src/dup_mod.rs"),
        "pub fn main() -> usize { 2 }\n",
    )
    .unwrap();
    let rs = registry.get_adapter("rs").unwrap();
    let rout1 = rs.ingest(rs_dir.path()).unwrap();
    let rout2 = rs.ingest(rs_dir.path()).unwrap();
    assert_eq!(rout1.files_ingested, 272);
    assert_eq!(rout1.graph, rout2.graph);
    let rid0 = rout1.graph.find_by_name("fn000")[0].id.clone();
    let rid269 = rout1.graph.find_by_name("fn269")[0].id.clone();
    assert!(rout1.graph.get_node(&rid0).unwrap().edges.iter().any(|e| e.to == rid269));
    assert!(rout1.graph.get_node(&rid269).unwrap().edges.iter().any(|e| e.to == rid0));
    let dup_mains = rout1.graph.find_by_name("main");
    assert_eq!(dup_mains.len(), 2, "colliding Rust module filenames must both be preserved");

    let py_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(py_dir.path().join("pkg")).unwrap();
    std::fs::write(
        py_dir.path().join("pkg/__init__.py"),
        "from .z_last import helper\n",
    )
    .unwrap();
    std::fs::write(
        py_dir.path().join("a_first.py"),
        "from pkg import helper\n\ndef entry():\n    return helper()\n",
    )
    .unwrap();
    for i in 0..260 {
        std::fs::write(
            py_dir.path().join(format!("m{i:03}.py")),
            format!("def f{i:03}():\n    return {i}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        py_dir.path().join("pkg/z_last.py"),
        "def helper():\n    return 42\n",
    )
    .unwrap();
    let py = registry.get_adapter("py").unwrap();
    let pout1 = py.ingest(py_dir.path()).unwrap();
    let pout2 = py.ingest(py_dir.path()).unwrap();
    assert_eq!(pout1.files_ingested, 263);
    assert_eq!(pout1.graph, pout2.graph);
    let helper_id = pout1.graph.find_by_name("helper")[0].id.clone();
    let entry = pout1.graph.find_by_name("entry")[0];
    assert!(
        entry.edges.iter().any(|e| e.to == helper_id),
        "Python staged import must resolve __init__.py re-exports across chunks"
    );
}

#[test]
fn deeply_nested_rust_files_do_not_crash_parallel_worker() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..17 {
        std::fs::write(
            dir.path().join(format!("ok_{i:02}.rs")),
            format!("pub fn ok_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let nested_type = format!(
        "struct Z;\nstruct S<T>(T);\ntype Nested = {}Z{};\n",
        "S<".repeat(1_000),
        ">".repeat(1_000),
    );
    std::fs::write(dir.path().join("nested_generics.rs"), nested_type).unwrap();

    let nested_expr = format!(
        "pub fn deep_expr() -> i32 {{ {}1{} }}\n",
        "(".repeat(2_000),
        ")".repeat(2_000),
    );
    std::fs::write(dir.path().join("nested_expr.rs"), nested_expr).unwrap();

    let extreme = format!(
        "pub fn extreme_expr() -> i32 {{ {}1{} }}\n",
        "(".repeat(5_500),
        ")".repeat(5_500),
    );
    std::fs::write(dir.path().join("extreme_nesting.rs"), extreme).unwrap();

    let registry = create_default_language_registry();
    let rs = registry.get_adapter("rs").unwrap();
    let out = rs.ingest(dir.path()).unwrap();
    assert_eq!(out.files_ingested, 20);
    assert!(!out.graph.find_by_name("Nested").is_empty());
    assert!(!out.graph.find_by_name("deep_expr").is_empty());
    assert!(!out.graph.find_by_name("extreme_expr").is_empty());
}

#[test]
fn sandboxed_rust_large_batch_stays_within_tight_memory_limit() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();

    std::fs::write(
        src_dir.join("m000.rs"),
        "use crate::m599::fn_m599_0;\npub fn entry_first() -> usize { fn_m599_0(1) }\n",
    )
    .unwrap();

    let pad = "x".repeat(320);
    let mut total_bytes = 0usize;
    for i in 1..599 {
        let mut content = String::new();
        let fn_count = if i % 20 == 0 { 160 } else { 12 };
        for j in 0..fn_count {
            let _ = writeln!(
                content,
                "pub fn fn_m{i:03}_{j}(x: usize, y: usize) -> usize {{\n    let _tag = \"{pad}\";\n    let a = x.wrapping_add({i});\n    let b = y.wrapping_mul({j} + 1);\n    a.rotate_left(({j} % 17) as u32) ^ b\n}}"
            );
        }
        total_bytes += content.len();
        std::fs::write(src_dir.join(format!("m{i:03}.rs")), content).unwrap();
    }
    assert!(
        total_bytes > 4 * 1024 * 1024,
        "synthetic batch should exceed 4 MiB staged chunk cap ({total_bytes} bytes)"
    );

    std::fs::write(
        src_dir.join("m599.rs"),
        "use crate::m000::entry_first;\npub fn fn_m599_0(x: usize) -> usize { x + entry_first() }\n",
    )
    .unwrap();

    let policy = SandboxPolicy::default().with_max_memory_bytes(384 * 1024 * 1024);
    let rs = official_adapter_with_policy("rs", "rust", &[".rs"], policy);
    let out1 = rs.ingest(dir.path()).unwrap();
    let out2 = rs.ingest(dir.path()).unwrap();

    assert_eq!(out1.files_ingested, 600);
    assert_eq!(out1.graph, out2.graph);
    let first_id = out1.graph.find_by_name("entry_first")[0].id.clone();
    let last_id = out1.graph.find_by_name("fn_m599_0")[0].id.clone();
    assert!(
        out1.graph
            .get_node(&first_id)
            .unwrap()
            .edges
            .iter()
            .any(|e| e.to == last_id),
        "cross-chunk Rust reference from first file to final file must resolve"
    );
    assert!(
        out1.graph
            .get_node(&last_id)
            .unwrap()
            .edges
            .iter()
            .any(|e| e.to == first_id),
        "cross-chunk Rust reference from final file to first file must resolve"
    );
}

#[test]
fn oversized_rust_projection_over_two_mib_streams_losslessly() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();

    let payload = "rust_intrinsic_payload_\"quoted\"_日本語_".repeat(48);
    let mut source = String::with_capacity(2_700_000);
    for i in 0..1_350 {
        let _ = writeln!(
            source,
            "pub fn intrinsic_{i:04}() -> &'static str {{ \"{payload}\" }}"
        );
    }
    let _ = writeln!(
        source,
        "pub fn intrinsic_entry() -> &'static str {{ intrinsic_0000() }}"
    );
    assert!(
        source.len() > ket_lang::DEFAULT_MAX_OUTPUT_BYTES + 256 * 1024,
        "fixture must exceed 2 MiB default plugin response limit ({} bytes)",
        source.len()
    );
    std::fs::write(src_dir.join("large_generated.rs"), &source).unwrap();

    let rs = official_adapter_with_policy("rs", "rust", &[".rs"], SandboxPolicy::default());
    let graph = rs.ingest(dir.path()).unwrap().graph;

    let projected_first = rs.project(&graph).unwrap();
    let projected_second = rs.project(&graph).unwrap();
    assert_eq!(
        projected_first, projected_second,
        "streamed >2 MiB Rust projection must be deterministic"
    );
    assert_eq!(projected_first.len(), 1);
    assert_eq!(
        projected_first[0].file_path.as_deref(),
        Some("src/large_generated.rs")
    );
    assert!(
        projected_first[0].code.len() > ket_lang::DEFAULT_MAX_OUTPUT_BYTES,
        "projected Rust source must remain >2 MiB"
    );
    assert_eq!(projected_first[0].code, source);
}

#[test]
fn oversized_projection_paginates_and_chunks_within_tight_output_limit() {
    let policy = SandboxPolicy::default().with_max_output_bytes(16 * 1024);

    let rs_dir = tempfile::tempdir().unwrap();
    let mut large_rust_source = String::new();
    let pad = "r".repeat(2_000);
    for i in 0..30 {
        let _ = writeln!(
            large_rust_source,
            "pub fn big_{i:02}() -> &'static str {{ \"{pad}\" }}"
        );
    }
    std::fs::write(rs_dir.path().join("big.rs"), &large_rust_source).unwrap();
    for i in 0..6 {
        let small = format!("pub fn small_{i}() -> &'static str {{ \"{}\" }}\n", "s".repeat(5_000));
        std::fs::write(rs_dir.path().join(format!("small_{i}.rs")), small).unwrap();
    }
    let rs = official_adapter_with_policy("rs", "rust", &[".rs"], policy.clone());
    let rs_graph = rs.ingest(rs_dir.path()).unwrap().graph;
    let rs_proj = rs.project(&rs_graph).unwrap();
    assert_eq!(rs_proj.len(), 7);
    let projected_big = rs_proj
        .iter()
        .find(|m| m.file_path.as_deref() == Some("big.rs"))
        .unwrap();
    assert_eq!(projected_big.code, large_rust_source);

    let ts_dir = tempfile::tempdir().unwrap();
    let mut large_ts_source = String::new();
    let ts_pad = "t".repeat(2_000);
    for i in 0..25 {
        let _ = writeln!(
            large_ts_source,
            "export function bigTs{i:02}() {{ return '{ts_pad}'; }}"
        );
    }
    std::fs::write(ts_dir.path().join("big.ts"), &large_ts_source).unwrap();
    let ts = official_adapter_with_policy("ts", "ts", &[".ts"], policy);
    let ts_graph = ts.ingest(ts_dir.path()).unwrap().graph;
    let ts_proj = ts.project(&ts_graph).unwrap();
    assert_eq!(ts_proj.len(), 1);
    assert_eq!(ts_proj[0].code, large_ts_source);
}

fn assert_bind_eq(
    large: &ket_lang::LanguageBindResult,
    small: &ket_lang::LanguageBindResult,
    ctx: &str,
) {
    assert_eq!(large.ops, small.ops, "{ctx}: ops mismatch");
    assert_eq!(large.assumes, small.assumes, "{ctx}: assumes mismatch");
    assert_eq!(
        serde_json::to_value(&large.bound_symbols).unwrap(),
        serde_json::to_value(&small.bound_symbols).unwrap(),
        "{ctx}: bound_symbols mismatch"
    );
}

#[test]
fn minimal_bind_subgraph_avoids_renamed_id_collisions_and_matches_full_bind() {
    struct LangCase {
        id: &'static str,
        worker: &'static str,
        ext: &'static str,
        file_name: &'static str,
        base_src: &'static str,
        filler_tpl: &'static str,
        create_g_1: &'static str,
        rename_g_to_h: &'static str,
        create_g_2: &'static str,
        rename_g_to_h2: &'static str,
        create_g_3: &'static str,
    }

    let cases = [
        LangCase {
            id: "ts",
            worker: "ts",
            ext: ".ts",
            file_name: "000m.ts",
            base_src: "export function f() { return 0; }\n",
            filler_tpl: "export function fillerNUM() { return NUM; }\n",
            create_g_1: "export function g() { return f() + 1; }",
            rename_g_to_h: "export function h() { return f() + 1; }",
            create_g_2: "export function g() { return g() + 2; }",
            rename_g_to_h2: "export function h2() { return h2() + 2; }",
            create_g_3: "export function g() { return f() + 3; }",
        },
        LangCase {
            id: "py",
            worker: "python",
            ext: ".py",
            file_name: "000m.py",
            base_src: "def f():\n    return 0\n",
            filler_tpl: "def fillerNUM():\n    return NUM\n",
            create_g_1: "def g():\n    return f() + 1",
            rename_g_to_h: "def h():\n    return f() + 1",
            create_g_2: "def g():\n    return g() + 2",
            rename_g_to_h2: "def h2():\n    return h2() + 2",
            create_g_3: "def g():\n    return f() + 3",
        },
        LangCase {
            id: "rs",
            worker: "rust",
            ext: ".rs",
            file_name: "000m.rs",
            base_src: "pub fn f() -> usize { 0 }\n",
            filler_tpl: "pub fn fillerNUM() -> usize { NUM }\n",
            create_g_1: "pub fn g() -> usize { f() + 1 }",
            rename_g_to_h: "pub fn h() -> usize { f() + 1 }",
            create_g_2: "pub fn g() -> usize { g() + 2 }",
            rename_g_to_h2: "pub fn h2() -> usize { h2() + 2 }",
            create_g_3: "pub fn g() -> usize { f() + 3 }",
        },
        LangCase {
            id: "svelte",
            worker: "svelte",
            ext: ".svelte",
            file_name: "000m.svelte",
            base_src: "<script lang=\"ts\">export const anchor = 0; export function f() { return 0; }</script>\n",
            filler_tpl: "<script lang=\"ts\">export function fillerNUM() { return NUM; }</script>\n",
            create_g_1: "<script lang=\"ts\">export function g() { return f() + 1; }</script>",
            rename_g_to_h: "<script lang=\"ts\">export function h() { return f() + 1; }</script>",
            create_g_2: "<script lang=\"ts\">export function g() { return g() + 2; }</script>",
            rename_g_to_h2: "<script lang=\"ts\">export function h2() { return h2() + 2; }</script>",
            create_g_3: "<script lang=\"ts\">export function g() { return f() + 3; }</script>",
        },
    ];

    let apply_all = |graph: &mut ket_core::SemanticGraph, ops: &[ket_core::GraphOp]| {
        for op in ops {
            graph.apply_op(op).unwrap();
        }
    };

    for case in cases {
        let small_dir = tempfile::tempdir().unwrap();
        std::fs::write(small_dir.path().join(case.file_name), case.base_src).unwrap();

        let large_dir = tempfile::tempdir().unwrap();
        std::fs::write(large_dir.path().join(case.file_name), case.base_src).unwrap();
        for i in 0..270 {
            let filler_name = format!("z_{i:03}{}", case.ext);
            std::fs::write(
                large_dir.path().join(filler_name),
                case.filler_tpl.replace("NUM", &i.to_string()),
            )
            .unwrap();
        }

        let small_adapter =
            official_adapter_with_policy(case.id, case.worker, &[case.ext], SandboxPolicy::default());
        let large_adapter =
            official_adapter_with_policy(case.id, case.worker, &[case.ext], SandboxPolicy::default());

        let mut small_graph = small_adapter.ingest(small_dir.path()).unwrap().graph;
        let mut large_graph = large_adapter.ingest(large_dir.path()).unwrap().graph;
        assert!(small_graph.nodes.len() <= 256);
        assert!(large_graph.nodes.len() > 256);

        let module = small_graph.find_by_name("f")[0].module.to_string();

        let create_req_1 = LanguageBindRequest {
            module: module.clone(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: case.create_g_1.into(),
        };
        let small_created_1 = small_adapter.bind_edit(&small_graph, &create_req_1).unwrap();
        let large_created_1 = large_adapter.bind_edit(&large_graph, &create_req_1).unwrap();
        assert_bind_eq(
            &large_created_1,
            &small_created_1,
            &format!("{}: create g", case.id),
        );
        let id_g0 = match &large_created_1.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        apply_all(&mut small_graph, &small_created_1.ops);
        apply_all(&mut large_graph, &large_created_1.ops);

        let rename_req_1 = LanguageBindRequest {
            module: module.clone(),
            target_node_id: Some(id_g0.clone()),
            behavior_tags: Vec::new(),
            code: case.rename_g_to_h.into(),
        };
        let small_renamed_1 = small_adapter.bind_edit(&small_graph, &rename_req_1).unwrap();
        let large_renamed_1 = large_adapter.bind_edit(&large_graph, &rename_req_1).unwrap();
        assert_bind_eq(
            &large_renamed_1,
            &small_renamed_1,
            &format!("{}: rename g->h", case.id),
        );
        apply_all(&mut small_graph, &small_renamed_1.ops);
        apply_all(&mut large_graph, &large_renamed_1.ops);
        assert_eq!(large_graph.get_node(&id_g0).unwrap().name, "h");
        assert_ne!(
            large_graph.get_nodes_by_module(&module)[0].id,
            id_g0,
            "{}: renamed node must not be accidentally selected as the first module sibling",
            case.id
        );

        small_adapter.retire_idle_worker();
        large_adapter.retire_idle_worker();

        let create_req_2 = LanguageBindRequest {
            module: module.clone(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: case.create_g_2.into(),
        };
        let small_created_2 = small_adapter.bind_edit(&small_graph, &create_req_2).unwrap();
        let large_created_2 = large_adapter.bind_edit(&large_graph, &create_req_2).unwrap();
        assert_bind_eq(
            &large_created_2,
            &small_created_2,
            &format!("{}: recreate g on cold worker", case.id),
        );
        let id_g1 = match &large_created_2.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        assert_ne!(id_g1, id_g0, "{}: recreated g must get distinct ID", case.id);
        apply_all(&mut small_graph, &small_created_2.ops);
        apply_all(&mut large_graph, &large_created_2.ops);
        assert_eq!(large_graph.get_node(&id_g0).unwrap().name, "h");
        assert_ne!(
            large_graph.get_nodes_by_module(&module)[0].id,
            id_g0,
            "{}: renamed node must not be accidentally selected as the first module sibling",
            case.id
        );
        assert_eq!(large_graph.get_node(&id_g1).unwrap().name, "g");

        let rename_req_2 = LanguageBindRequest {
            module: module.clone(),
            target_node_id: Some(id_g1.clone()),
            behavior_tags: Vec::new(),
            code: case.rename_g_to_h2.into(),
        };
        let small_renamed_2 = small_adapter.bind_edit(&small_graph, &rename_req_2).unwrap();
        let large_renamed_2 = large_adapter.bind_edit(&large_graph, &rename_req_2).unwrap();
        assert_bind_eq(
            &large_renamed_2,
            &small_renamed_2,
            &format!("{}: second rename", case.id),
        );
        apply_all(&mut small_graph, &small_renamed_2.ops);
        apply_all(&mut large_graph, &large_renamed_2.ops);

        small_adapter.retire_idle_worker();
        large_adapter.retire_idle_worker();

        let create_req_3 = LanguageBindRequest {
            module,
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: case.create_g_3.into(),
        };
        let small_created_3 = small_adapter.bind_edit(&small_graph, &create_req_3).unwrap();
        let large_created_3 = large_adapter.bind_edit(&large_graph, &create_req_3).unwrap();
        assert_bind_eq(
            &large_created_3,
            &small_created_3,
            &format!("{}: third create g across two renamed occupants", case.id),
        );
        let id_g2 = match &large_created_3.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        assert_ne!(id_g2, id_g0);
        assert_ne!(id_g2, id_g1);
        apply_all(&mut large_graph, &large_created_3.ops);
        assert_eq!(large_graph.get_node(&id_g0).unwrap().name, "h");
        assert_eq!(large_graph.get_node(&id_g1).unwrap().name, "h2");
        assert_eq!(large_graph.get_node(&id_g2).unwrap().name, "g");
    }
}

#[test]
fn minimal_bind_safety_net_handles_synthesized_rust_impl_collision_over_256_nodes() {
    let small_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        small_dir.path().join("000m.rs"),
        "pub fn f() -> usize { 0 }\npub struct Foo;\n",
    )
    .unwrap();

    let large_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        large_dir.path().join("000m.rs"),
        "pub fn f() -> usize { 0 }\npub struct Foo;\n",
    )
    .unwrap();
    for i in 0..270 {
        std::fs::write(
            large_dir.path().join(format!("z_{i:03}.rs")),
            format!("pub fn filler_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let small_adapter =
        official_adapter_with_policy("rs", "rust", &[".rs"], SandboxPolicy::default());
    let large_adapter =
        official_adapter_with_policy("rs", "rust", &[".rs"], SandboxPolicy::default());
    let mut small_graph = small_adapter.ingest(small_dir.path()).unwrap().graph;
    let mut large_graph = large_adapter.ingest(large_dir.path()).unwrap().graph;
    assert!(small_graph.nodes.len() <= 256);
    assert!(large_graph.nodes.len() > 256);

    let module = small_graph.find_by_name("Foo")[0].module.to_string();
    let create_impl = LanguageBindRequest {
        module: module.clone(),
        target_node_id: None,
        behavior_tags: Vec::new(),
        code: "impl Foo { pub fn a(&self) -> usize { 1 } }".into(),
    };
    let small_c1 = small_adapter.bind_edit(&small_graph, &create_impl).unwrap();
    let large_c1 = large_adapter.bind_edit(&large_graph, &create_impl).unwrap();
    assert_bind_eq(&large_c1, &small_c1, "rs impl create 1");
    let id_impl0 = match &large_c1.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    for op in &small_c1.ops {
        small_graph.apply_op(op).unwrap();
    }
    for op in &large_c1.ops {
        large_graph.apply_op(op).unwrap();
    }

    let rename_op = ket_core::GraphOp::RenameSymbol {
        node_id: id_impl0.clone(),
        new_name: "impl_old_foo".into(),
    };
    small_graph.apply_op(&rename_op).unwrap();
    large_graph.apply_op(&rename_op).unwrap();
    assert_ne!(
        large_graph.get_nodes_by_module(&module)[0].id,
        id_impl0,
        "renamed impl node must not be accidentally selected as the first module sibling"
    );

    small_adapter.retire_idle_worker();
    large_adapter.retire_idle_worker();

    let create_impl_2 = LanguageBindRequest {
        module,
        target_node_id: None,
        behavior_tags: Vec::new(),
        code: "impl Foo { pub fn b(&self) -> usize { 2 } }".into(),
    };
    let small_c2 = small_adapter.bind_edit(&small_graph, &create_impl_2).unwrap();
    let large_c2 = large_adapter.bind_edit(&large_graph, &create_impl_2).unwrap();
    assert_bind_eq(&large_c2, &small_c2, "rs impl create 2");
    let id_impl1 = match &large_c2.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_ne!(id_impl1, id_impl0);
    for op in &large_c2.ops {
        large_graph.apply_op(op).unwrap();
    }
    assert_eq!(large_graph.get_node(&id_impl0).unwrap().name, "impl_old_foo");
    assert_eq!(large_graph.get_node(&id_impl1).unwrap().name, "impl_Foo");
}

#[test]
fn parallel_native_worker_launches_avoid_etxtbsy() {
    let workers: Vec<(&str, &str, &[&str], &str, &str)> = vec![
        (
            "ts",
            "ts",
            &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"],
            "price.ts",
            "export function price(): number { return 42; }\n",
        ),
        (
            "blood",
            "blood",
            &[".blood"],
            "answer.blood",
            "namespace demo\nfn answer() -> u64 { 42 }\n",
        ),
        ("py", "python", &[".py"], "cost.py", "def cost():\n    return 3\n"),
        ("rs", "rust", &[".rs"], "lib.rs", "pub fn tax() -> i32 { 2 }\n"),
        (
            "svelte",
            "svelte",
            &[".svelte"],
            "Page.svelte",
            "<script lang=\"ts\">\nexport function count(): number { return 1; }\n</script>\n<p>{count()}</p>\n",
        ),
    ];
    let fixture = tempfile::tempdir().unwrap();
    for &(_, _, _, file, code) in &workers {
        std::fs::write(fixture.path().join(file), code).unwrap();
    }
    let stop_spawner = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawner_flag = std::sync::Arc::clone(&stop_spawner);
    let external_spawner = std::thread::spawn(move || {
        while !spawner_flag.load(std::sync::atomic::Ordering::Relaxed) {
            #[cfg(unix)]
            let _ = std::process::Command::new("/bin/true").status();
            #[cfg(windows)]
            let _ = std::process::Command::new("cmd")
                .args(["/C", "exit 0"])
                .status();
        }
    });

    let rounds = 6usize;
    let replicas = 2usize;
    let total_threads = workers.len() * replicas;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(total_threads));
    let root = fixture.path();
    let errors: Vec<String> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for replica in 0..replicas {
            for &(id, name, exts, _, _) in &workers {
                let barrier = std::sync::Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    let mut errs = Vec::new();
                    for round in 0..rounds {
                        let adapter = official_adapter_with_policy(
                            id,
                            name,
                            exts,
                            SandboxPolicy::default(),
                        );
                        barrier.wait();
                        if let Err(err) = adapter.capabilities() {
                            errs.push(format!("{id}#{replica} round {round} capabilities: {err}"));
                            continue;
                        }
                        if round % 2 == 0 {
                            if let Err(err) = adapter.ingest(root) {
                                errs.push(format!("{id}#{replica} round {round} ingest: {err}"));
                            }
                        }
                    }
                    errs
                }));
            }
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    stop_spawner.store(true, std::sync::atomic::Ordering::Relaxed);
    external_spawner.join().unwrap();
    assert!(
        errors.is_empty(),
        "parallel native worker startup failed:\n{}",
        errors.join("\n")
    );
}

fn make_opaque_scope_node(id: &str, module: &str, name: &str, lang: &str) -> ket_core::SemanticNode {
    let envelope = ket_core::EncryptedEnvValue {
        version: 1,
        algorithm: ket_core::SECRET_ENVELOPE_ALGORITHM.to_owned(),
        workspace_id: "ws-opaque-test".to_owned(),
        node_id: id.to_owned(),
        patch_id: "p_1_alice".to_owned(),
        scope_id: "scope-vault".to_owned(),
        dek_epoch: 1,
        contract_hash: "opaque_contract_hash".to_owned(),
        author: "alice".to_owned(),
        nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(),
        ciphertext_b64: "Q0lQSEVSVEVYVA==".to_owned(),
        envelope_sha512: "abcdef01".repeat(16),
        signature: None,
        updated_at_unix: 1,
    };
    let conf = ket_core::ConfidentialityEnvelope {
        mode: ket_core::ConfidentialityMode::OpaqueScope,
        scope_id: "scope-vault".to_owned(),
        envelope,
    };
    ket_core::SemanticNode {
        id: id.to_owned(),
        module: ket_core::SharedStr::new(module),
        kind: ket_core::NodeKind::Statement,
        name: name.to_owned(),
        language: ket_core::SharedStr::new(lang),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: false,
        is_default_export: false,
        contract: ket_core::Contract {
            signature: "opaque::sha512:hidden".to_owned(),
            behavior_tags: vec!["opaque_scope".to_owned()],
            signature_spans: Vec::new(),
        },
        body: conf.canonical_body_json().unwrap(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(conf)),
        source_layout: None,
    }
}

#[test]
fn bind_edit_avoids_opaque_scope_deterministic_id_collisions_in_full_and_minimal_paths() {
    struct LangCase {
        id: &'static str,
        worker: &'static str,
        ext: &'static str,
        prefix: &'static str,
        file_name: &'static str,
        base_src: &'static str,
        filler_tpl: &'static str,
        create_g: &'static str,
        rename_g_to_h: &'static str,
    }

    let cases = [
        LangCase {
            id: "ts",
            worker: "ts",
            ext: ".ts",
            prefix: "fn",
            file_name: "000m.ts",
            base_src: "export function f() { return 0; }\n",
            filler_tpl: "export function fillerNUM() { return NUM; }\n",
            create_g: "export function g() { return f() + 1; }",
            rename_g_to_h: "export function h() { return f() + 1; }",
        },
        LangCase {
            id: "py",
            worker: "python",
            ext: ".py",
            prefix: "py_fn",
            file_name: "000m.py",
            base_src: "def f():\n    return 0\n",
            filler_tpl: "def fillerNUM():\n    return NUM\n",
            create_g: "def g():\n    return f() + 1",
            rename_g_to_h: "def h():\n    return f() + 1",
        },
        LangCase {
            id: "rs",
            worker: "rust",
            ext: ".rs",
            prefix: "rs_fn",
            file_name: "000m.rs",
            base_src: "pub fn f() -> usize { 0 }\n",
            filler_tpl: "pub fn fillerNUM() -> usize { NUM }\n",
            create_g: "pub fn g() -> usize { f() + 1 }",
            rename_g_to_h: "pub fn h() -> usize { f() + 1 }",
        },
        LangCase {
            id: "svelte",
            worker: "svelte",
            ext: ".svelte",
            prefix: "sv_fn",
            file_name: "000m.svelte",
            base_src: "<script lang=\"ts\">export const anchor = 0; export function f() { return 0; }</script>\n",
            filler_tpl: "<script lang=\"ts\">export function fillerNUM() { return NUM; }</script>\n",
            create_g: "<script lang=\"ts\">export function g() { return f() + 1; }</script>",
            rename_g_to_h: "<script lang=\"ts\">export function h() { return f() + 1; }</script>",
        },
    ];

    for case in cases {
        let small_dir = tempfile::tempdir().unwrap();
        std::fs::write(small_dir.path().join(case.file_name), case.base_src).unwrap();

        let large_dir = tempfile::tempdir().unwrap();
        std::fs::write(large_dir.path().join(case.file_name), case.base_src).unwrap();
        for i in 0..270 {
            let filler_name = format!("z_{i:03}{}", case.ext);
            std::fs::write(
                large_dir.path().join(filler_name),
                case.filler_tpl.replace("NUM", &i.to_string()),
            )
            .unwrap();
        }

        let small_adapter =
            official_adapter_with_policy(case.id, case.worker, &[case.ext], SandboxPolicy::default());
        let large_adapter =
            official_adapter_with_policy(case.id, case.worker, &[case.ext], SandboxPolicy::default());

        let clean_small = small_adapter.ingest(small_dir.path()).unwrap().graph;
        let mut small_graph = clean_small.clone();
        let mut large_graph = large_adapter.ingest(large_dir.path()).unwrap().graph;

        let module = small_graph.find_by_name("f")[0].module.to_string();
        let id0 = ket_core::SemanticGraph::deterministic_id_candidate(case.prefix, &module, "g", 0);
        let id1 = ket_core::SemanticGraph::deterministic_id_candidate(case.prefix, &module, "g", 1);
        let id2 = ket_core::SemanticGraph::deterministic_id_candidate(case.prefix, &module, "g", 2);
        let id3 = ket_core::SemanticGraph::deterministic_id_candidate(case.prefix, &module, "g", 3);

        let opaque0 = make_opaque_scope_node(
            &id0,
            ket_core::OPAQUE_SCOPE_MODULE,
            "opaque_hidden_g0",
            ket_core::OPAQUE_SCOPE_LANGUAGE,
        );
        small_graph.upsert_node(opaque0.clone());
        large_graph.upsert_node(opaque0);
        for i in 0..20 {
            let unrelated_id = ket_core::SemanticGraph::deterministic_id_candidate(
                case.prefix,
                &module,
                &format!("unrelated_opaque_{i}"),
                0,
            );
            let unrelated = make_opaque_scope_node(
                &unrelated_id,
                ket_core::OPAQUE_SCOPE_MODULE,
                &format!("opaque_unrelated_{i}"),
                ket_core::OPAQUE_SCOPE_LANGUAGE,
            );
            small_graph.upsert_node(unrelated.clone());
            large_graph.upsert_node(unrelated);
        }
        assert!(small_graph.nodes.len() <= 256);
        assert!(large_graph.nodes.len() > 256);

        let create_req = LanguageBindRequest {
            module: module.clone(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: case.create_g.into(),
        };
        let small_c1 = small_adapter.bind_edit(&small_graph, &create_req).unwrap();
        let large_c1 = large_adapter.bind_edit(&large_graph, &create_req).unwrap();
        assert_bind_eq(
            &large_c1,
            &small_c1,
            &format!("{}: create g past opaque attempt 0", case.id),
        );
        let added_1 = match &large_c1.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        assert_eq!(added_1, id1, "{}: expected attempt 1 past opaque attempt 0", case.id);
        for op in &small_c1.ops {
            small_graph.apply_op(op).unwrap();
        }
        for op in &large_c1.ops {
            large_graph.apply_op(op).unwrap();
        }

        let rename_req = LanguageBindRequest {
            module: module.clone(),
            target_node_id: Some(id1),
            behavior_tags: Vec::new(),
            code: case.rename_g_to_h.into(),
        };
        let small_renamed = small_adapter.bind_edit(&small_graph, &rename_req).unwrap();
        let large_renamed = large_adapter.bind_edit(&large_graph, &rename_req).unwrap();
        assert_bind_eq(&large_renamed, &small_renamed, &format!("{}: rename g->h", case.id));
        for op in &small_renamed.ops {
            small_graph.apply_op(op).unwrap();
        }
        for op in &large_renamed.ops {
            large_graph.apply_op(op).unwrap();
        }

        let opaque2 = make_opaque_scope_node(&id2, &module, "opaque_hidden_g2", case.id);
        small_graph.upsert_node(opaque2.clone());
        large_graph.upsert_node(opaque2);

        small_adapter.retire_idle_worker();
        large_adapter.retire_idle_worker();

        let small_c2 = small_adapter.bind_edit(&small_graph, &create_req).unwrap();
        let large_c2 = large_adapter.bind_edit(&large_graph, &create_req).unwrap();
        assert_bind_eq(
            &large_c2,
            &small_c2,
            &format!("{}: create g past opaque0 + renamed1 + opaque2", case.id),
        );
        let added_2 = match &large_c2.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        assert_eq!(
            added_2, id3,
            "{}: expected attempt 3 past opaque0 + renamed1 + opaque2",
            case.id
        );
        for op in &small_c2.ops {
            small_graph.apply_op(op).unwrap();
        }
        for op in &large_c2.ops {
            large_graph.apply_op(op).unwrap();
        }
        assert!(small_graph.get_node(&id0).unwrap().is_opaque_scope());
        assert!(large_graph.get_node(&id0).unwrap().is_opaque_scope());
        assert!(small_graph.get_node(&id2).unwrap().is_opaque_scope());
        assert!(large_graph.get_node(&id2).unwrap().is_opaque_scope());

        let clean_res = small_adapter.bind_edit(&clean_small, &create_req).unwrap();
        let clean_id = match &clean_res.ops[0] {
            ket_core::GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{}: expected AddNode, got {other:?}", case.id),
        };
        assert_eq!(
            clean_id, id0,
            "{}: warm worker switching to clean graph must clear opaque reservation",
            case.id
        );
    }
}

#[test]
fn bind_edit_safety_net_handles_synthesized_rust_impl_opaque_collision_in_full_and_minimal_paths() {
    let small_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        small_dir.path().join("000m.rs"),
        "pub fn f() -> usize { 0 }\npub struct Foo;\n",
    )
    .unwrap();

    let large_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        large_dir.path().join("000m.rs"),
        "pub fn f() -> usize { 0 }\npub struct Foo;\n",
    )
    .unwrap();
    for i in 0..270 {
        std::fs::write(
            large_dir.path().join(format!("z_{i:03}.rs")),
            format!("pub fn filler_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let small_adapter =
        official_adapter_with_policy("rs", "rust", &[".rs"], SandboxPolicy::default());
    let large_adapter =
        official_adapter_with_policy("rs", "rust", &[".rs"], SandboxPolicy::default());
    let mut small_graph = small_adapter.ingest(small_dir.path()).unwrap().graph;
    let mut large_graph = large_adapter.ingest(large_dir.path()).unwrap().graph;

    let module = small_graph.find_by_name("Foo")[0].module.to_string();
    let impl0 = ket_core::SemanticGraph::deterministic_id_candidate("rs_impl", &module, "impl_Foo", 0);
    let impl1 = ket_core::SemanticGraph::deterministic_id_candidate("rs_impl", &module, "impl_Foo", 1);
    let impl2 = ket_core::SemanticGraph::deterministic_id_candidate("rs_impl", &module, "impl_Foo", 2);

    let opq0 = make_opaque_scope_node(
        &impl0,
        ket_core::OPAQUE_SCOPE_MODULE,
        "opaque_impl_0",
        ket_core::OPAQUE_SCOPE_LANGUAGE,
    );
    let opq1 = make_opaque_scope_node(&impl1, &module, "opaque_impl_1", "rs");
    small_graph.upsert_node(opq0.clone());
    small_graph.upsert_node(opq1.clone());
    large_graph.upsert_node(opq0);
    large_graph.upsert_node(opq1);
    assert!(small_graph.nodes.len() <= 256);
    assert!(large_graph.nodes.len() > 256);

    let create_impl = LanguageBindRequest {
        module,
        target_node_id: None,
        behavior_tags: Vec::new(),
        code: "impl Foo { pub fn a(&self) -> usize { 1 } }".into(),
    };
    let small_res = small_adapter.bind_edit(&small_graph, &create_impl).unwrap();
    let large_res = large_adapter.bind_edit(&large_graph, &create_impl).unwrap();
    assert_bind_eq(&large_res, &small_res, "rs opaque impl collision");
    let allocated = match &large_res.ops[0] {
        ket_core::GraphOp::AddNode { node } => node.id.clone(),
        other => panic!("expected AddNode, got {other:?}"),
    };
    assert_eq!(allocated, impl2);
    for op in &small_res.ops {
        small_graph.apply_op(op).unwrap();
    }
    for op in &large_res.ops {
        large_graph.apply_op(op).unwrap();
    }
    assert!(small_graph.get_node(&impl0).unwrap().is_opaque_scope());
    assert!(large_graph.get_node(&impl0).unwrap().is_opaque_scope());
    assert!(small_graph.get_node(&impl1).unwrap().is_opaque_scope());
    assert!(large_graph.get_node(&impl1).unwrap().is_opaque_scope());
    assert_eq!(large_graph.get_node(&impl2).unwrap().name, "impl_Foo");
}

#[test]
fn compacted_rust_and_ts_staged_workers_preserve_determinism_and_low_memory() {
    use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
    use std::process::{Command, Stdio};

    #[cfg(target_os = "linux")]
    fn read_vm_hwm_kib(pid: u32) -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                return rest.split_whitespace().next()?.parse::<u64>().ok();
            }
        }
        None
    }

    struct WorkerRunSummary {
        total_nodes: usize,
        sampled_edges: Vec<(String, Vec<String>)>,
        peak_kib: Option<u64>,
    }

    fn run_staged_worker_workload(
        worker_name: &str,
        chunks: &[Vec<(String, String)>],
    ) -> WorkerRunSummary {
        let bin = worker_binary(worker_name);
        let mut cmd = Command::new(&bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        cmd.env("MALLOC_ARENA_MAX", "2");
        let mut child = cmd.spawn().expect("spawn language worker");
        #[cfg(target_os = "linux")]
        let pid = child.id();
        let mut stdin = BufWriter::new(child.stdin.take().unwrap());
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let mut seq = 1u64;
        let mut rpc = |method: &str, params: &serde_json::Value| -> serde_json::Value {
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": seq,
                "method": method,
                "params": params,
            });
            seq += 1;
            serde_json::to_writer(&mut stdin, &req).unwrap();
            stdin.write_all(b"\n").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            let n = stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "worker {worker_name} exited early on {method}");
            let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
            resp
        };

        let begin = rpc(
            "plugin/parse_begin",
            &serde_json::json!({
                "config": null,
                "maxOutputBytes": 2 * 1024 * 1024,
            }),
        );
        assert!(begin["error"].is_null(), "parse_begin failed: {begin}");

        let mut cached_ids = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let files: Vec<serde_json::Value> = chunk
                .iter()
                .map(|(path, src)| serde_json::json!({"filePath": path, "source": src}))
                .collect();
            let resp = rpc("plugin/parse_index", &serde_json::json!({ "files": files }));
            assert!(resp["error"].is_null(), "parse_index failed: {resp}");
            assert_eq!(resp["result"]["indexed"].as_u64(), Some(chunk.len() as u64));
            cached_ids.push(resp["result"]["cachedChunk"].as_u64());
        }

        let mut total_nodes = 0usize;
        let mut sampled_edges: Vec<(String, Vec<String>)> = Vec::new();
        for (chunk_idx, (chunk, cached_id)) in chunks.iter().zip(cached_ids.iter()).enumerate() {
            let params = if let Some(cid) = cached_id {
                serde_json::json!({ "cachedChunk": cid })
            } else {
                let files: Vec<serde_json::Value> = chunk
                    .iter()
                    .map(|(path, src)| serde_json::json!({"filePath": path, "source": src}))
                    .collect();
                serde_json::json!({ "files": files })
            };
            let mut resp = rpc("plugin/parse_emit", &params);
            assert!(resp["error"].is_null(), "parse_emit failed: {resp}");
            if chunk_idx == 0 {
                let late_index = rpc(
                    "plugin/parse_index",
                    &serde_json::json!({
                        "files": [{"filePath": "late.rs", "source": ""}]
                    }),
                );
                assert!(
                    !late_index["error"].is_null(),
                    "plugin/parse_index after plugin/parse_emit must return an RPC error"
                );
            }
            loop {
                if let Some(files) = resp["result"]["files"].as_array() {
                    for file in files {
                        if let Some(nodes) = file["nodes"].as_array() {
                            for node in nodes {
                                total_nodes += 1;
                                let id = node["id"].as_str().unwrap_or_default();
                                if id.ends_with("_entry_first")
                                    || id.ends_with("_entry_last")
                                    || id.contains("dup_mod")
                                {
                                    let edges: Vec<String> = node["edges"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(|e| e["to"].as_str().map(str::to_owned))
                                        .collect();
                                    sampled_edges.push((id.to_owned(), edges));
                                }
                            }
                        }
                    }
                }
                if !resp["result"]["more"].as_bool().unwrap_or(false) {
                    break;
                }
                resp = rpc("plugin/parse_next", &serde_json::json!({}));
                assert!(resp["error"].is_null(), "parse_next failed: {resp}");
            }
        }

        #[cfg(target_os = "linux")]
        let peak_kib = read_vm_hwm_kib(pid);
        #[cfg(not(target_os = "linux"))]
        let peak_kib: Option<u64> = None;

        let finish = rpc("plugin/parse_finish", &serde_json::json!({}));
        assert!(finish["error"].is_null(), "parse_finish failed: {finish}");

        drop(stdin);
        let status = child.wait().expect("wait worker");
        assert!(status.success(), "worker {worker_name} exited with {status}");
        sampled_edges.sort();
        WorkerRunSummary {
            total_nodes,
            sampled_edges,
            peak_kib,
        }
    }

    let num_files = 4_000usize;
    let syms_per_file = 25usize;
    let chunk_files = 250usize;
    let mut rs_chunks: Vec<Vec<(String, String)>> = Vec::new();
    let mut rust_chunk = Vec::with_capacity(chunk_files);
    for i in 0..num_files {
        let mut src = String::with_capacity(1024);
        if i == 0 {
            let _ = writeln!(src, "use crate::m3999::entry_last;");
            let _ = writeln!(src, "pub fn entry_first() -> usize {{ entry_last() }}");
            for j in 1..syms_per_file {
                let _ = writeln!(src, "pub fn fn_{i:04}_{j:02}() -> usize {{ {j} }}");
            }
        } else if i == num_files - 1 {
            let _ = writeln!(src, "use crate::m0000::entry_first;");
            let _ = writeln!(src, "pub fn entry_last() -> usize {{ entry_first() }}");
            for j in 1..syms_per_file {
                let _ = writeln!(src, "pub fn fn_{i:04}_{j:02}() -> usize {{ {j} }}");
            }
        } else {
            for j in 0..syms_per_file {
                let _ = writeln!(src, "pub fn fn_{i:04}_{j:02}() -> usize {{ {j} }}");
            }
        }
        rust_chunk.push((format!("src/m{i:04}.rs"), src));
        if rust_chunk.len() == chunk_files {
            rs_chunks.push(std::mem::take(&mut rust_chunk));
        }
    }
    rs_chunks[0].push((
        "src/dup-mod.rs".to_string(),
        "pub fn main() -> usize { 1 }\n".to_string(),
    ));
    rs_chunks.last_mut().unwrap().push((
        "src/dup_mod.rs".to_string(),
        "pub fn main() -> usize { 2 }\n".to_string(),
    ));

    let rs_run_1 = run_staged_worker_workload("rust", &rs_chunks);
    let rs_run_2 = run_staged_worker_workload("rust", &rs_chunks);
    assert_eq!(rs_run_1.total_nodes, num_files * syms_per_file + 2);
    assert_eq!(rs_run_1.total_nodes, rs_run_2.total_nodes);
    assert_eq!(
        rs_run_1.sampled_edges, rs_run_2.sampled_edges,
        "compacted Rust staged worker must emit identical deterministic IDs and edges"
    );
    assert!(rs_run_1.sampled_edges.iter().any(|(id, edges)| {
        id == "rs_fn_m0000_entry_first" && edges.iter().any(|e| e == "rs_fn_m3999_entry_last")
    }));
    assert!(rs_run_1.sampled_edges.iter().any(|(id, edges)| {
        id == "rs_fn_m3999_entry_last" && edges.iter().any(|e| e == "rs_fn_m0000_entry_first")
    }));
    assert!(rs_run_1
        .sampled_edges
        .iter()
        .any(|(id, _)| id == "rs_fn_dup_mod_main"));
    assert!(rs_run_1
        .sampled_edges
        .iter()
        .any(|(id, _)| id == "rs_fn_dup_mod_main__2"));
    if let Some(hwm_kib) = rs_run_1.peak_kib {
        assert!(
            hwm_kib < 75 * 1024,
            "Rust 100k-symbol staged worker VmHWM regressed: {} MiB (expected < 75 MiB)",
            hwm_kib / 1024
        );
    }

    let mut ts_chunks: Vec<Vec<(String, String)>> = Vec::new();
    let mut ts_chunk = Vec::with_capacity(chunk_files);
    for i in 0..num_files {
        let mut src = String::with_capacity(1024);
        if i == 0 {
            let _ = writeln!(src, "import {{ entry_last }} from './m3999';");
            let _ = writeln!(src, "export function entry_first(): number {{ return entry_last(); }}");
            for j in 1..syms_per_file {
                let _ = writeln!(src, "export function fn_{i:04}_{j:02}(): number {{ return {j}; }}");
            }
        } else if i == num_files - 1 {
            let _ = writeln!(src, "import {{ entry_first }} from './m0000';");
            let _ = writeln!(src, "export function entry_last(): number {{ return entry_first(); }}");
            for j in 1..syms_per_file {
                let _ = writeln!(src, "export function fn_{i:04}_{j:02}(): number {{ return {j}; }}");
            }
        } else {
            for j in 0..syms_per_file {
                let _ = writeln!(src, "export function fn_{i:04}_{j:02}(): number {{ return {j}; }}");
            }
        }
        ts_chunk.push((format!("src/m{i:04}.ts"), src));
        if ts_chunk.len() == chunk_files {
            ts_chunks.push(std::mem::take(&mut ts_chunk));
        }
    }
    ts_chunks[0].push((
        "src/dup.mod.ts".to_string(),
        "export function main(): number { return 1; }\n".to_string(),
    ));
    ts_chunks.last_mut().unwrap().push((
        "src/dup_mod.ts".to_string(),
        "export function main(): number { return 2; }\n".to_string(),
    ));

    let ts_run_1 = run_staged_worker_workload("ts", &ts_chunks);
    let ts_run_2 = run_staged_worker_workload("ts", &ts_chunks);
    assert_eq!(ts_run_1.total_nodes, num_files * syms_per_file + 2);
    assert_eq!(ts_run_1.total_nodes, ts_run_2.total_nodes);
    assert_eq!(
        ts_run_1.sampled_edges, ts_run_2.sampled_edges,
        "compacted TS staged worker must emit identical deterministic IDs and edges"
    );
    assert!(ts_run_1.sampled_edges.iter().any(|(id, edges)| {
        id == "fn_src__m0000_entry_first" && edges.iter().any(|e| e == "fn_src__m3999_entry_last")
    }));
    assert!(ts_run_1.sampled_edges.iter().any(|(id, edges)| {
        id == "fn_src__m3999_entry_last" && edges.iter().any(|e| e == "fn_src__m0000_entry_first")
    }));
    assert!(ts_run_1
        .sampled_edges
        .iter()
        .any(|(id, _)| id == "fn_src__dup_mod_main"));
    assert!(ts_run_1
        .sampled_edges
        .iter()
        .any(|(id, _)| id == "fn_src__dup_mod_main__2"));
    if let Some(hwm_kib) = ts_run_1.peak_kib {
        assert!(
            hwm_kib < 70 * 1024,
            "TS 100k-symbol staged worker VmHWM regressed: {} MiB (expected < 70 MiB)",
            hwm_kib / 1024
        );
    }

    let ts_dir = tempfile::tempdir().unwrap();
    let ts_src = ts_dir.path().join("src");
    std::fs::create_dir(&ts_src).unwrap();
    std::fs::write(
        ts_dir.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
    )
    .unwrap();
    std::fs::write(
        ts_src.join("m000.ts"),
        "import { fn_m599_0 } from '@/m599';\nexport function entry_first(): number { return fn_m599_0(1); }\n",
    )
    .unwrap();
    let pad = "t".repeat(320);
    let mut total_ts_bytes = 0usize;
    for i in 1..599 {
        let mut content = String::new();
        let fn_count = if i % 20 == 0 { 160 } else { 12 };
        for j in 0..fn_count {
            let _ = writeln!(
                content,
                "export function fn_m{i:03}_{j}(x: number, y: number): number {{ const tag = '{pad}'; return x + y + {i} + {j} + tag.length; }}"
            );
        }
        total_ts_bytes += content.len();
        std::fs::write(ts_src.join(format!("m{i:03}.ts")), content).unwrap();
    }
    assert!(
        total_ts_bytes > 4 * 1024 * 1024,
        "synthetic TS batch should exceed 4 MiB staged chunk cap ({total_ts_bytes} bytes)"
    );
    std::fs::write(
        ts_src.join("m599.ts"),
        "import { entry_first } from './m000';\nexport function fn_m599_0(x: number): number { return x + entry_first(); }\n",
    )
    .unwrap();

    let tight_policy = SandboxPolicy::default().with_max_memory_bytes(256 * 1024 * 1024);
    let ts_adapter = official_adapter_with_policy("ts", "ts", &[".ts"], tight_policy);
    let ts_out1 = ts_adapter.ingest(&ts_src).unwrap();
    let ts_out2 = ts_adapter.ingest(&ts_src).unwrap();
    assert_eq!(ts_out1.files_ingested, 600);
    assert_eq!(ts_out1.graph, ts_out2.graph);
    let ts_first_id = ts_out1.graph.find_by_name("entry_first")[0].id.clone();
    let ts_last_id = ts_out1.graph.find_by_name("fn_m599_0")[0].id.clone();
    assert!(ts_out1
        .graph
        .get_node(&ts_first_id)
        .unwrap()
        .edges
        .iter()
        .any(|e| e.to == ts_last_id));
    assert!(ts_out1
        .graph
        .get_node(&ts_last_id)
        .unwrap()
        .edges
        .iter()
        .any(|e| e.to == ts_first_id));
}
