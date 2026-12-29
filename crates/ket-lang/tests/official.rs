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
            module: node.module.clone(),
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

    // TypeScript: single file with 40 functions (~200 KiB JSON > 64 KiB cap)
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

    // Rust: single file with 40 functions (~200 KiB JSON > 64 KiB cap)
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

    // Single TS declaration exceeding 64 KiB limit on its own
    let ts_dir = tempfile::tempdir().unwrap();
    let ts_src = format!("export function hugeTs() {{ return '{huge}'; }}\n");
    std::fs::write(ts_dir.path().join("huge.ts"), &ts_src).unwrap();
    let ts_adapter = official_adapter_with_policy("ts", "ts", &[".ts"], policy.clone());
    let ts_graph = ts_adapter.ingest(ts_dir.path()).unwrap().graph;
    assert_eq!(ts_graph.nodes.len(), 1);
    let node = ts_graph.find_by_name("hugeTs")[0];
    assert!(node.body.contains(&huge));

    // Single Rust declaration exceeding 64 KiB limit on its own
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
    // > 256 files forces the bounded two-pass staged import across multiple chunks.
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

    // Rust staged import (> 256 files) with cross-chunk crate:: resolution and colliding filenames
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

    // Python staged import (> 256 files) with __init__.py package re-export across chunks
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
    // >= 16 files triggers parallel worker threads in ket-lang-rust.
    for i in 0..17 {
        std::fs::write(
            dir.path().join(format!("ok_{i:02}.rs")),
            format!("pub fn ok_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    // 1,000 nested generics (mirrors rust-lang/rust tests/ui/associated-consts/issue-93775.rs)
    let nested_type = format!(
        "struct Z;\nstruct S<T>(T);\ntype Nested = {}Z{};\n",
        "S<".repeat(1_000),
        ">".repeat(1_000),
    );
    std::fs::write(dir.path().join("nested_generics.rs"), nested_type).unwrap();

    // 2,000 nested parens (mirrors rust-lang/rust survive-peano-lesson-queue.rs depth)
    let nested_expr = format!(
        "pub fn deep_expr() -> i32 {{ {}1{} }}\n",
        "(".repeat(2_000),
        ")".repeat(2_000),
    );
    std::fs::write(dir.path().join("nested_expr.rs"), nested_expr).unwrap();

    // Extreme nesting (> MAX_SYN_NESTING_DEPTH) exercises iterative fallback without overflow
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
