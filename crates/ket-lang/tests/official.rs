use ket_lang::{create_default_language_registry, LanguageBindRequest};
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
