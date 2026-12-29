use ket_core::{SemanticGraph, VerificationResult};
use ket_lang::{
    create_default_language_registry, source_merge,
    suites::{all_witnesses, TestPolicy},
    ExternalLanguagePluginPin, LanguageBindRequest, SandboxPolicy,
};
use std::{
    fs,
    time::{Duration, Instant},
};
fn pin() -> ExternalLanguagePluginPin {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/plugin_v2.py");
    ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: path.into(),
        expected_sha512: ket_lang::sha512_hex(&fs::read(path).unwrap()),
    }
}

#[test]
fn batch_discovery_transplant_and_warm_edits() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("impl.toy"), "fn green() {}\n").unwrap();
    fs::write(root.join("test.toy"), "fn case() {}\n").unwrap();
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let adapter = registry.get_adapter("toy").unwrap();
    assert_eq!(adapter.project(&graph).unwrap().len(), 2);
    assert_eq!(all_witnesses(&registry, &graph).unwrap().len(), 1);
    let policy = TestPolicy {
        red_to_green: true,
        ..Default::default()
    };
    let check = |base: &SemanticGraph| {
        let mut res = VerificationResult {
            ok: true,
            witness_results: vec![],
            type_errors: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        };
        policy
            .verify_suites(&registry, base, base, &graph, &mut res)
            .unwrap();
        assert_eq!(res.witness_results.len(), 1);
        res.ok
    };
    assert!(check(&SemanticGraph::default()));
    let base = SemanticGraph::new(graph.nodes.values().filter(|n| n.name == "green").cloned());
    assert!(!check(&base));
    let mut input = LanguageBindRequest {
        module: "impl".into(),
        code: "crash".into(),
        target_node_id: None,
        behavior_tags: vec![],
    };
    assert!(adapter.bind_edit(&graph, &input).is_err());
    input.code = "fn green() {}".into();
    adapter.bind_edit(&graph, &input).unwrap();
}

#[test]
fn plugin_warm_edits_with_five_hundred_files() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("impl.toy"), "fn green() {}\n").unwrap();
    fs::write(root.join("test.toy"), "fn case() {}\n").unwrap();
    let adapter = registry.get_adapter("toy").unwrap();
    let input = LanguageBindRequest {
        module: "impl".into(),
        code: "fn green() {}".into(),
        target_node_id: None,
        behavior_tags: vec![],
    };
    for i in 0..498 {
        fs::write(
            root.join(format!("more{i}.toy")),
            format!("fn more{i}() {{}}\n"),
        )
        .unwrap();
    }
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    assert_eq!(adapter.project(&graph).unwrap().len(), 500);
    let start = Instant::now();
    for _ in 0..500 {
        adapter.bind_edit(&graph, &input).unwrap();
    }
    let mean = start.elapsed() / 500;
    println!("500 warm bind_edit calls (500 files): {mean:?}/edit");
}

#[test]
fn host_reconstructs_proposals_and_rejects_malformed_or_slow_replies() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::for_timeout(Duration::from_secs(1)))
        .unwrap();
    let adapter = registry.get_adapter("toy").unwrap();
    assert!(registry.claims_tracked_asset("old.toy", b"plain text"));
    let mut discovered = create_default_language_registry();
    discovered
        .register_package("toy", &[".toy".into()], || {
            panic!("routing must never start the package")
        })
        .unwrap();
    assert!(!discovered.claims_tracked_asset("old.toy", b"plain text"));
    assert_eq!(discovered.language_for_path("new.toy"), Some("toy"));
    assert_eq!(registry.language_for_path("new.toy"), Some("toy"));
    registry.set_opaque_paths(&["hidden.toy".to_string()].into());
    assert_eq!(registry.language_for_path("hidden.toy"), None);
    assert_eq!(registry.language_for_path("plain.unclaimed"), None);
    let merge = |base| source_merge::merge(adapter.as_ref(), base, &["Ab", "aB"]);
    assert_eq!(merge("ab").unwrap(), "AB");
    for base in ["abstain", "conflict", "forged", "slow"] {
        assert!(merge(base).is_err());
    }
    assert_eq!(merge("ab").unwrap(), "AB");
}
