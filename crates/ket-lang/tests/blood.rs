use ket_core::{EdgeKind, GraphOp, SemanticGraph, VerificationResult};
use ket_lang::{
    create_default_language_registry, suites::TestPolicy, ExternalLanguagePluginPin,
    LanguageBindRequest, SandboxPolicy,
};
use std::fs;

fn pin() -> ExternalLanguagePluginPin {
    ket_lang::official::bundled_pin("blood").unwrap()
}

fn edit(module: &str, code: &str) -> LanguageBindRequest {
    LanguageBindRequest {
        module: module.into(),
        code: code.into(),
        target_node_id: None,
        behavior_tags: vec![],
    }
}

#[test]
fn worker_preserves_legacy_module_names_and_rejects_collisions() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src/cart");
    fs::create_dir_all(&src).unwrap();
    let code = "namespace shop\r\nfn price() -> u64 { 42 }";
    fs::write(src.join("line-item.blood"), code).unwrap();
    let registry = create_default_language_registry();
    let adapter = registry.get_adapter("blood").unwrap();
    let graph = adapter.ingest(dir.path()).unwrap().graph;
    assert!(graph.find_by_module_and_name("cart__line_item", "price").is_some());
    let files = adapter.project(&graph).unwrap();
    assert_eq!(files[0].file_path.as_deref(), Some("src/cart/line-item.blood"));
    assert_eq!(files[0].code, code);
    fs::write(src.join("line_item.blood"), code).unwrap();
    assert!(adapter.ingest(dir.path()).unwrap_err().contains("Ambiguous Blood module"));
}

#[test]
fn blood_contracts_and_lossless_rename() {
    let mut registry = create_default_language_registry();
    let mut wrong = pin();
    wrong.expected_sha512 = "0".repeat(128);
    assert!(registry
        .register_external_plugin(wrong, SandboxPolicy::default())
        .is_err());
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    blood_contracts_and_lossless_rename_with(&registry);
}

#[test]
fn native_blood_contracts_and_lossless_rename() {
    blood_contracts_and_lossless_rename_with(&create_default_language_registry());
}

fn blood_contracts_and_lossless_rename_with(registry: &ket_lang::LanguageRegistry) {
    let d = tempfile::tempdir().unwrap();
    let source = concat!(
        "// 🩸\r\nnamespace shop.cart\r\n",
        "@derive(Copy) pub struct Line { n: u64 }\r\n",
        "enum State { Open, Paid }\r\n",
        "type Percent = u64 where self <= 100\r\n",
        "fn price(x: Line) -> u64 { x.n }"
    );
    let caller = "namespace checkout\nfn total(x: shop.cart.Line) -> u64 { shop.cart.price(x) }\n";
    for (file, code) in [("a.blood", source), ("z.blood", caller)] {
        fs::write(d.path().join(file), code).unwrap();
    }
    for i in 0..33 {
        fs::write(
            d.path().join(format!("middle{i}.blood")),
            format!("namespace m{i}\n"),
        )
        .unwrap();
    }
    let g = registry.ingest_polyglot_repo(d.path()).unwrap().graph;
    let adapter = registry.get_adapter("blood").unwrap();
    let project = |g: &SemanticGraph, m: &str| {
        adapter
            .project(g)
            .unwrap()
            .into_iter()
            .find(|p| p.module_name == m)
            .unwrap()
            .code
    };
    assert_eq!(project(&g, "a"), source);
    assert_eq!(project(&g, "z"), caller);
    assert!(g
        .find_by_module_and_name("z", "total")
        .unwrap()
        .edges
        .iter()
        .any(|edge| edge.kind == EdgeKind::Calls));
    let id = |name: &str| {
        g.nodes
            .values()
            .find(|n| n.name == name)
            .unwrap()
            .id
            .clone()
    };
    assert!(g
        .get_node(&id("Percent"))
        .unwrap()
        .contract
        .signature
        .contains("where self <= 100"));
    let bound = adapter
        .bind_edit(&g, &edit("z", caller.lines().nth(1).unwrap()))
        .unwrap();
    assert!(!bound.assumes.is_empty());
    assert!(bound.assumes.iter().all(|a| g.check_assumption(a).is_ok()));
    for clause in [
        "needs { std.net.Http, std.sql.Pool, std.db.Db }",
        "fails { Bad }",
    ] {
        let change = adapter
            .bind_edit(
                &g,
                &edit("a", &format!("fn price(x: Line) -> u64 {clause} {{ x.n }}")),
            )
            .unwrap();
        assert!(matches!(
            change.ops.as_slice(),
            [GraphOp::ChangeContract { .. }]
        ));
        let caller_patch = serde_json::from_value(serde_json::json!({
            "id":"caller","intent":"use price","baseFrontier":"F0","author":"a",
            "mutates":bound.ops,"assumes":bound.assumes
        }))
        .unwrap();
        let contract_patch = serde_json::from_value(serde_json::json!({
            "id":"callee","intent":"change price","baseFrontier":"F0","author":"b",
            "mutates":change.ops
        }))
        .unwrap();
        let merged = ket_core::apply_patch_set(&g, &[caller_patch, contract_patch]);
        assert_eq!(merged.causal_conflicts.len(), 1);
        let mut candidate = g.clone();
        candidate.apply_op(&change.ops[0]).unwrap();
        assert!(bound
            .assumes
            .iter()
            .any(|a| candidate.check_assumption(a).is_err()));
        if clause.starts_with("needs") {
            let edges = &candidate.get_node(&id("price")).unwrap().edges;
            assert_eq!(
                edges
                    .iter()
                    .filter(|e| e.kind == EdgeKind::EffectDb)
                    .count(),
                2
            );
            assert!(edges.iter().any(|e| e.kind == EdgeKind::EffectNet));
        }
    }
    let body = adapter
        .bind_edit(&g, &edit("a", "fn price(x: Line) -> u64 { x.n + 1 }"))
        .unwrap();
    assert!(matches!(body.ops.as_slice(), [GraphOp::MutateBody { .. }]));
    let mut rename_edit = edit("a", "fn cost(x: Line) -> u64 { x.n }");
    rename_edit.target_node_id = Some(id("price"));
    let renamed = adapter.bind_edit(&g, &rename_edit).unwrap();
    assert!(matches!(
        renamed.ops.as_slice(),
        [GraphOp::RenameSymbol { .. }]
    ));
    let rename = renamed.ops[0].clone();
    for pair in [[&rename, &body.ops[0]], [&body.ops[0], &rename]] {
        let mut candidate = g.clone();
        for op in pair {
            candidate.apply_op(op).unwrap();
        }
        assert!(bound
            .assumes
            .iter()
            .all(|a| candidate.check_assumption(a).is_ok()));
        for (name, new_name) in [
            ("shop.cart", "stock"),
            ("State", "Status"),
            ("Line", "Item"),
        ] {
            candidate
                .apply_op(&GraphOp::RenameSymbol {
                    node_id: id(name),
                    new_name: new_name.into(),
                })
                .unwrap();
        }
        assert_eq!(
            project(&candidate, "a"),
            source
                .replace("shop.cart", "stock")
                .replace("State", "Status")
                .replace("Line", "Item")
                .replace("price", "cost")
                .replace("x.n", "x.n + 1")
        );
        assert_eq!(
            project(&candidate, "z"),
            caller
                .replace("shop.cart", "stock")
                .replace("Line", "Item")
                .replace("price", "cost")
        );
    }
}

#[test]
#[ignore = "requires Blood 0.0.26 on the sandbox PATH"]
fn real_case_transplant_and_shrinking() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    real_case_transplant_and_shrinking_with(&registry);
}

#[test]
#[ignore = "requires Blood 0.0.26 and upstream verify sources"]
fn native_real_case_transplant_and_shrinking() {
    real_case_transplant_and_shrinking_with(&create_default_language_registry());
}

fn real_case_transplant_and_shrinking_with(registry: &ket_lang::LanguageRegistry) {
    let d = tempfile::tempdir().unwrap();
    let graph = |value: u8, test: &str| {
        fs::write(
            d.path().join("demo.blood"),
            format!("namespace demo\nfn value() -> u64 {{ {value} }}\n{test}"),
        )
        .unwrap();
        registry.ingest_polyglot_repo(d.path()).unwrap().graph
    };
    let candidate = graph(1, "test \"correct\" { assert value() == 1 }\n");
    for value in [0, 1] {
        let base = graph(value, "");
        let mut result = VerificationResult {
            ok: true,
            witness_results: vec![],
            type_errors: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        };
        TestPolicy {
            red_to_green: true,
            ..Default::default()
        }
        .verify_suites(registry, &base, &base, &candidate, &mut result)
        .unwrap();
        assert_eq!(result.ok, value == 0, "{result:?}");
    }
    let property = graph(
        1,
        "test \"bad\" (seed: u64, mut random: std.Tape) { assert random.pick(1000) == 0 }",
    );
    let adapter = registry.get_adapter("blood").unwrap();
    let case = adapter.discover_tests(&property).unwrap().remove(0);
    let result = adapter.verify(&property, &[case.witness]).unwrap();
    assert!(!result.ok);
    assert!(
        result.witness_results[0]
            .counterexample
            .as_ref()
            .unwrap()
            .shrunk
    );
}

#[test]
#[ignore = "requires Blood 0.0.26 and BLOOD_VERIFY_DIR pointing to pkg/verify"]
fn real_model_trace() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    real_model_trace_with(&registry);
}

#[test]
#[ignore = "requires Blood 0.0.26 and upstream verify sources"]
fn native_real_model_trace() {
    real_model_trace_with(&create_default_language_registry());
}

fn real_model_trace_with(registry: &ket_lang::LanguageRegistry) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    fs::create_dir(root.join("probe")).unwrap();
    fs::create_dir_all(root.join("verify/internal")).unwrap();
    let lib = std::path::PathBuf::from(std::env::var_os("BLOOD_VERIFY_DIR").unwrap());
    for sub in ["", "internal"] {
        for file in fs::read_dir(lib.join(sub)).unwrap() {
            let file = file.unwrap();
            let name = file.file_name().into_string().unwrap();
            if file
                .path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("blood"))
                && !name.ends_with("_tests.blood")
            {
                fs::copy(file.path(), root.join("verify").join(sub).join(name)).unwrap();
            }
        }
    }
    fs::write(
        root.join("workspace.blood"),
        r#"Workspace { members: ["probe","verify"] }"#,
    )
    .unwrap();
    fs::write(root.join("probe/package.blood"),r#"Package { name: "probe", test_deps: [Dep { name: "verify", source: .Path { path: "../verify" } }] }"#).unwrap();
    fs::write(
        root.join("probe/count_tests.blood"),
        r#"namespace probe
@derive(Copy, Eq, Hash, verify.Statechart)
enum Count { @verify.Statechart(initial: true) Empty, One, Full }
struct Counter {}
impl verify.Model<Count, u64> for Counter {
    fn init(_m: Self, mut out: Vec<Count>) { out.push(.Empty) }
    fn actions(_m: Self, s: Count, mut out: Vec<u64>) { if !(s is .Full) { out.push(1) } }
    fn step(_m: Self, s: Count, _a: u64) -> Option<Count> {
        match s { .Empty => .Some(.One), .One => .Some(.Full), .Full => .None }
    }
    fn check(_m: Self, s: Count, mut broken: Vec<verify.FailureId>) {
        if s is .Full { broken.push(verify.FailureId.invariant("count", .Custom("too_high"))) }
    }
}
impl verify.Named<u64> for Counter {
    fn action_name(_m: Self, _a: u64) -> str { "increment" }
}
test "limit" {
    let sp = verify.spec<Counter, Count, u64>(Counter {})
    let g = sp.try_explore(.{ name: "limit" })
    if g.verdict is verify.Proof.Violated { .. } {
        std.test.fail_msg(sp.format_proof("limit", g.verdict.clone(), .None))
    }
    g.verdict.assert_proved()
}
"#,
    )
    .unwrap();
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let adapter = registry.get_adapter("blood").unwrap();
    let case = adapter
        .discover_tests(&graph)
        .unwrap()
        .into_iter()
        .find(|c| c.witness.description == "test \"limit\"")
        .unwrap();
    let result = adapter.verify(&graph, &[case.witness]).unwrap();
    assert!(result.type_errors.is_empty(), "{result:?}");
    let trace = result.witness_results[0].counterexample.as_ref().unwrap();
    assert_eq!(trace.steps.len(), 3, "{trace:?}");
    assert_eq!(trace.steps[2].action.as_deref(), Some("increment"));
    if !registry.has_external_plugins() {
        let probe = ket_lang::BehavioralProbeConfig {
            id: "probe.limit".into(),
            kind: ket_lang::ProbeRunnerKind::BloodModel,
            spec_files: vec!["probe/count_tests.blood".into()],
            seed: Some(1),
            allow_cache: true,
            ..Default::default()
        };
        let cache = ket_lang::VerificationCache::default();
        for hit in [false, true] {
            let (result, cached) = ket_lang::execute_behavioral_probe(
                root,
                &graph,
                &probe,
                &SandboxPolicy::default(),
                std::time::Duration::from_secs(60),
                Some(&cache),
                false,
            )
            .unwrap();
            assert_eq!(cached, hit);
            assert!(!result.passed);
            assert_eq!(result.counterexample.unwrap().steps, trace.steps);
        }
    }
}

#[test]
fn native_move_preserves_bindings_and_rejects_capture() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("left.blood"),"namespace shop.cart\nfn tax() -> u64 { 1 }\npub fn price() -> u64 { tax() }\nfn local(cost: u64) -> u64 { price() + cost }\nfn shadow(price: u64) -> u64 { price }\n").unwrap();
    fs::write(
        dir.path().join("right.blood"),
        "namespace new.place\nfn read() -> u64 { shop.cart.price() }",
    )
    .unwrap();
    let registry = create_default_language_registry();
    assert!(!registry.is_loaded("blood"));
    let mut graph = registry.ingest_polyglot_repo(dir.path()).unwrap().graph;
    assert!(registry.is_loaded("blood"));
    let adapter = registry.get_adapter("blood").unwrap();
    let id = graph
        .find_by_module_and_name("left", "price")
        .unwrap()
        .id
        .clone();
    let mut change = edit("left", "pub fn cost() -> u64 { tax() }");
    change.target_node_id = Some(id.clone());
    assert!(adapter
        .bind_edit(&graph, &change)
        .unwrap_err()
        .contains("capture"));
    graph
        .apply_op(&GraphOp::MoveNode {
            node_id: id,
            target_module: "right".into(),
            target_file_path: Some("right.blood".into()),
        })
        .unwrap();
    let files = adapter.project(&graph).unwrap();
    assert!(files[0].code.contains("new.place.price() + cost"));
    assert!(files[0]
        .code
        .contains("shadow(price: u64) -> u64 { price }"));
    assert!(
        files[1]
            .code
            .ends_with("new.place.price() }\npub fn price() -> u64 { shop.cart.tax() }\n"),
        "{files:?}"
    );
}

#[test]
fn native_export_changes_invalidate_web_callers_and_refinements() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("backend.blood"),"namespace shop\ntype Percent = u64 where self <= 100\n@export(\"total\") pub fn sum(viewed: view Percent) -> u64 { 0 }\n").unwrap();
    fs::write(
        dir.path().join("web.ts"),
        "export function price(wasm: any) { return wasm.exports.total(10); }",
    )
    .unwrap();
    let registry = create_default_language_registry();
    let mut graph = registry.ingest_polyglot_repo(dir.path()).unwrap().graph;
    let caller = graph.find_by_module_and_name("web", "price").unwrap();
    let assumptions = caller.assumptions.clone();
    assert!(caller
        .edges
        .iter()
        .any(|e| e.kind == EdgeKind::UsesResource));
    assert!(!assumptions.is_empty());
    let adapter = registry.get_adapter("blood").unwrap();
    let change = adapter
        .bind_edit(
            &graph,
            &edit(
                "backend",
                "@export(\"total\") pub fn sum(move viewed: Percent) -> u64 { 0 }",
            ),
        )
        .unwrap();
    let type_assumption = change.assumes.first().unwrap();
    graph.apply_op(&change.ops[0]).unwrap();
    assert!(assumptions
        .iter()
        .any(|a| graph.check_assumption(a).is_err()));
    let refinement = adapter
        .bind_edit(
            &graph,
            &edit("backend", "type Percent = u64 where self <= 90"),
        )
        .unwrap();
    graph.apply_op(&refinement.ops[0]).unwrap();
    assert!(graph.check_assumption(type_assumption).is_err());
}

#[test]
fn pin_replaces_loaded_native_adapter() {
    let mut registry = create_default_language_registry();
    let native = registry.get_adapter("blood").unwrap();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    assert!(!std::sync::Arc::ptr_eq(
        &native,
        &registry.get_adapter("blood").unwrap()
    ));
}

#[test]
#[ignore = "requires Blood 0.0.26"]
fn warm_blood_rechecks_unchanged_callers_and_deletes_files() {
    let registry = create_default_language_registry();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("value.blood");
    fs::write(&file, "namespace demo\nfn value() -> u64 { 1 }\n").unwrap();
    fs::write(
        dir.path().join("demo_tests.blood"),
        "namespace demo\ntest \"works\" { assert value() == 1 }\n",
    )
    .unwrap();
    let pool = ket_lang::WarmVerificationPool::new();
    let run = || {
        let g = registry.ingest_polyglot_repo(dir.path()).unwrap().graph;
        let cases = ket_lang::suites::all_witnesses(&registry, &g).unwrap();
        pool.verify(&registry, "blood", &g, &cases).unwrap()
    };
    assert!(run().ok);
    fs::write(&file, "namespace demo\nfn value() -> u64 { 2 }\n").unwrap();
    let failed = run();
    assert!(
        !failed.ok && failed.witness_results.first().is_some_and(|r| !r.passed),
        "{failed:?}"
    );
    fs::remove_file(file).unwrap();
    assert!(!run().ok);
}

#[test]
#[ignore = "requires Blood 0.0.26"]
fn native_hermetic_and_prop_cases_cache_and_fail_closed() {
    let registry = create_default_language_registry();
    let dir = tempfile::tempdir().unwrap();
    let graph = |source: &str| {
        fs::write(
            dir.path().join("demo_tests.blood"),
            format!("namespace demo\n{source}\n"),
        )
        .unwrap();
        registry.ingest_polyglot_repo(dir.path()).unwrap().graph
    };
    let candidate = graph(
        r#"test "provided" { provide { std.sys.MemFs } { assert true } }
prop "some" { assert true }"#,
    );
    let cache = ket_lang::VerificationCache::default();
    let verify = |g: &SemanticGraph| {
        let mut result = VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            sandbox: None,
            timings: ket_core::VerificationTimings::default(),
        };
        TestPolicy::default().verify_suites_cached(
            &registry,
            g,
            g,
            g,
            Some(&cache),
            &mut result,
        )?;
        Ok::<_, String>(result)
    };
    for _ in 0..2 {
        let result = verify(&candidate).unwrap();
        assert!(result.ok, "{result:?}");
        assert_eq!(result.witness_results.len(), 2);
    }
    assert!(cache.stats().hits >= 2);
    let skipped = graph(r#"@skip("pending") test "not run" { assert true }"#);
    assert!(verify(&skipped).is_err());
}

#[test]
fn dot_methods_and_types_share_receiver_identity() {
    let dir = tempfile::tempdir().unwrap();
    let source="namespace shop\nstruct Item { n: u64 }\nfn Item.total(x: Item) -> u64 { x.n }\nfn call(x: Item) -> u64 { Item.total(x) }";
    fs::write(dir.path().join("shop.blood"), source).unwrap();
    let registry = create_default_language_registry();
    let mut graph = registry.ingest_polyglot_repo(dir.path()).unwrap().graph;
    let id = graph
        .find_by_module_and_name("shop", "Item")
        .unwrap()
        .id
        .clone();
    graph
        .apply_op(&GraphOp::RenameSymbol {
            node_id: id,
            new_name: "Line".into(),
        })
        .unwrap();
    let projected = registry
        .get_adapter("blood")
        .unwrap()
        .project(&graph)
        .unwrap();
    assert_eq!(projected[0].code, source.replace("Item", "Line"));
}
