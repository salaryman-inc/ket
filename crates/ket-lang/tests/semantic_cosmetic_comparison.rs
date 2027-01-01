use ket_core::{
    compute_node_semantic_source_digest, current_semantic_parser_version, GraphOp, MerkleValue,
    SemanticComparisonKey, SemanticGraph, SemanticKeyOutcome, SharedStr, Witness,
    RUST_SEMANTIC_PARSER_VERSION, TS_SEMANTIC_PARSER_VERSION,
};
use ket_lang::surgical::{
    compile_change_specs_with_mode, ChangeSpec, ChangeTarget, EditPayload,
};
use ket_lang::{
    create_default_language_registry, derive_node_semantic_key, filter_witnesses_for_semantic_diff,
    node_matches_op_semantically, nodes_semantically_equal, semantic_diff_node_ids,
    LanguageAdapter, LanguageBindRequest, RustLanguageAdapter, SemanticKeyCache,
    TypeScriptLanguageAdapter,
};
use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

fn ingest_rust_single(code: &str) -> (SemanticGraph, ket_core::SemanticNode) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/math.rs"), code).unwrap();
    let out = RustLanguageAdapter.ingest(dir.path()).unwrap();
    let node = out
        .graph
        .nodes
        .values()
        .find(|n| n.language == "rs")
        .cloned()
        .unwrap();
    (out.graph, node)
}

fn ingest_ts_single(file_name: &str, code: &str) -> (SemanticGraph, ket_core::SemanticNode) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(file_name), code).unwrap();
    let out = TypeScriptLanguageAdapter.ingest(dir.path()).unwrap();
    let node = out
        .graph
        .nodes
        .values()
        .find(|n| n.language == "ts")
        .cloned()
        .unwrap();
    (out.graph, node)
}

#[test]
fn rust_positive_cosmetic_cases_share_semantic_key_and_preserve_bytes() {
    let reg = create_default_language_registry();
    assert!(reg.formatters.is_none());

    let cases = [
        (
            "operator spacing and indentation",
            "pub fn add(a: i32, b: i32) -> i32 { a+b*2 }\n",
            "pub fn add(\n    a: i32,\n    b: i32,\n) -> i32 {\n    a + b * 2\n}\n",
        ),
        (
            "nested generic angle brackets and trailing comma",
            "pub fn wrap(v: Vec<Option<i32>>) -> (i32, i32) { (v.len() as i32, 1) }\n",
            "pub fn wrap(\n    v: Vec<Option<i32> >,\n) -> (i32, i32,) {\n    (\n        v.len() as i32,\n        1,\n    )\n}\n",
        ),
        (
            "crlf vs lf and reindented comment with identical text",
            "/// Adds two numbers.\npub fn add(a: i32, b: i32) -> i32 {\n  // keep comment\n  a + b\n}\n",
            "/// Adds two numbers.\r\npub fn add(a: i32, b: i32) -> i32 {\r\n        // keep comment\r\n        a+b\r\n}\r\n",
        ),
    ];

    for (label, before, after) in cases {
        let (_, n1) = ingest_rust_single(before);
        let (_, n2) = ingest_rust_single(after);
        assert_ne!(n1.body, n2.body, "{label}: bodies should differ bytewise");
        assert_ne!(
            n1.merkle_digest(),
            n2.merkle_digest(),
            "{label}: byte-sensitive Merkle digest must differ"
        );
        let k1 = derive_node_semantic_key(&reg, &n1);
        let k2 = derive_node_semantic_key(&reg, &n2);
        let (Some(k1), Some(k2)) = (k1.key(), k2.key()) else {
            panic!("{label}: expected normalized keys, got {k1:?} vs {k2:?}");
        };
        assert_eq!(k1.parser_version.as_str(), RUST_SEMANTIC_PARSER_VERSION);
        assert!(
            k1.semantically_matches(k2),
            "{label}: expected identical semantic key"
        );
        assert!(
            k1.signature_matches(k2),
            "{label}: expected identical signature digest"
        );
        assert_ne!(
            k1.source_digest, k2.source_digest,
            "{label}: source_digest must reflect exact stored bytes"
        );
        assert!(nodes_semantically_equal(&reg, &n1, &n2), "{label}");
    }
}

#[test]
fn rust_negative_and_conservative_cases_are_never_treated_as_cosmetic() {
    let reg = create_default_language_registry();

    let distinct_pairs = [
        (
            "changed string literal spacing",
            "pub fn msg() -> &'static str { \"a + b\" }\n",
            "pub fn msg() -> &'static str { \"a+b\" }\n",
        ),
        (
            "changed raw string literal spacing",
            "pub fn raw() -> &'static str { r#\"line  one\"# }\n",
            "pub fn raw() -> &'static str { r#\"line one\"# }\n",
        ),
        (
            "changed raw string delimiter hash count",
            "pub fn raw() -> &'static str { r#\"ok\"# }\n",
            "pub fn raw() -> &'static str { r##\"ok\"## }\n",
        ),
        (
            "changed numeric literal",
            "pub fn n() -> i32 { 1 }\n",
            "pub fn n() -> i32 { 2 }\n",
        ),
        (
            "changed function call",
            "pub fn f(x: i32) -> i32 { alpha(x) }\n",
            "pub fn f(x: i32) -> i32 { beta(x) }\n",
        ),
        (
            "rust macro token spacing (stringify!)",
            "pub fn s() -> &'static str { stringify!(a + b) }\n",
            "pub fn s() -> &'static str { stringify!(a+b) }\n",
        ),
        (
            "custom macro invocation token spacing",
            "pub fn m() -> i32 { my_mac!(a + b) }\n",
            "pub fn m() -> i32 { my_mac!(a+b) }\n",
        ),
        (
            "1-tuple trailing comma vs parenthesized expression",
            "pub fn t(x: i32) -> (i32,) { (x,) }\n",
            "pub fn t(x: i32) -> (i32,) { (x) }\n",
        ),
        (
            "comment text edited",
            "pub fn f(x: i32) -> i32 {\n    // SAFETY: invariant A\n    x + 1\n}\n",
            "pub fn f(x: i32) -> i32 {\n    // SAFETY: invariant B\n    x + 1\n}\n",
        ),
        (
            "comment removed",
            "pub fn f(x: i32) -> i32 {\n    // rustfmt::skip\n    x + 1\n}\n",
            "pub fn f(x: i32) -> i32 {\n    x + 1\n}\n",
        ),
        (
            "doc comment edited",
            "/// Computes alpha.\npub fn f(x: i32) -> i32 { x + 1 }\n",
            "/// Computes beta.\npub fn f(x: i32) -> i32 { x + 1 }\n",
        ),
        (
            "attribute changed",
            "#[allow(dead_code)]\npub fn f(x: i32) -> i32 { x + 1 }\n",
            "#[allow(unused_variables)]\npub fn f(x: i32) -> i32 { x + 1 }\n",
        ),
    ];

    for (label, before, after) in distinct_pairs {
        let (_, n1) = ingest_rust_single(before);
        let (_, n2) = ingest_rust_single(after);
        assert!(
            !nodes_semantically_equal(&reg, &n1, &n2),
            "{label}: must be treated as semantic change"
        );
    }

    let location_sensitive = [
        ("line!()", "pub fn loc() -> u32 { line!() }\n", "pub fn loc() -> u32 {\n    line!()\n}\n"),
        (
            "column!()",
            "pub fn loc() -> u32 { column!() }\n",
            "pub fn loc() -> u32 {\n    column!()\n}\n",
        ),
        (
            "file!()",
            "pub fn loc() -> &'static str { file!() }\n",
            "pub fn loc() -> &'static str {\n    file!()\n}\n",
        ),
        (
            "#[track_caller]",
            "#[track_caller]\npub fn loc() -> u32 { 1 + 2 }\n",
            "#[track_caller]\npub fn loc() -> u32 {\n    1+2\n}\n",
        ),
        (
            "Location::caller()",
            "pub fn loc() -> u32 { std::panic::Location::caller().line() }\n",
            "pub fn loc() -> u32 {\n    std::panic::Location::caller().line()\n}\n",
        ),
        (
            "dbg!()",
            "pub fn loc(x: i32) -> i32 { dbg!(x) }\n",
            "pub fn loc(x: i32) -> i32 {\n    dbg!(x)\n}\n",
        ),
        (
            "include_str!()",
            "pub fn loc() -> &'static str { include_str!(\"a.txt\") }\n",
            "pub fn loc() -> &'static str {\n    include_str!(\"a.txt\")\n}\n",
        ),
    ];

    for (label, before, after) in location_sensitive {
        let (_, n1) = ingest_rust_single(before);
        let (_, n2) = ingest_rust_single(after);
        assert!(
            matches!(
                derive_node_semantic_key(&reg, &n1),
                SemanticKeyOutcome::Conservative { .. }
            ),
            "{label}: expected Conservative outcome"
        );
        assert!(
            !nodes_semantically_equal(&reg, &n1, &n2),
            "{label}: location-sensitive reformat must not be ignored"
        );
    }

    let (_, mut broken) = ingest_rust_single("pub fn ok() -> i32 { 1 }\n");
    broken.body = "pub fn ok( -> i32 { ???".to_owned();
    assert!(matches!(
        derive_node_semantic_key(&reg, &broken),
        SemanticKeyOutcome::Conservative { .. }
    ));
}

#[test]
fn ts_positive_cosmetic_cases_share_semantic_key_and_preserve_bytes() {
    let reg = create_default_language_registry();

    let cases = [
        (
            "operator spacing, indentation, trailing comma, and optional semicolon",
            "export function add(a: number, b: number): number { return a+b*2; }\n",
            "export function add(\n  a: number,\n  b: number,\n): number {\n  return a + b * 2\n}\n",
        ),
        (
            "nested TS generic closing brackets",
            "export function flat(x: Array<Array<number>>): number { return x.length; }\n",
            "export function flat(\n  x: Array<Array<number> >,\n): number {\n  return x.length;\n}\n",
        ),
        (
            "interface member separators ; vs ,",
            "export interface User { id: string; age: number; }\n",
            "export interface User {\n  id: string,\n  age: number,\n}\n",
        ),
        (
            "crlf vs lf and reindented JSDoc/comment with identical text",
            "/** Adds two values. */\nexport function add(a: number, b: number): number {\n  // sum values\n  return a + b;\n}\n",
            "/** Adds two values. */\r\nexport function add(a: number, b: number): number {\r\n    // sum values\r\n    return a+b;\r\n}\r\n",
        ),
    ];

    for (label, before, after) in cases {
        let (_, n1) = ingest_ts_single("math.ts", before);
        let (_, n2) = ingest_ts_single("math.ts", after);
        assert_ne!(n1.body, n2.body, "{label}");
        assert_ne!(n1.merkle_digest(), n2.merkle_digest(), "{label}");
        let k1 = derive_node_semantic_key(&reg, &n1);
        let k2 = derive_node_semantic_key(&reg, &n2);
        let (Some(k1), Some(k2)) = (k1.key(), k2.key()) else {
            panic!("{label}: expected normalized keys, got {k1:?} vs {k2:?}");
        };
        assert_eq!(k1.parser_version.as_str(), TS_SEMANTIC_PARSER_VERSION);
        assert!(k1.semantically_matches(k2), "{label}");
        assert!(k1.signature_matches(k2), "{label}");
        assert_ne!(k1.source_digest, k2.source_digest, "{label}");
        assert!(nodes_semantically_equal(&reg, &n1, &n2), "{label}");
    }
}

#[test]
fn ts_negative_asi_and_conservative_cases_are_never_treated_as_cosmetic() {
    let reg = create_default_language_registry();

    let distinct_pairs = [
        (
            "ASI return newline changes return value to undefined",
            "math.ts",
            "export function f(x: number) { return x; }\n",
            "export function f(x: number) {\n  return\n  x;\n}\n",
        ),
        (
            "ASI postfix vs prefix increment across newline",
            "math.ts",
            "export function f(a: number, b: number) { a++\nb; }\n",
            "export function f(a: number, b: number) { a\n++b; }\n",
        ),
        (
            "ASI newline before parenthesized expression becomes call",
            "math.ts",
            "export function f(a: any, b: any) { const x = a;\n(b); return x; }\n",
            "export function f(a: any, b: any) { const x = a\n(b); return x; }\n",
        ),
        (
            "ASI newline before bracketed expression becomes computed member",
            "math.ts",
            "export function f(a: any, b: any) { const x = a;\n[b]; return x; }\n",
            "export function f(a: any, b: any) { const x = a\n[b]; return x; }\n",
        ),
        (
            "changed string literal whitespace",
            "math.ts",
            "export function s(): string { return \"a + b\"; }\n",
            "export function s(): string { return \"a+b\"; }\n",
        ),
        (
            "changed template literal whitespace",
            "math.ts",
            "export function s(): string { return `line\n  one`; }\n",
            "export function s(): string { return `line\n    one`; }\n",
        ),
        (
            "changed regex literal whitespace",
            "math.ts",
            "export function r(): RegExp { return /a b/g; }\n",
            "export function r(): RegExp { return /a  b/g; }\n",
        ),
        (
            "changed JSX text whitespace",
            "view.tsx",
            "export function View() { return <div>a   b</div>; }\n",
            "export function View() { return <div>a b</div>; }\n",
        ),
        (
            "changed call target",
            "math.ts",
            "export function f(x: number): number { return alpha(x); }\n",
            "export function f(x: number): number { return beta(x); }\n",
        ),
        (
            "sparse array elision vs trailing comma",
            "math.ts",
            "export function a() { return [1, ,]; }\n",
            "export function a() { return [1,]; }\n",
        ),
        (
            "comment edited",
            "math.ts",
            "export function f(x: number): number {\n  // note A\n  return x;\n}\n",
            "export function f(x: number): number {\n  // note B\n  return x;\n}\n",
        ),
        (
            "comment removed",
            "math.ts",
            "export function f(x: number): number {\n  /* @__PURE__ */\n  return x;\n}\n",
            "export function f(x: number): number {\n  return x;\n}\n",
        ),
        (
            "function directive removed",
            "math.ts",
            "export function f(x: number): number { \"use strict\"; return x; }\n",
            "export function f(x: number): number { return x; }\n",
        ),
    ];

    for (label, file_name, before, after) in distinct_pairs {
        let (_, n1) = ingest_ts_single(file_name, before);
        let (_, n2) = ingest_ts_single(file_name, after);
        assert!(
            !nodes_semantically_equal(&reg, &n1, &n2),
            "{label}: must be treated as semantic change"
        );
    }

    let conservative_cases = [
        (
            "@ts-expect-error directive",
            "export function f(x: number): number {\n  // @ts-expect-error intentional\n  return x;\n}\n",
            "export function f(x: number): number {\n  // @ts-expect-error intentional\n  return x + 0;\n}\n",
        ),
        (
            "@ts-ignore directive",
            "export function f(x: any) {\n  // @ts-ignore\n  return x + 1;\n}\n",
            "export function f(x: any) {\n  // @ts-ignore\n  return x+1;\n}\n",
        ),
        (
            "eslint-disable-next-line directive",
            "export function f(x: number) {\n  // eslint-disable-next-line no-unused-vars\n  return x + 1;\n}\n",
            "export function f(x: number) {\n  // eslint-disable-next-line no-unused-vars\n  return x+1;\n}\n",
        ),
        (
            "Error.captureStackTrace",
            "export function f(e: Error) { Error.captureStackTrace(e); return e; }\n",
            "export function f(e: Error) {\n  Error.captureStackTrace(e);\n  return e;\n}\n",
        ),
        (
            "new Error().stack",
            "export function f() { return new Error(\"boom\").stack; }\n",
            "export function f() {\n  return new Error(\"boom\").stack;\n}\n",
        ),
        (
            "Function.prototype.toString",
            "export function f(g: Function) { return Function.prototype.toString.call(g); }\n",
            "export function f(g: Function) {\n  return Function.prototype.toString.call(g);\n}\n",
        ),
        (
            "eval()",
            "export function f(s: string) { return eval(s); }\n",
            "export function f(s: string) {\n  return eval(s);\n}\n",
        ),
    ];

    for (label, before, after) in conservative_cases {
        let (_, n1) = ingest_ts_single("loc.ts", before);
        let (_, n2) = ingest_ts_single("loc.ts", after);
        assert!(
            matches!(
                derive_node_semantic_key(&reg, &n1),
                SemanticKeyOutcome::Conservative { .. }
            ),
            "{label}: expected Conservative outcome"
        );
        assert!(
            !nodes_semantically_equal(&reg, &n1, &n2),
            "{label}: conservative construct must not be treated as cosmetic"
        );
    }

    let (_, mut broken) = ingest_ts_single("broken.ts", "export function ok() { return 1; }\n");
    broken.body = "export function ok( { return ;;;".to_owned();
    assert!(matches!(
        derive_node_semantic_key(&reg, &broken),
        SemanticKeyOutcome::Conservative { .. }
    ));
}

#[test]
fn parser_version_and_source_digest_prevent_stale_or_tampered_matches() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("semantic-keys.json");
    let (_, node) = ingest_rust_single("pub fn add(a: i32, b: i32) -> i32 { a + b }\n");
    let source_digest = compute_node_semantic_source_digest(&node);

    let old_key = SemanticComparisonKey {
        language: SharedStr::new("rs"),
        parser_version: SharedStr::new("rs-syn-v0"),
        semantic_digest: "00".repeat(64),
        signature_digest: None,
        source_digest: source_digest.clone(),
    };
    let seeded_cache = SemanticKeyCache::open(cache_path.clone(), false);
    seeded_cache.put(
        "rs",
        "rs-syn-v0",
        &source_digest,
        SemanticKeyOutcome::Normalized {
            key: old_key.clone(),
        },
    );
    seeded_cache.flush().unwrap();

    let mut reg = create_default_language_registry();
    reg.set_semantic_key_cache(Arc::new(SemanticKeyCache::open(cache_path.clone(), false)));
    let current = derive_node_semantic_key(&reg, &node);
    let current_key = current.key().expect("expected fresh normalized key");
    assert_eq!(
        current_key.parser_version.as_str(),
        current_semantic_parser_version("rs").unwrap()
    );
    assert!(!old_key.semantically_matches(current_key));

    let mut reg2 = create_default_language_registry();
    let mut forged = current_key.clone();
    forged.semantic_digest = "ff".repeat(64);
    assert_ne!(&forged, current_key);
    reg.semantic_key_cache().put(
        "rs", RUST_SEMANTIC_PARSER_VERSION, &source_digest,
        SemanticKeyOutcome::Normalized { key: forged },
    );
    reg.semantic_key_cache().flush().unwrap();
    let reopened_cache = Arc::new(SemanticKeyCache::open(cache_path, false));
    reg2.set_semantic_key_cache(Arc::clone(&reopened_cache));
    let refreshed = derive_node_semantic_key(&reg2, &node);
    assert_eq!(refreshed.key(), Some(current_key));
    assert_eq!(reopened_cache.stats().misses, 1);
    let hit = derive_node_semantic_key(&reg2, &node);
    assert_eq!(hit.key(), Some(current_key));
    assert_eq!(reopened_cache.stats().hits, 1);

    let mut altered = node.clone();
    altered.body = altered.body.replace("a + b", "a - b");
    let altered_digest = compute_node_semantic_source_digest(&altered);
    assert_ne!(source_digest, altered_digest);
    assert!(!current_key.is_valid_for(RUST_SEMANTIC_PARSER_VERSION, &altered_digest));
    assert_ne!(node.merkle_digest(), altered.merkle_digest());
}

#[test]
fn direct_edits_allow_preserved_source_fidelity_and_block_personal_noop_overwrite() {
    let reg = create_default_language_registry();
    let (rs_graph, rs_node) =
        ingest_rust_single("pub fn add(a: i32, b: i32) -> i32 { a+b }\n");

    let cosmetic_code = "pub fn add(\n    a: i32,\n    b: i32,\n) -> i32 {\n    a + b\n}";
    let spec = ChangeSpec {
        target: ChangeTarget::SymbolOrNode {
            node_id: Some(rs_node.id.clone()),
            symbol: None,
            module: Some(rs_node.module.to_string()),
            language: Some("rs".into()),
        },
        payload: EditPayload::Code(cosmetic_code.into()),
    };

    let preserved =
        compile_change_specs_with_mode(&reg, &rs_graph, std::slice::from_ref(&spec), None, true)
            .unwrap();
    assert_eq!(preserved.ops.len(), 1);
    assert!(
        matches!(&preserved.ops[0], GraphOp::MutateBody { new_body, .. } if new_body == cosmetic_code),
        "expected MutateBody preserving contract, got {:?}",
        preserved.ops[0]
    );

    let personal_err =
        compile_change_specs_with_mode(&reg, &rs_graph, &[spec], None, false).unwrap_err();
    assert!(
        personal_err.contains("no semantic operations"),
        "expected semantic no-op, got: {personal_err}"
    );

    let (ts_graph, ts_node) = ingest_ts_single(
        "calc.ts",
        "export function calc(a: number, b: number): number { return a+b; }\n",
    );
    let ts_cosmetic =
        "export function calc(\n  a: number,\n  b: number,\n): number {\n  return a + b\n}";
    let ts_spec = ChangeSpec {
        target: ChangeTarget::SymbolOrNode {
            node_id: Some(ts_node.id.clone()),
            symbol: None,
            module: Some(ts_node.module.to_string()),
            language: Some("ts".into()),
        },
        payload: EditPayload::Code(ts_cosmetic.into()),
    };
    let ts_preserved = compile_change_specs_with_mode(
        &reg,
        &ts_graph,
        std::slice::from_ref(&ts_spec),
        None,
        true,
    )
    .unwrap();
    assert!(matches!(&ts_preserved.ops[0], GraphOp::MutateBody { .. }));
    assert!(compile_change_specs_with_mode(&reg, &ts_graph, &[ts_spec], None, false).is_err());

    let bound = TypeScriptLanguageAdapter
        .bind_edit(
            &ts_graph,
            &LanguageBindRequest {
                module: ts_node.module.to_string(),
                code: ts_cosmetic.to_owned(),
                target_node_id: Some(ts_node.id.clone()),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let GraphOp::MutateBody {
        new_body,
        new_edges,
        new_symbol_spans,
        ..
    } = &bound.ops[0]
    else {
        panic!("expected MutateBody");
    };
    assert!(node_matches_op_semantically(
        &reg,
        &ts_node,
        new_body,
        new_edges,
        new_symbol_spans.as_deref(),
        None,
        None,
    ));
}

#[test]
fn semantic_witness_selection_skips_cosmetic_edits_but_invalidates_byte_sensitive_consumers() {
    let reg = create_default_language_registry();
    let (base, add_node) = ingest_rust_single("pub fn add(a: i32, b: i32) -> i32 { a+b }\n");

    let mut cosmetic_candidate = base.clone();
    let cosmetic_bound = RustLanguageAdapter
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: add_node.module.to_string(),
                code: "pub fn add(\n    a: i32,\n    b: i32,\n) -> i32 {\n    a + b\n}".into(),
                target_node_id: Some(add_node.id.clone()),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    for op in &cosmetic_bound.ops {
        cosmetic_candidate.apply_op(op).unwrap();
    }

    let diff = semantic_diff_node_ids(&reg, &base, &cosmetic_candidate);
    assert!(diff.byte_changed.contains(&add_node.id));
    assert!(diff.semantic_changed.is_empty());
    assert!(diff.cosmetic_only.contains(&add_node.id));

    let semantic_witness = Witness {
        id: "w_semantic_add".into(),
        description: "Checks arithmetic behavior".into(),
        code: "assert_eq!(add(2, 3), 5);".into(),
        target_nodes: vec![add_node.id.clone()],
    };
    let byte_sensitive_witness = Witness {
        id: "w_source_bytes".into(),
        description: "Checks formatted source bytes".into(),
        code: "assert!(include_str!(\"src/math.rs\").contains(\"a + b\"));".into(),
        target_nodes: vec![add_node.id.clone()],
    };
    let witnesses = vec![semantic_witness, byte_sensitive_witness];

    let selected = filter_witnesses_for_semantic_diff(
        &reg,
        &base,
        &cosmetic_candidate,
        &witnesses,
        &BTreeSet::new(),
    );
    let selected_ids: Vec<&str> = selected.iter().map(|w| w.id.as_str()).collect();
    assert_eq!(
        selected_ids,
        vec!["w_source_bytes"],
        "cosmetic edit must skip pure semantic witness while keeping byte-sensitive witness"
    );

    let mut meaningful_candidate = base.clone();
    let meaningful_bound = RustLanguageAdapter
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: add_node.module.to_string(),
                code: "pub fn add(a: i32, b: i32) -> i32 { a - b }".into(),
                target_node_id: Some(add_node.id.clone()),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    for op in &meaningful_bound.ops {
        meaningful_candidate.apply_op(op).unwrap();
    }
    let mdiff = semantic_diff_node_ids(&reg, &base, &meaningful_candidate);
    assert!(mdiff.semantic_changed.contains(&add_node.id));
    let mselected = filter_witnesses_for_semantic_diff(
        &reg,
        &base,
        &meaningful_candidate,
        &witnesses,
        &BTreeSet::new(),
    );
    let mselected_ids: Vec<&str> = mselected.iter().map(|w| w.id.as_str()).collect();
    assert_eq!(mselected_ids, vec!["w_semantic_add", "w_source_bytes"]);
}

#[test]
fn unchanged_body_does_not_hide_direct_contract_edits_or_file_moves() {
    let reg = create_default_language_registry();
    let (_, node) = ingest_ts_single("math.ts", "export function add(): number { return 1; }");
    let mut changed = node.clone();
    changed.contract.signature = "export function add(): string".into();
    assert!(!nodes_semantically_equal(&reg, &node, &changed));
    assert!(!ket_lang::nodes_signatures_semantically_equal(&reg, &node, &changed));
    assert!(!node_matches_op_semantically(
        &reg, &node, &node.body, &node.edges, Some(&node.symbol_spans),
        Some(&changed.contract), None,
    ));
    let mut moved = node.clone();
    moved.file_path = Some("different.ts".into());
    assert!(!nodes_semantically_equal(&reg, &node, &moved));
}

#[test]
fn spaced_source_inspection_still_invalidates_consumers() {
    for code in ["add .toString ()", "line ! ()", "fs :: read (path)", "add['toString']()"] {
        assert!(ket_core::text_depends_on_source_bytes_or_locations(code, &["add"]), "{code}");
    }
}
