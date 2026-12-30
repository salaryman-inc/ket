//! Deterministic invariants for workspace-scoped string and import-list interning (#348).

use ket_core::{
    effective_file_path_for_node, effective_file_path_for_node_cow, hash_contract,
    hash_contract_bytes, normalize_rel_path_cow, normalize_rel_path_str, CompactStrArenaBuilder,
    Contract, Edge, EdgeKind, ExternalImport, NodeKind, ScopedNodeInterner, ScopedStringInterner,
    SemanticGraph, SemanticNode, SemanticNodeMeta, SharedExternalImports, SharedStr,
    SourceImportDep, SourceLayout, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use std::collections::BTreeMap;

fn sample_node(
    id: &str,
    module: &str,
    name: &str,
    file_path: &str,
    callee_id: &str,
    imports: Vec<ExternalImport>,
) -> SemanticNode {
    SemanticNode {
        id: id.to_owned(),
        module: SharedStr::new(module),
        kind: NodeKind::Function,
        name: name.to_owned(),
        language: SharedStr::new("ts"),
        file_path: Some(SharedStr::new(file_path)),
        directive: Some(SharedStr::new("use client")),
        order_rank: Some(10),
        leading_trivia: Some(format!("/** doc for {name} */")),
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(x: number): number"),
            behavior_tags: vec!["pure".to_owned()],
            signature_spans: vec![SymbolSpanRef {
                start: 16,
                end: 16 + name.len(),
                target: SymbolRefTarget::Node {
                    node_id: SharedStr::new(callee_id),
                },
                kind: SymbolSpanKind::TypeReference,
                binding_mode: SpanBindingMode::Direct,
            }],
        },
        body: format!("export function {name}(x: number): number {{ return x + 1; }}"),
        edges: vec![Edge {
            to: SharedStr::new(callee_id),
            kind: EdgeKind::Calls,
        }],
        external_imports: SharedExternalImports::from(imports),
        symbol_spans: vec![SymbolSpanRef {
            start: 0,
            end: 6,
            target: SymbolRefTarget::Node {
                node_id: SharedStr::new(callee_id),
            },
            kind: SymbolSpanKind::Reference,
            binding_mode: SpanBindingMode::Direct,
        }],
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: Some(Box::new(SourceLayout {
            prefix: "\n".to_owned(),
            prefix_sep_len: 1,
            suffix: String::new(),
            file_header: Some("import React from 'react';\n".to_owned()),
            header_sep: Some("\n".into()),
            file_suffix: Some("\n".into()),
            module: Some(SharedStr::new(module)),
            file_path: Some(SharedStr::new(file_path)),
            module_node_ids: vec![SharedStr::new(id), SharedStr::new(callee_id)],
            import_deps: vec![SourceImportDep {
                node_id: SharedStr::new(callee_id),
                module: SharedStr::new("core__helpers"),
                file_path: Some(SharedStr::new("src/core/helpers.ts")),
                name: "helper".to_owned(),
                kind: NodeKind::Function,
                used: true,
                target_is_body_only: false,
                local_name: None,
                specifier: Some(SharedStr::new("./helpers")),
                is_type_only: false,
                is_default: false,
            }],
            projection_digest: Some("proj_digest_unique_1".to_owned()),
            node_projection_digest: Some("node_digest_unique_1".to_owned()),
        })),
    }
}

#[test]
fn scoped_interner_preserves_wire_json_merkle_and_contract_hashes() {
    let imports = vec![
        ExternalImport {
            specifier: SharedStr::new("react"),
            clause: SharedStr::new("React, { useMemo }"),
            is_type_only: false,
        },
        ExternalImport {
            specifier: SharedStr::new("@elastic/eui"),
            clause: SharedStr::new("{ EuiButton }"),
            is_type_only: false,
        },
    ];
    let raw_nodes = vec![
        sample_node(
            "fn_mod_a_alpha",
            "packages__mod_a",
            "alpha",
            "packages/mod_a/index.ts",
            "fn_core_helper",
            imports.clone(),
        ),
        sample_node(
            "fn_mod_a_beta",
            "packages__mod_a",
            "beta",
            "packages/mod_a/index.ts",
            "fn_core_helper",
            imports,
        ),
    ];

    let mut interned_nodes = raw_nodes.clone();
    let mut interner = ScopedNodeInterner::new();
    for node in &mut interned_nodes {
        interner.intern_node(node);
    }

    assert!(interned_nodes[0].module.ptr_eq(&interned_nodes[1].module));
    assert!(interned_nodes[0]
        .language
        .ptr_eq(&interned_nodes[1].language));
    assert!(interned_nodes[0]
        .file_path
        .as_ref()
        .unwrap()
        .ptr_eq(interned_nodes[1].file_path.as_ref().unwrap()));
    assert!(interned_nodes[0]
        .directive
        .as_ref()
        .unwrap()
        .ptr_eq(interned_nodes[1].directive.as_ref().unwrap()));
    assert!(interned_nodes[0]
        .external_imports
        .ptr_eq(&interned_nodes[1].external_imports));
    assert!(interned_nodes[0].edges[0]
        .to
        .ptr_eq(&interned_nodes[1].edges[0].to));

    for (raw, shared) in raw_nodes.iter().zip(interned_nodes.iter()) {
        assert_eq!(raw, shared);
        assert_eq!(
            serde_json::to_vec(raw).unwrap(),
            serde_json::to_vec(shared).unwrap()
        );
        assert_eq!(
            hash_contract(&raw.contract),
            hash_contract(&shared.contract)
        );
        assert_eq!(
            hex::encode(hash_contract_bytes(&raw.contract)),
            hash_contract(&shared.contract)
        );
    }

    let raw_graph = SemanticGraph::new(raw_nodes);
    let interned_graph = SemanticGraph::new(interned_nodes);
    assert_eq!(
        raw_graph.merkle_root_hex(),
        interned_graph.merkle_root_hex()
    );

    let stats = interner.stats();
    assert_eq!(stats.modules.distinct_entries, 2);
    assert!(stats.modules.hits >= 1);
    assert_eq!(stats.import_list_distinct, 1);
    assert_eq!(stats.import_list_hits, 1);
    assert_eq!(stats.import_list_avoided_entries, 2);
}

#[test]
fn scoped_interner_preserves_unicode_normalization_and_case_distinctions() {
    let composed = "src/caf\u{00e9}/Mod.ts";
    let decomposed = "src/cafe\u{0301}/Mod.ts";
    let lower = "src/caf\u{00e9}/mod.ts";
    let cjk = "src/\u{65e5}\u{672c}\u{8a9e}/index.ts";
    let emoji = "src/\u{1f980}/main.rs";
    let rtl = "src/\u{05e9}\u{05dc}\u{05d5}\u{05dd}/rtl.ts";

    let mut interner = ScopedStringInterner::new();
    let s_composed = interner.intern(composed);
    let s_decomposed = interner.intern(decomposed);
    let s_lower = interner.intern(lower);
    let s_cjk = interner.intern(cjk);
    let s_emoji = interner.intern(emoji);
    let s_rtl = interner.intern(rtl);

    assert_ne!(s_composed, s_decomposed);
    assert_ne!(s_composed, s_lower);
    assert!(!s_composed.ptr_eq(&s_decomposed));
    assert!(!s_composed.ptr_eq(&s_lower));
    assert_eq!(s_composed.as_str(), composed);
    assert_eq!(s_decomposed.as_str(), decomposed);
    assert_eq!(s_lower.as_str(), lower);
    assert_eq!(s_cjk.as_str(), cjk);
    assert_eq!(s_emoji.as_str(), emoji);
    assert_eq!(s_rtl.as_str(), rtl);

    assert!(s_composed.ptr_eq(&interner.intern(composed)));
    assert!(s_decomposed.ptr_eq(&interner.intern(decomposed)));
    assert!(s_lower.ptr_eq(&interner.intern(lower)));

    let mut ordered_shared: BTreeMap<SharedStr, usize> = BTreeMap::new();
    let mut ordered_string: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, s) in [composed, decomposed, lower, cjk, emoji, rtl, "Foo", "foo"]
        .into_iter()
        .enumerate()
    {
        ordered_shared.insert(interner.intern(s), idx);
        ordered_string.insert(s.to_owned(), idx);
    }
    let shared_keys: Vec<&str> = ordered_shared.keys().map(SharedStr::as_str).collect();
    let string_keys: Vec<&str> = ordered_string.keys().map(String::as_str).collect();
    assert_eq!(shared_keys, string_keys);
}

#[test]
fn scoped_interner_enforces_high_cardinality_cap_and_releases_on_drop() {
    let mut bounded = ScopedStringInterner::with_max_entries(16, 32);
    let mut kept = Vec::new();
    for i in 0..128 {
        kept.push(bounded.intern(&format!("unique_high_card_{i:04}")));
    }
    let stats = bounded.stats();
    assert_eq!(stats.distinct_entries, 32);
    assert_eq!(stats.misses, 32);
    assert_eq!(stats.bypassed, 96);
    assert!(stats.est_table_overhead_bytes > 0);

    assert_eq!(kept[0].strong_count(), 2);
    assert_eq!(kept[40].strong_count(), 1);
    drop(bounded);
    assert_eq!(kept[0].strong_count(), 1);
}

#[test]
fn independent_tenants_never_share_interned_allocations_and_drop_cycles_release() {
    let private_path = "tenants/acme_secret/payroll.ts";
    let private_import = vec![ExternalImport {
        specifier: SharedStr::new("@acme/internal-ledger"),
        clause: SharedStr::new("{ secretFormula }"),
        is_type_only: false,
    }];

    let mut first_tenant_node = sample_node(
        "fn_priv_1",
        "tenant_a__payroll",
        "compute",
        private_path,
        "fn_priv_helper",
        private_import.clone(),
    );
    let mut second_tenant_node = sample_node(
        "fn_priv_1",
        "tenant_a__payroll",
        "compute",
        private_path,
        "fn_priv_helper",
        private_import,
    );

    let mut first_interner = ScopedNodeInterner::new();
    let mut second_interner = ScopedNodeInterner::new();
    first_interner.intern_node(&mut first_tenant_node);
    second_interner.intern_node(&mut second_tenant_node);

    assert_eq!(first_tenant_node, second_tenant_node);
    assert!(!first_tenant_node.module.ptr_eq(&second_tenant_node.module));
    assert!(!first_tenant_node
        .language
        .ptr_eq(&second_tenant_node.language));
    assert!(!first_tenant_node
        .file_path
        .as_ref()
        .unwrap()
        .ptr_eq(second_tenant_node.file_path.as_ref().unwrap()));
    assert!(!first_tenant_node
        .external_imports
        .ptr_eq(&second_tenant_node.external_imports));

    drop(first_interner);
    assert_eq!(first_tenant_node.language.strong_count(), 1);
    assert_eq!(first_tenant_node.external_imports.strong_count(), 1);

    for generation in 0..16 {
        let mut gen_interner = ScopedNodeInterner::new();
        let mut meta = SemanticNodeMeta::from_node(&first_tenant_node);
        meta.module = SharedStr::from(format!("gen_mod_{generation}"));
        gen_interner.intern_node_meta(&mut meta);
        assert_eq!(meta.module.strong_count(), 2);
        drop(gen_interner);
        assert_eq!(meta.module.strong_count(), 1);
    }
}

#[test]
fn cow_path_helpers_and_compact_arena_preserve_exact_semantics() {
    for raw in [
        "src/lib.rs",
        "./src/lib.rs",
        ".\\src\\nested\\file.ts",
        "packages/caf\u{00e9}/Mod.ts",
        "packages/cafe\u{0301}/Mod.ts",
    ] {
        let cow = normalize_rel_path_cow(raw);
        let owned = normalize_rel_path_str(raw);
        assert_eq!(cow.as_ref(), owned.as_str());
    }
    assert!(matches!(
        normalize_rel_path_cow("src/already/normalized.rs"),
        std::borrow::Cow::Borrowed("src/already/normalized.rs")
    ));

    let node = sample_node(
        "fn_1",
        "mod_a",
        "f",
        "src/mod_a.ts",
        "fn_2",
        Vec::new(),
    );
    assert_eq!(
        effective_file_path_for_node_cow(&node).as_deref(),
        effective_file_path_for_node(&node).as_deref()
    );
    assert!(matches!(
        effective_file_path_for_node_cow(&node),
        Some(std::borrow::Cow::Borrowed("src/mod_a.ts"))
    ));

    let mut builder = CompactStrArenaBuilder::with_capacity(128);
    let samples = ["", "alpha", "Alpha", "caf\u{00e9}", "cafe\u{0301}", "\u{1f980}"];
    let spans: Vec<_> = samples
        .iter()
        .map(|s| builder.push(s).unwrap())
        .collect();
    let arena = builder.finish();
    for (expected, span) in samples.iter().zip(spans) {
        assert_eq!(arena.get(span), *expected);
    }
    assert_eq!(
        arena.byte_len(),
        samples.iter().map(|s| s.len()).sum::<usize>()
    );
}
