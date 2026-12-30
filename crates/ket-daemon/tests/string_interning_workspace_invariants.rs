//! End-to-end workspace invariants for scoped string and path sharing (#348).

use ket_core::GraphOp;
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_large_ts_fixture(root: &Path, num_modules: usize, fns_per_mod: usize) {
    for m in 0..num_modules {
        let dir = root.join(format!("packages/mod_{m:03}"));
        fs::create_dir_all(&dir).unwrap();
        let mut src = String::from(
            "import React from 'react';\nimport { helperA, helperB } from '@acme/shared-lib';\n\n",
        );
        for f in 0..fns_per_mod {
            if f == 0 {
                let _ = writeln!(
                    src,
                    "export function fn_{m}_{f}(x: number): number {{\n  return x + {f};\n}}"
                );
            } else {
                let _ = writeln!(
                    src,
                    "export function fn_{m}_{f}(x: number): number {{\n  return fn_{m}_{}(x) + 1;\n}}",
                    f - 1
                );
            }
        }
        fs::write(dir.join("index.ts"), src).unwrap();
    }
}

#[test]
fn file_backed_block_interning_shares_within_block_and_isolates_across_stores() {
    let tmp = TempDir::new().unwrap();
    let root_a = tmp.path().join("tenant_a");
    let root_b = tmp.path().join("tenant_b");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");

    write_large_ts_fixture(&root_a, 80, 28);
    write_large_ts_fixture(&root_b, 80, 28);
    init_ket_workspace_in(&root_a, "dev", Some(&home_a)).unwrap();
    init_ket_workspace_in(&root_b, "dev", Some(&home_b)).unwrap();

    let expected_root = {
        let ws_a = KetWorkspaceServer::new_with_key_home(
            &root_a,
            None,
            McpProfile::Full,
            Some(home_a.clone()),
        )
        .unwrap();
        let ws_b = KetWorkspaceServer::new_with_key_home(
            &root_b,
            None,
            McpProfile::Full,
            Some(home_b.clone()),
        )
        .unwrap();
        assert_eq!(
            ws_a.repo.graph.merkle_root_hex(),
            ws_b.repo.graph.merkle_root_hex()
        );
        ws_a.repo.graph.merkle_root_hex()
    };

    let mut reopened_a = KetWorkspaceServer::new_with_key_home(
        &root_a,
        None,
        McpProfile::Full,
        Some(home_a),
    )
    .unwrap();
    let reopened_b = KetWorkspaceServer::new_with_key_home(
        &root_b,
        None,
        McpProfile::Full,
        Some(home_b),
    )
    .unwrap();

    assert!(reopened_a.repo.graph.is_file_backed());
    assert!(reopened_b.repo.graph.is_file_backed());
    assert_eq!(reopened_a.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(reopened_b.repo.graph.merkle_root_hex(), expected_root);

    let mod_nodes_a = reopened_a
        .repo
        .graph
        .get_node_metas_by_module("packages__mod_000__index");
    assert_eq!(mod_nodes_a.len(), 28);
    let m0_a = &mod_nodes_a[0];
    let m1_a = &mod_nodes_a[1];
    assert_eq!(m0_a.module, m1_a.module);
    assert!(m0_a.module.ptr_eq(&m1_a.module));
    assert!(m0_a.language.ptr_eq(&m1_a.language));
    assert!(m0_a
        .file_path
        .as_ref()
        .unwrap()
        .ptr_eq(m1_a.file_path.as_ref().unwrap()));
    assert!(m0_a.external_imports.ptr_eq(&m1_a.external_imports));

    let m0_b = reopened_b.repo.graph.get_node_meta(&m0_a.id).unwrap();
    assert_eq!(m0_a.as_ref(), m0_b.as_ref());
    assert!(!m0_a.module.ptr_eq(&m0_b.module));
    assert!(!m0_a
        .file_path
        .as_ref()
        .unwrap()
        .ptr_eq(m0_b.file_path.as_ref().unwrap()));
    assert!(!m0_a.external_imports.ptr_eq(&m0_b.external_imports));

    let file_nodes = reopened_a
        .repo
        .graph
        .get_node_metas_by_file("packages/mod_005/index.ts");
    assert_eq!(file_nodes.len(), 28);
    let name_nodes = reopened_a.repo.graph.find_metas_by_name("fn_5_7");
    assert_eq!(name_nodes.len(), 1);
    let callers = reopened_a.repo.graph.incoming_referrers(&name_nodes[0].id);
    assert_eq!(callers.len(), 1);
    assert!(callers.iter().next().unwrap().ends_with("fn_5_8"));
    let search_res = reopened_a
        .call_tool("ket_search", &json!({ "query": "fn_5_7", "limit": 5 }))
        .unwrap();
    assert_eq!(search_res["totalMatching"], json!(2));
}

#[test]
fn unicode_case_distinct_and_repeated_edit_drop_cycles_preserve_semantics_and_isolation() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("ws_a");
    let dir_b = tmp.path().join("ws_b");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");

    let files = [
        (
            "src/alpha/Alpha.ts",
            "import { shared } from 'external-pkg';\nexport function AlphaFn(x: number): number {\n  return x + 1;\n}\nexport function alphaFn(x: number): number {\n  return AlphaFn(x) + 2;\n}\n",
        ),
        (
            "src/caf\u{00e9}/handler.ts",
            "import { shared } from 'external-pkg';\nexport function cafeNfc(x: number): number {\n  return x * 2;\n}\n",
        ),
        (
            "src/\u{65e5}\u{672c}\u{8a9e}/util.ts",
            "import { shared } from 'external-pkg';\nexport function cjkUtil(x: number): number {\n  return x + 3;\n}\n",
        ),
    ];

    for (root, home) in [(&dir_a, &home_a), (&dir_b, &home_b)] {
        for (rel, content) in files {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, content).unwrap();
        }
        init_ket_workspace_in(root, "dev", Some(home)).unwrap();
    }

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&dir_a, None, McpProfile::Full, Some(home_a.clone()))
            .unwrap();
    let ws_b =
        KetWorkspaceServer::new_with_key_home(&dir_b, None, McpProfile::Full, Some(home_b))
            .unwrap();

    assert_eq!(
        ws_a.repo.graph.merkle_root_hex(),
        ws_b.repo.graph.merkle_root_hex()
    );

    let alpha_upper = ws_a
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "AlphaFn")
        .unwrap();
    let alpha_lower = ws_a
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "alphaFn")
        .unwrap();
    assert_ne!(alpha_upper.id, alpha_lower.id);
    assert!(alpha_upper.module.ptr_eq(&alpha_lower.module));
    assert!(alpha_upper
        .external_imports
        .ptr_eq(&alpha_lower.external_imports));

    let alpha_upper_b = ws_b.repo.graph.get_node(&alpha_upper.id).unwrap();
    assert!(!alpha_upper.module.ptr_eq(&alpha_upper_b.module));
    assert!(!alpha_upper
        .external_imports
        .ptr_eq(&alpha_upper_b.external_imports));

    let registry = ket_lang::create_default_language_registry();
    let ts_modules: BTreeSet<String> = ws_a
        .repo
        .graph
        .nodes
        .values()
        .filter(|n| n.language == "ts")
        .map(|n| n.module.to_string())
        .collect();
    let projected_a = registry
        .get_adapter("ts")
        .unwrap()
        .project_modules(&ws_a.repo.graph, &ts_modules)
        .unwrap();
    assert_eq!(projected_a.len(), 3);
    for (rel, original) in files {
        let proj = projected_a
            .iter()
            .find(|p| p.file_path.as_deref() == Some(rel))
            .unwrap_or_else(|| panic!("missing projected file {rel}"));
        assert_eq!(proj.code, original);
    }

    let target_id = alpha_upper.id.clone();
    let initial_root = ws_a.repo.graph.merkle_root_hex();
    let search_res = ws_a
        .call_tool("ket_search", &json!({ "query": "cafeNfc", "limit": 5 }))
        .unwrap();
    assert_eq!(search_res["totalMatching"], json!(1));
    drop(ws_a);
    drop(ws_b);

    for round in 0..4usize {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &dir_a,
            None,
            McpProfile::Full,
            Some(home_a.clone()),
        )
        .unwrap();
        assert_eq!(ws.repo.graph.merkle_root_hex(), initial_root);
        let node = ws.repo.graph.get_node(&target_id).unwrap().clone();
        let new_body = format!(
            "export function AlphaFn(x: number): number {{\n  return x + {};\n}}",
            round + 10
        );
        let patch = ket_core::CausalPatch {
            metadata: std::collections::BTreeMap::default(),
            id: format!("edit_cycle_{round}"),
            author: "tester".to_owned(),
            intent: format!("edit cycle {round}"),
            goal_id: None,
            base_frontier: ws.repo.frontier_id(),
            parents: Vec::new(),
            assumes: Vec::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: target_id.clone(),
                new_body,
                new_edges: node.edges,
                new_symbol_spans: Some(node.symbol_spans),
                new_blob_ref: None,
            }],
            witnesses: Vec::new(),
            principal: None,
            signature: None,
            read_deps: Vec::new(),
            removed_witnesses: Vec::new(),
            co_signed: false,
            authorization: None,
        };
        let next = ket_core::apply_patch_set(&ws.repo.graph, &[patch]);
        assert!(next.structural_conflicts.is_empty());
        assert!(next.superpositions.is_empty());
        assert!(next.causal_conflicts.is_empty());
        ws.repo.graph = next.graph;
        let updated = ws.repo.graph.get_node(&target_id).unwrap();
        assert!(updated.body.contains(&format!("return x + {};", round + 10)));
        drop(ws);
    }
}
