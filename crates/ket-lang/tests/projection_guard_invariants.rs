//! Deterministic correctness and byte-parity invariants for targeted Rust and TypeScript
//! projection guards (Issue #334).

use ket_core::{apply_patch_set, Assumption, CausalPatch, GraphOp, ProjectedModule};
use ket_lang::{
    LanguageAdapter, LanguageBindRequest, RustLanguageAdapter, TypeScriptLanguageAdapter,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

fn make_patch(
    id: &str,
    author: &str,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
) -> CausalPatch {
    CausalPatch {
        metadata: BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes,
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn to_map(projected: &[ProjectedModule]) -> BTreeMap<String, String> {
    projected
        .iter()
        .map(|m| (m.module_name.clone(), m.code.clone()))
        .collect()
}

fn assert_targeted_matches_full_and_preserves_untouched(
    orig: &BTreeMap<String, String>,
    targeted: &[ProjectedModule],
    full: &[ProjectedModule],
    affected: &BTreeSet<String>,
) {
    let t_map = to_map(targeted);
    let f_map = to_map(full);
    assert_eq!(
        t_map.keys().cloned().collect::<BTreeSet<_>>(),
        *affected,
        "targeted projection must emit exact requested module set"
    );
    for module in affected {
        assert_eq!(
            t_map.get(module),
            f_map.get(module),
            "targeted vs full byte-parity mismatch on module {module}"
        );
    }
    for (module, orig_code) in orig {
        if affected.contains(module) {
            continue;
        }
        assert_eq!(
            f_map.get(module),
            Some(orig_code),
            "untouched module {module} changed unexpectedly"
        );
    }
}

#[test]
fn rust_targeted_vs_full_parity_add_remove_rename_cross_dep_move_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    fs::write(
        src.join("provider.rs"),
        "// Provider header\r\n\r\npub const BASE: i64 = 11;\r\n\r\n/// Shared helper\r\npub fn shared_scale(x: i64) -> i64 {\r\n    x * 4\r\n}\r\n\r\n/// Movable helper\r\npub fn movable_helper(x: i64) -> i64 {\r\n    x + BASE\r\n}\r\n",
    )
    .unwrap();
    fs::write(
        src.join("consumer.rs"),
        "// Consumer header\n#![allow(dead_code)]\n//! Module doc\n\nuse crate::provider::{\n    shared_scale as scale_alias,\n    movable_helper,\n};\n\npub fn call_both(x: i64) -> i64 {\n    scale_alias(x) + movable_helper(x)\n}\n",
    )
    .unwrap();
    fs::write(
        src.join("qualified.rs"),
        "// Qualified caller\n\npub fn call_qual(x: i64) -> i64 {\n    crate::provider::shared_scale(x)\n}\n",
    )
    .unwrap();
    fs::write(
        src.join("extra.rs"),
        "// Extra provider\n\npub fn extra_bonus(x: i64) -> i64 {\n    x + 99\n}\n",
    )
    .unwrap();
    fs::write(
        src.join("untouched_lf.rs"),
        "// Untouched LF module\n\npub fn keep_me(v: i64) -> i64 {\n    /* inline */\n    v + 1\n}\n/* EOF */\n",
    )
    .unwrap();
    fs::write(
        src.join("untouched_crlf.rs"),
        "// Untouched CRLF module\r\n\r\npub fn keep_crlf(v: i64) -> i64 {\r\n    v + 2\r\n}\r\n",
    )
    .unwrap();

    let rs = RustLanguageAdapter;
    let base = rs.ingest(&src).unwrap().graph;
    let base_repeat = rs.ingest(&src).unwrap().graph;
    assert_eq!(base.merkle_root_hex(), base_repeat.merkle_root_hex());

    let orig_proj = rs.project(&base).unwrap();
    let orig_map = to_map(&orig_proj);

    let add_target = BTreeSet::from(["untouched_lf".to_string()]);
    let probe = "pub fn ket_bench_probe_334() -> i32 { 42 }";
    let bound = rs
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "untouched_lf".to_string(),
                target_node_id: None,
                code: probe.to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let added = apply_patch_set(
        &base,
        &[make_patch("rs_add", "test", bound.assumes, bound.ops)],
    )
    .graph;
    let targeted_add = rs.project_modules(&added, &add_target).unwrap();
    let full_add = rs.project(&added).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_add,
        &full_add,
        &add_target,
    );
    assert!(targeted_add[0].code.contains(probe));
    assert!(targeted_add[0].code.contains("/* EOF */"));

    let probe_id = added
        .find_by_module_and_name("untouched_lf", "ket_bench_probe_334")
        .unwrap()
        .id
        .clone();
    let removed = apply_patch_set(
        &added,
        &[make_patch(
            "rs_rm",
            "test",
            vec![],
            vec![GraphOp::RemoveNode { node_id: probe_id }],
        )],
    )
    .graph;
    let targeted_rm = rs.project_modules(&removed, &add_target).unwrap();
    let full_rm = rs.project(&removed).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_rm,
        &full_rm,
        &add_target,
    );
    assert_eq!(targeted_rm[0].code, orig_map["untouched_lf"]);

    let scale_id = base
        .find_by_module_and_name("provider", "shared_scale")
        .unwrap()
        .id
        .clone();
    let rename_affected = BTreeSet::from([
        "provider".to_string(),
        "consumer".to_string(),
        "qualified".to_string(),
    ]);
    let renamed = apply_patch_set(
        &base,
        &[make_patch(
            "rs_ren",
            "test",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: scale_id.clone(),
                new_name: "scaled_metric".to_string(),
            }],
        )],
    )
    .graph;
    let targeted_ren = rs.project_modules(&renamed, &rename_affected).unwrap();
    let full_ren = rs.project(&renamed).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_ren,
        &full_ren,
        &rename_affected,
    );
    let ren_map = to_map(&targeted_ren);
    assert!(ren_map["provider"].contains("pub fn scaled_metric("));
    assert!(ren_map["consumer"].contains("scaled_metric as scale_alias"));
    assert!(ren_map["qualified"].contains("crate::provider::scaled_metric(x)"));

    let ren_restored = apply_patch_set(
        &renamed,
        &[make_patch(
            "rs_ren_restore",
            "test",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: scale_id,
                new_name: "shared_scale".to_string(),
            }],
        )],
    )
    .graph;
    let ren_restored_map = to_map(&rs.project_modules(&ren_restored, &rename_affected).unwrap());
    for module in &rename_affected {
        assert_eq!(ren_restored_map[module], orig_map[module]);
    }

    let dep_affected = BTreeSet::from(["consumer".to_string()]);
    let bound_dep = rs
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "consumer".to_string(),
                target_node_id: None,
                code: "pub fn use_extra(x: i64) -> i64 {\n    extra_bonus(x)\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_dep = apply_patch_set(
        &base,
        &[make_patch(
            "rs_dep",
            "test",
            bound_dep.assumes,
            bound_dep.ops,
        )],
    )
    .graph;
    let targeted_dep = rs.project_modules(&with_dep, &dep_affected).unwrap();
    let full_dep = rs.project(&with_dep).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_dep,
        &full_dep,
        &dep_affected,
    );
    assert!(targeted_dep[0].code.contains("use crate::extra::extra_bonus;"));

    let extra_fn_id = with_dep
        .find_by_module_and_name("consumer", "use_extra")
        .unwrap()
        .id
        .clone();
    let dep_removed = apply_patch_set(
        &with_dep,
        &[make_patch(
            "rs_dep_rm",
            "test",
            vec![],
            vec![GraphOp::RemoveNode {
                node_id: extra_fn_id,
            }],
        )],
    )
    .graph;
    let dep_restored = rs.project_modules(&dep_removed, &dep_affected).unwrap();
    assert_eq!(dep_restored[0].code, orig_map["consumer"]);

    let movable_id = base
        .find_by_module_and_name("provider", "movable_helper")
        .unwrap()
        .id
        .clone();
    let move_affected = BTreeSet::from([
        "provider".to_string(),
        "consumer".to_string(),
        "extra".to_string(),
    ]);
    let moved = apply_patch_set(
        &base,
        &[make_patch(
            "rs_move",
            "test",
            vec![],
            vec![GraphOp::MoveNode {
                node_id: movable_id.clone(),
                target_module: "extra".to_string(),
                target_file_path: Some("extra.rs".to_string()),
            }],
        )],
    )
    .graph;
    let targeted_mv = rs.project_modules(&moved, &move_affected).unwrap();
    let full_mv = rs.project(&moved).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_mv,
        &full_mv,
        &move_affected,
    );
    let mv_map = to_map(&targeted_mv);
    assert!(!mv_map["provider"].contains("movable_helper"));
    assert!(mv_map["extra"].contains("pub fn movable_helper("));
    assert!(mv_map["consumer"].contains("use crate::extra::movable_helper;"));

    let move_restored = apply_patch_set(
        &moved,
        &[make_patch(
            "rs_move_restore",
            "test",
            vec![],
            vec![GraphOp::MoveNode {
                node_id: movable_id,
                target_module: "provider".to_string(),
                target_file_path: Some("provider.rs".to_string()),
            }],
        )],
    )
    .graph;
    let move_restored_map = to_map(&rs.project_modules(&move_restored, &move_affected).unwrap());
    for module in &move_affected {
        assert_eq!(
            move_restored_map[module], orig_map[module],
            "move restoration mismatch on Rust module {module}"
        );
    }
}

#[test]
fn ts_targeted_vs_full_parity_add_remove_rename_cross_dep_move_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("provider.ts"),
        "/* Provider header */\r\n\r\nexport const BASE = 11;\r\n\r\n/** Shared helper */\r\nexport function shared_scale(x: number): number {\r\n  return x * 4;\r\n}\r\n\r\n/** Movable helper */\r\nexport function movable_helper(x: number): number {\r\n  return x + BASE;\r\n}\r\n",
    )
    .unwrap();
    fs::write(
        root.join("consumer.ts"),
        "/* Consumer header */\n\"use client\";\n\nimport {\n  shared_scale as scaleAlias,\n  movable_helper,\n} from './provider.ts';\n\nexport function callBoth(x: number): number {\n  return scaleAlias(x) + movable_helper(x);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("second_consumer.ts"),
        "/* Second consumer */\n\nimport { shared_scale } from './provider.ts';\n\nexport function callSecond(x: number): number {\n  return shared_scale(x) + 1;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("extra.ts"),
        "/* Extra provider */\n\nexport function extra_bonus(x: number): number {\n  return x + 99;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("untouched_lf.ts"),
        "/* Untouched LF */\n\nexport function keepMe(v: number): number {\n  /* inline */\n  return v + 1;\n}\n/* EOF */\n",
    )
    .unwrap();
    fs::write(
        root.join("untouched_crlf.ts"),
        "/* Untouched CRLF */\r\n\r\nexport function keepCrlf(v: number): number {\r\n  return v + 2;\r\n}\r\n",
    )
    .unwrap();

    let ts = TypeScriptLanguageAdapter;
    let base = ts.ingest(root).unwrap().graph;
    let base_repeat = ts.ingest(root).unwrap().graph;
    assert_eq!(base.merkle_root_hex(), base_repeat.merkle_root_hex());

    let orig_proj = ts.project(&base).unwrap();
    let orig_map = to_map(&orig_proj);

    let add_target = BTreeSet::from(["untouched_lf".to_string()]);
    let probe = "export function ket_bench_probe_334(): number { return 42; }";
    let bound = ts
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "untouched_lf".to_string(),
                target_node_id: None,
                code: probe.to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let added = apply_patch_set(
        &base,
        &[make_patch("ts_add", "test", bound.assumes, bound.ops)],
    )
    .graph;
    let targeted_add = ts.project_modules(&added, &add_target).unwrap();
    let full_add = ts.project(&added).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_add,
        &full_add,
        &add_target,
    );
    assert!(targeted_add[0].code.contains(probe));
    assert!(targeted_add[0].code.contains("/* EOF */"));

    let probe_id = added
        .find_by_module_and_name("untouched_lf", "ket_bench_probe_334")
        .unwrap()
        .id
        .clone();
    let removed = apply_patch_set(
        &added,
        &[make_patch(
            "ts_rm",
            "test",
            vec![],
            vec![GraphOp::RemoveNode { node_id: probe_id }],
        )],
    )
    .graph;
    let targeted_rm = ts.project_modules(&removed, &add_target).unwrap();
    let full_rm = ts.project(&removed).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_rm,
        &full_rm,
        &add_target,
    );
    assert_eq!(targeted_rm[0].code, orig_map["untouched_lf"]);

    let scale_id = base
        .find_by_module_and_name("provider", "shared_scale")
        .unwrap()
        .id
        .clone();
    let rename_affected = BTreeSet::from([
        "provider".to_string(),
        "consumer".to_string(),
        "second_consumer".to_string(),
    ]);
    let renamed = apply_patch_set(
        &base,
        &[make_patch(
            "ts_ren",
            "test",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: scale_id.clone(),
                new_name: "scaledMetric".to_string(),
            }],
        )],
    )
    .graph;
    let targeted_ren = ts.project_modules(&renamed, &rename_affected).unwrap();
    let full_ren = ts.project(&renamed).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_ren,
        &full_ren,
        &rename_affected,
    );
    let ren_map = to_map(&targeted_ren);
    assert!(ren_map["provider"].contains("export function scaledMetric("));
    assert!(ren_map["consumer"].contains("scaledMetric as scaleAlias"));
    assert!(ren_map["second_consumer"].contains("scaledMetric(x)"));

    let ren_restored = apply_patch_set(
        &renamed,
        &[make_patch(
            "ts_ren_restore",
            "test",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: scale_id,
                new_name: "shared_scale".to_string(),
            }],
        )],
    )
    .graph;
    let ren_restored_map = to_map(&ts.project_modules(&ren_restored, &rename_affected).unwrap());
    for module in &rename_affected {
        assert_eq!(ren_restored_map[module], orig_map[module]);
    }

    let dep_affected = BTreeSet::from(["consumer".to_string()]);
    let bound_dep = ts
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "consumer".to_string(),
                target_node_id: None,
                code: "export function useExtra(x: number): number {\n  return extra_bonus(x);\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_dep = apply_patch_set(
        &base,
        &[make_patch(
            "ts_dep",
            "test",
            bound_dep.assumes,
            bound_dep.ops,
        )],
    )
    .graph;
    let targeted_dep = ts.project_modules(&with_dep, &dep_affected).unwrap();
    let full_dep = ts.project(&with_dep).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_dep,
        &full_dep,
        &dep_affected,
    );
    assert!(targeted_dep[0].code.contains("extra_bonus"));
    assert!(targeted_dep[0].code.contains("./extra.ts"));

    let extra_fn_id = with_dep
        .find_by_module_and_name("consumer", "useExtra")
        .unwrap()
        .id
        .clone();
    let dep_removed = apply_patch_set(
        &with_dep,
        &[make_patch(
            "ts_dep_rm",
            "test",
            vec![],
            vec![GraphOp::RemoveNode {
                node_id: extra_fn_id,
            }],
        )],
    )
    .graph;
    let dep_restored = ts.project_modules(&dep_removed, &dep_affected).unwrap();
    assert_eq!(dep_restored[0].code, orig_map["consumer"]);

    let movable_id = base
        .find_by_module_and_name("provider", "movable_helper")
        .unwrap()
        .id
        .clone();
    let move_affected = BTreeSet::from([
        "provider".to_string(),
        "consumer".to_string(),
        "extra".to_string(),
    ]);
    let moved = apply_patch_set(
        &base,
        &[make_patch(
            "ts_move",
            "test",
            vec![],
            vec![GraphOp::MoveNode {
                node_id: movable_id.clone(),
                target_module: "extra".to_string(),
                target_file_path: Some("extra.ts".to_string()),
            }],
        )],
    )
    .graph;
    let targeted_mv = ts.project_modules(&moved, &move_affected).unwrap();
    let full_mv = ts.project(&moved).unwrap();
    assert_targeted_matches_full_and_preserves_untouched(
        &orig_map,
        &targeted_mv,
        &full_mv,
        &move_affected,
    );
    let mv_map = to_map(&targeted_mv);
    assert!(!mv_map["provider"].contains("movable_helper"));
    assert!(mv_map["extra"].contains("export function movable_helper("));
    assert!(mv_map["consumer"].contains("./extra.ts"));

    let move_restored = apply_patch_set(
        &moved,
        &[make_patch(
            "ts_move_restore",
            "test",
            vec![],
            vec![GraphOp::MoveNode {
                node_id: movable_id,
                target_module: "provider".to_string(),
                target_file_path: Some("provider.ts".to_string()),
            }],
        )],
    )
    .graph;
    let move_restored_map = to_map(&ts.project_modules(&move_restored, &move_affected).unwrap());
    for module in &move_affected {
        assert_eq!(
            move_restored_map[module], orig_map[module],
            "move restoration mismatch on TypeScript module {module}"
        );
    }
}
