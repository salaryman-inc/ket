//! Integration tests for deterministic, project-configurable canonical projection (`#323`)
//! across `ket-lang`, `ket-lang-rust`, and `ket-lang-ts`.

#![allow(clippy::similar_names)]

use ket_core::{
    BodyOnlyExportPolicy, CanonicalProjectionConfig, CanonicalProjectionOptions,
    CanonicalVisibilityContext, GraphOp, IndentStyle, LineEnding,
    RustTrailingComma, TsArrowParens, TsQuoteStyle,
    TsSemicolons, TsTrailingComma, Witness,
};
use ket_lang::{
    create_default_language_registry, filter_witnesses_for_semantic_diff, nodes_semantically_equal,
    semantic_diff_node_ids, CanonicalProjectionCache, CanonicalProjectionCacheKey,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

#[test]
fn unformatted_direct_node_bodies_format_cleanly_preserve_stored_bytes_and_reingest_without_semantic_change_under_325() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src_repo");
    fs::create_dir_all(&src).unwrap();

    write_file(
        &src,
        "src/math.rs",
        "pub fn compute(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    write_file(
        &src,
        "src/math.ts",
        "export function compute(a: number, b: number): number {\n  return a + b;\n}\n",
    );

    let reg = create_default_language_registry();
    let mut graph = reg.ingest_polyglot_repo(&src).unwrap().graph;

    let rs_node_id = graph
        .find_by_module_and_name("math", "compute")
        .unwrap()
        .id
        .clone();
    let ts_node_id = graph
        .nodes
        .values()
        .find(|n| n.language == "ts" && n.name == "compute")
        .unwrap()
        .id
        .clone();

    let ugly_rs_body = "pub fn compute(a:i32,b:i32)->i32{let sum=a+b;if sum>10{let mut acc=sum*2;for i in 0..3{if i==2{acc+=i;}}return acc+1;}sum-1}";
    let ugly_ts_body = "export function compute(a:number,b:number):number{const cfg={factor:2,offset:1};if(a+b>10){const arr=[a,b,a+b];return arr[2]*cfg.factor+cfg.offset}return a-b;}";

    let rs_bind = reg
        .get_adapter("rs")
        .unwrap()
        .bind_edit(
            &graph,
            &ket_lang::LanguageBindRequest {
                module: "math".to_owned(),
                code: ugly_rs_body.to_owned(),
                target_node_id: Some(rs_node_id.clone()),
                behavior_tags: Vec::new(),
            },
        )
        .unwrap();
    for op in &rs_bind.ops {
        graph.apply_op(op).unwrap();
    }
    let ts_module = graph.get_node(&ts_node_id).unwrap().module.to_string();
    let ts_bind = reg
        .get_adapter("ts")
        .unwrap()
        .bind_edit(
            &graph,
            &ket_lang::LanguageBindRequest {
                module: ts_module,
                code: ugly_ts_body.to_owned(),
                target_node_id: Some(ts_node_id.clone()),
                behavior_tags: Vec::new(),
            },
        )
        .unwrap();
    for op in &ts_bind.ops {
        graph.apply_op(op).unwrap();
    }
    assert_eq!(graph.get_node(&rs_node_id).unwrap().body, ugly_rs_body);
    assert_eq!(graph.get_node(&ts_node_id).unwrap().body, ugly_ts_body);

    let root_before = graph.merkle_root_hex();
    let stored_rs_before = graph.get_node(&rs_node_id).unwrap().body.clone();
    let stored_ts_before = graph.get_node(&ts_node_id).unwrap().body.clone();

    let preserved_dir = tmp.path().join("preserved_out");
    reg.export_polyglot_graph_with_options(
        &graph,
        &preserved_dir,
        &CanonicalProjectionOptions::preserved(),
    )
    .unwrap();
    let preserved_rs = fs::read_to_string(preserved_dir.join("src/math.rs")).unwrap();
    let preserved_ts = fs::read_to_string(preserved_dir.join("src/math.ts")).unwrap();
    assert!(
        preserved_rs.contains(ugly_rs_body),
        "preserved export must keep direct node bytes untouched: {preserved_rs}"
    );
    assert!(
        preserved_ts.contains(ugly_ts_body),
        "preserved export must keep direct node bytes untouched: {preserved_ts}"
    );

    let canonical_dir = tmp.path().join("canonical_out");
    let canonical_opts = CanonicalProjectionOptions::canonical(
        CanonicalProjectionConfig::default(),
        CanonicalVisibilityContext::checkout_standard(),
    )
    .unwrap();
    reg.export_polyglot_graph_with_options(&graph, &canonical_dir, &canonical_opts)
        .unwrap();

    let canonical_rs = fs::read_to_string(canonical_dir.join("src/math.rs")).unwrap();
    let canonical_ts = fs::read_to_string(canonical_dir.join("src/math.ts")).unwrap();

    assert_ne!(canonical_rs, preserved_rs);
    assert_ne!(canonical_ts, preserved_ts);
    assert!(
        canonical_rs.contains("pub fn compute(a: i32, b: i32) -> i32 {\n")
            && canonical_rs.contains("    let sum = a + b;\n")
            && canonical_rs.contains("    if sum > 10 {\n")
            && canonical_rs.contains("        let mut acc = sum * 2;\n")
            && canonical_rs.contains("            if i == 2 {\n")
            && canonical_rs.contains("                acc += i;\n"),
        "Rust canonical output must format nested statements and expressions:\n{canonical_rs}"
    );
    assert!(
        canonical_ts.contains("export function compute(a: number, b: number): number {\n")
            && canonical_ts.contains("  const cfg = { factor: 2, offset: 1 };\n")
            && canonical_ts.contains("  if (a + b > 10) {\n")
            && canonical_ts.contains("    const arr = [a, b, a + b];\n")
            && canonical_ts.contains("    return arr[2] * cfg.factor + cfg.offset;\n"),
        "TypeScript canonical output must format nested statements and expressions:\n{canonical_ts}"
    );

    assert_eq!(graph.merkle_root_hex(), root_before);
    assert_eq!(graph.get_node(&rs_node_id).unwrap().body, stored_rs_before);
    assert_eq!(graph.get_node(&ts_node_id).unwrap().body, stored_ts_before);

    let reingested = reg.ingest_polyglot_repo(&canonical_dir).unwrap().graph;
    let re_rs = reingested.get_node(&rs_node_id).unwrap();
    let re_ts = reingested.get_node(&ts_node_id).unwrap();
    assert!(
        nodes_semantically_equal(&reg, graph.get_node(&rs_node_id).unwrap(), re_rs),
        "Canonical Rust output must re-ingest without a semantic change under #325"
    );
    assert!(
        nodes_semantically_equal(&reg, graph.get_node(&ts_node_id).unwrap(), re_ts),
        "Canonical TS output must re-ingest without a semantic change under #325"
    );

    let partition = semantic_diff_node_ids(&reg, &graph, &reingested);
    assert!(
        partition.semantic_changed.is_empty(),
        "Expected zero semantic diff after canonical re-ingestion, got: {:?}",
        partition.semantic_changed
    );
    assert!(partition.cosmetic_only.contains(&rs_node_id));
    assert!(partition.cosmetic_only.contains(&ts_node_id));

    let witnesses = vec![
        Witness {
            id: "w_rs".to_owned(),
            description: "check rust compute".to_owned(),
            target_nodes: vec![rs_node_id.clone()],
            code: "assert_eq!(compute(6, 6), 27);".to_owned(),
        },
        Witness {
            id: "w_ts".to_owned(),
            description: "check ts compute".to_owned(),
            target_nodes: vec![ts_node_id.clone()],
            code: "if (compute(6, 6) !== 25) throw new Error('fail');".to_owned(),
        },
    ];
    let changed_ids = BTreeSet::from([rs_node_id, ts_node_id]);
    let selected =
        filter_witnesses_for_semantic_diff(&reg, &graph, &reingested, &witnesses, &changed_ids);
    assert!(
        selected.is_empty(),
        "Cosmetic-only canonical formatting must not trigger semantic test reselection: {selected:?}"
    );
}

#[test]
fn reproducibility_idempotence_and_ambient_config_isolation_for_rust_and_ts() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("machine_a/repo");
    let repo_b = tmp.path().join("machine_b/deep/nested/repo");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    let rs_src = "pub fn mix(x:i32,y:i32)->i32{if x>y{x*2+y}else{y*2+x}}\n";
    let ts_src = "export function mix(x:number,y:number):number{if(x>y){return x*2+y}return y*2+x}\n";

    write_file(&repo_a, "src/lib.rs", rs_src);
    write_file(&repo_a, "src/lib.ts", ts_src);
    write_file(&repo_a, "rustfmt.toml", "tab_spaces = 8\nhard_tabs = true\n");
    write_file(&repo_a, ".prettierrc", "{\"tabWidth\": 8, \"semi\": false}\n");
    write_file(&repo_a, "prettier.config.js", "throw new Error('ambient hook executed');\n");
    write_file(&repo_a, ".editorconfig", "[*]\nindent_size = 7\n");

    write_file(&repo_b, "src/lib.rs", rs_src);
    write_file(&repo_b, "src/lib.ts", ts_src);

    let reg_a = create_default_language_registry();
    let reg_b = create_default_language_registry();
    let graph_a = reg_a.ingest_polyglot_repo(&repo_a).unwrap().graph;
    let graph_b = reg_b.ingest_polyglot_repo(&repo_b).unwrap().graph;

    let opts = CanonicalProjectionOptions::canonical(
        CanonicalProjectionConfig::default(),
        CanonicalVisibilityContext::checkout_standard(),
    )
    .unwrap();

    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");
    reg_a
        .export_polyglot_graph_with_options(&graph_a, &out_a, &opts)
        .unwrap();
    reg_b
        .export_polyglot_graph_with_options(&graph_b, &out_b, &opts)
        .unwrap();

    let rs_a = fs::read(out_a.join("src/lib.rs")).unwrap();
    let rs_b = fs::read(out_b.join("src/lib.rs")).unwrap();
    let ts_a = fs::read(out_a.join("src/lib.ts")).unwrap();
    let ts_b = fs::read(out_b.join("src/lib.ts")).unwrap();
    assert_eq!(rs_a, rs_b, "Rust canonical bytes must match across clean machines");
    assert_eq!(ts_a, ts_b, "TS canonical bytes must match across clean machines");

    let reingested = reg_a.ingest_polyglot_repo(&out_a).unwrap().graph;
    let out_second = tmp.path().join("out_second");
    reg_a
        .export_polyglot_graph_with_options(&reingested, &out_second, &opts)
        .unwrap();
    assert_eq!(
        fs::read(out_second.join("src/lib.rs")).unwrap(),
        rs_a,
        "Repeated Rust canonical projection must be byte-identical (idempotent)"
    );
    assert_eq!(
        fs::read(out_second.join("src/lib.ts")).unwrap(),
        ts_a,
        "Repeated TS canonical projection must be byte-identical (idempotent)"
    );
}

#[test]
fn preserves_directives_macros_raw_strings_asi_comments_side_effects_and_distinct_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src_repo");
    fs::create_dir_all(&src).unwrap();

    write_file(
        &src,
        "src/dup-mod.rs",
        r##"#![allow(dead_code)]

/// Preserved doc comment.
#[inline]
pub fn tagged(vals:Vec<Option<i32>>)->(&'static str,&'static str,(usize,)){let raw=r#"keep  two  spaces"#;let mac=stringify!(a + b);let f=|x:i32,y:i32|x+y;let _=f(1,2);(raw,mac,(vals.len(),))}

#[rustfmt::skip]
pub fn skipped() -> i32 {   1+2   }
"##,
    );
    write_file(
        &src,
        "src/dup_mod.rs",
        "pub fn distinct_other(x:i32)->i32{x*3}\n",
    );
    write_file(
        &src,
        "src/app-view.ts",
        "\"use client\";\nimport \"./polyfill\";\n\n/** Preserved JSDoc */\n// @ts-expect-error keep-directive\nexport function render(items:Array<Record<string,number>>):string{const tpl=`keep  spaces ${items.length}`;const sparse=[1,,3];if(sparse.length===0){return\n}return tpl;}\n",
    );
    write_file(
        &src,
        "src/app_view.ts",
        "export function other(n:number):number{return n+1}\n",
    );
    write_file(&src, "src/polyfill.ts", "export const loaded=true;\n");

    let reg = create_default_language_registry();
    let graph = reg.ingest_polyglot_repo(&src).unwrap().graph;

    let out_dir = tmp.path().join("out");
    let opts = CanonicalProjectionOptions::canonical(
        CanonicalProjectionConfig::default(),
        CanonicalVisibilityContext::checkout_standard(),
    )
    .unwrap();
    reg.export_polyglot_graph_with_options(&graph, &out_dir, &opts)
        .unwrap();

    let rs_dash = fs::read_to_string(out_dir.join("src/dup-mod.rs")).unwrap();
    let rs_under = fs::read_to_string(out_dir.join("src/dup_mod.rs")).unwrap();
    assert!(rs_dash.contains("#![allow(dead_code)]"));
    assert!(rs_dash.contains("/// Preserved doc comment."));
    assert!(rs_dash.contains("#[inline]"));
    assert!(rs_dash.contains("Vec<Option<i32>>"));
    assert!(rs_dash.contains(r##"r#"keep  two  spaces"#"##));
    assert!(rs_dash.contains("stringify!(a + b)"));
    assert!(rs_dash.contains("(usize,)"));
    assert!(rs_dash.contains("(vals.len(),)"));
    assert!(rs_dash.contains("pub fn skipped() -> i32 {   1+2   }"));
    assert!(rs_under.contains("pub fn distinct_other(x: i32) -> i32 {\n    x * 3\n}"));

    let ts_dash = fs::read_to_string(out_dir.join("src/app-view.ts")).unwrap();
    let ts_under = fs::read_to_string(out_dir.join("src/app_view.ts")).unwrap();
    assert!(ts_dash.starts_with("\"use client\";\n"));
    assert!(ts_dash.contains("import \"./polyfill\";"));
    assert!(ts_dash.contains("/** Preserved JSDoc */"));
    assert!(ts_dash.contains("// @ts-expect-error keep-directive"));
    assert!(ts_dash.contains("`keep  spaces ${items.length}`"));
    assert!(ts_dash.contains("[1, , 3]") || ts_dash.contains("[1,, 3]"));
    assert!(ts_dash.contains("Array<Record<string, number>>"));
    assert!(ts_under.contains("export function other(n: number): number {\n  return n + 1;\n}"));
}

#[test]
fn configuration_changes_and_cache_reuse_invalidation_across_all_key_dimensions() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src_repo");
    fs::create_dir_all(&src).unwrap();
    write_file(&src, "src/a.rs", "pub fn a(x:i32)->i32{x+1}\n");
    write_file(&src, "src/b.rs", "pub fn b(y:i32)->i32{y*2}\n");
    write_file(
        &src,
        "src/a.ts",
        "export const fnA = (x) => { const msg = \"hi\"; return x + 1; };\n",
    );

    let cache_path = tmp.path().join("canonical-projection.json");
    let mut reg = create_default_language_registry();
    reg.set_canonical_projection_cache(Arc::new(CanonicalProjectionCache::open(
        cache_path.clone(),
        false,
    )));
    let mut graph = reg.ingest_polyglot_repo(&src).unwrap().graph;

    let default_cfg = CanonicalProjectionConfig::default();
    let pub_vis = CanonicalVisibilityContext::public(BodyOnlyExportPolicy::ContractStubs);
    let opts1 = CanonicalProjectionOptions::canonical(default_cfg.clone(), pub_vis.clone()).unwrap();

    let out1 = tmp.path().join("out1");
    reg.export_polyglot_graph_with_options(&graph, &out1, &opts1)
        .unwrap();
    let stats_after_first = reg.canonical_projection_cache().stats();
    assert_eq!(stats_after_first.backend_invocations, 3);
    assert_eq!(stats_after_first.hits, 0);

    let out2 = tmp.path().join("out2");
    reg.export_polyglot_graph_with_options(&graph, &out2, &opts1)
        .unwrap();
    let stats_after_second = reg.canonical_projection_cache().stats();
    assert_eq!(
        stats_after_second.backend_invocations, 3,
        "Unchanged modules must reuse canonical cache with zero new formatter calls"
    );
    assert_eq!(stats_after_second.hits, 3);

    let mut reg_reopened = create_default_language_registry();
    reg_reopened.set_canonical_projection_cache(Arc::new(CanonicalProjectionCache::open(
        cache_path,
        true,
    )));
    let out_reopened = tmp.path().join("out_reopened");
    reg_reopened
        .export_polyglot_graph_with_options(&graph, &out_reopened, &opts1)
        .unwrap();
    assert_eq!(
        reg_reopened.canonical_projection_cache().stats().backend_invocations,
        0,
        "Persisted public canonical cache entries must survive reopen"
    );
    assert_eq!(reg_reopened.canonical_projection_cache().stats().hits, 3);

    let mut alt_cfg = default_cfg.clone();
    alt_cfg.rust.indent_style = IndentStyle::Tabs;
    alt_cfg.rust.line_ending = LineEnding::Crlf;
    alt_cfg.rust.trailing_comma = RustTrailingComma::Always;
    alt_cfg.typescript.semicolons = TsSemicolons::AsNeeded;
    alt_cfg.typescript.quote_style = TsQuoteStyle::Single;
    alt_cfg.typescript.arrow_parens = TsArrowParens::Avoid;
    alt_cfg.typescript.trailing_comma = TsTrailingComma::None;
    let opts_alt = CanonicalProjectionOptions::canonical(alt_cfg, pub_vis).unwrap();
    let out_alt = tmp.path().join("out_alt");
    reg.export_polyglot_graph_with_options(&graph, &out_alt, &opts_alt)
        .unwrap();
    let stats_after_cfg = reg.canonical_projection_cache().stats();
    assert_eq!(
        stats_after_cfg.backend_invocations, 6,
        "Configuration changes must invalidate cached canonical outputs"
    );
    let alt_rs = fs::read_to_string(out_alt.join("src/a.rs")).unwrap();
    let alt_ts = fs::read_to_string(out_alt.join("src/a.ts")).unwrap();
    assert!(alt_rs.contains("\tx + 1\r\n"), "{alt_rs}");
    assert!(alt_ts.contains("x => {"), "{alt_ts}");
    assert!(alt_ts.contains("'hi'"), "{alt_ts}");

    let omit_vis = CanonicalVisibilityContext::public(BodyOnlyExportPolicy::Omit);
    let opts_vis = CanonicalProjectionOptions::canonical(default_cfg.clone(), omit_vis).unwrap();
    let out_vis = tmp.path().join("out_vis");
    reg.export_polyglot_graph_with_options(&graph, &out_vis, &opts_vis)
        .unwrap();
    assert_eq!(
        reg.canonical_projection_cache().stats().backend_invocations,
        9,
        "Visibility context change must use a distinct cache key"
    );

    let a_id = graph.find_by_module_and_name("a", "a").unwrap().id.clone();
    graph
        .apply_op(&GraphOp::MutateBody {
            node_id: a_id,
            new_body: "pub fn a(x:i32)->i32{x+99}".to_owned(),
            new_edges: Vec::new(),
            new_symbol_spans: Some(Vec::new()),
            new_blob_ref: None,
        })
        .unwrap();
    let out_edited = tmp.path().join("out_edited");
    reg.export_polyglot_graph_with_options(&graph, &out_edited, &opts1)
        .unwrap();
    assert_eq!(
        reg.canonical_projection_cache().stats().backend_invocations,
        10,
        "Editing only src/a.rs must invalidate only src/a.rs while src/b.rs and src/a.ts hit cache"
    );

    let synthetic_key = CanonicalProjectionCacheKey {
        rendered_input_sha512: "11".repeat(64),
        language: "rs".to_owned(),
        file_path: "src/a.rs".to_owned(),
        config_digest: default_cfg.effective_config_digest("rs").unwrap(),
        plugin_version: "2.0.0:otherpin".to_owned(),
        formatter_backend: "builtin".to_owned(),
        formatter_version: "ket-rust-fmt-v1".to_owned(),
        visibility_context: "public:contract-stubs".to_owned(),
    };
    assert!(
        reg.canonical_projection_cache().get(&synthetic_key).is_none(),
        "Different plugin version/pin must miss cache"
    );
}

#[cfg(unix)]
#[test]
fn pinned_external_backends_trust_boundary_upgrade_mismatch_and_unavailable_failures() {
    use ket_core::{RustFormatterBackend, SemanticGraph, TsFormatterBackend};
    use std::os::unix::fs::PermissionsExt;

    if !ket_lang::probe_sandbox_capabilities().full_isolation() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src_repo");
    let bin_dir = tmp.path().join("pinned_bin");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    write_file(&src, "src/lib.rs", "pub fn val(x:i32)->i32{x+1}\n");
    write_file(&src, "src/lib.ts", "export function val(x:number):number{return x+1;}\n");
    write_file(&src, "rustfmt.toml", "tab_spaces = 9\n");
    write_file(&src, ".prettierrc", "{\"tabWidth\": 9}\n");

    let write_exe = |name: &str, script: &str| {
        let p = bin_dir.join(name);
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };

    let fake_rustfmt_v1 = write_exe(
        "fake-rustfmt-v1",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "rustfmt 1.9.0-stable (test-v1)"
  exit 0
fi
if [ -f rustfmt.toml ] || [ -f .rustfmt.toml ]; then
  echo "ambient rustfmt config leaked" >&2
  exit 42
fi
case "$*" in
  *"--config-path"*"--edition 2021"*"--emit stdout"*) ;;
  *) echo "missing explicit rustfmt flags: $*" >&2; exit 43 ;;
esac
cat >/dev/null
printf 'pub fn val(x: i32) -> i32 {\n    /* v1 */ x + 1\n}\n'
"#,
    );

    let fake_rustfmt_v2 = write_exe(
        "fake-rustfmt-v2",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "rustfmt 1.10.0-stable (test-v2)"
  exit 0
fi
cat >/dev/null
printf 'pub fn val(x: i32) -> i32 {\n    /* v2 */ x + 1\n}\n'
"#,
    );

    let fake_prettier_v1 = write_exe(
        "fake-prettier-v1",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "3.5.3"
  exit 0
fi
if [ -f .prettierrc ] || [ -f package.json ]; then
  echo "ambient prettier config leaked" >&2
  exit 52
fi
case "$*" in
  *"--no-config"*"--no-editorconfig"*"--ignore-path"*"--stdin-filepath"*) ;;
  *) echo "missing isolated prettier flags: $*" >&2; exit 53 ;;
esac
cat >/dev/null
printf 'export function val(x: number): number {\n  /* prettier-v1 */ return x + 1;\n}\n'
"#,
    );

    let failing_rustfmt = write_exe(
        "failing-rustfmt",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "rustfmt 1.9.0-stable (failing)"
  exit 0
fi
echo "simulated formatter crash" >&2
exit 19
"#,
    );

    let reg = create_default_language_registry();
    let graph = reg.ingest_polyglot_repo(&src).unwrap().graph;
    let merkle_before = graph.merkle_root_hex();
    let rs_node = graph.find_by_module_and_name("lib", "val").unwrap().clone();

    let mut cfg = CanonicalProjectionConfig::default();
    cfg.rust.backend = RustFormatterBackend::Rustfmt;
    cfg.rust.backend_version = Some("1.9.0-stable".to_owned());
    cfg.rust.backend_path = Some(fake_rustfmt_v1.to_string_lossy().into_owned());
    cfg.rust.backend_sha512 = Some(ket_lang::sha512_hex(&fs::read(&fake_rustfmt_v1).unwrap()));
    cfg.typescript.backend = TsFormatterBackend::Prettier;
    cfg.typescript.backend_version = Some("3.5.3".to_owned());
    cfg.typescript.backend_path = Some(fake_prettier_v1.to_string_lossy().into_owned());
    cfg.typescript.backend_sha512 =
        Some(ket_lang::sha512_hex(&fs::read(&fake_prettier_v1).unwrap()));
    cfg.typescript.quote_style = TsQuoteStyle::Double;

    let opts_v1 = CanonicalProjectionOptions::canonical(
        cfg.clone(),
        CanonicalVisibilityContext::checkout_standard(),
    )
    .unwrap();

    let out_v1 = tmp.path().join("ext_v1");
    reg.export_polyglot_graph_with_options(&graph, &out_v1, &opts_v1)
        .unwrap();
    assert!(fs::read_to_string(out_v1.join("src/lib.rs"))
        .unwrap()
        .contains("/* v1 */"));
    assert!(fs::read_to_string(out_v1.join("src/lib.ts"))
        .unwrap()
        .contains("/* prettier-v1 */"));
    assert_eq!(reg.canonical_projection_cache().stats().backend_invocations, 2);

    let out_v1_cached = tmp.path().join("ext_v1_cached");
    reg.export_polyglot_graph_with_options(&graph, &out_v1_cached, &opts_v1)
        .unwrap();
    assert_eq!(
        reg.canonical_projection_cache().stats().backend_invocations,
        2,
        "Pinned external backend output must hit canonical cache on repeat"
    );

    let mut upgraded_cfg = cfg.clone();
    upgraded_cfg.rust.backend_version = Some("1.10.0-stable".to_owned());
    upgraded_cfg.rust.backend_path = Some(fake_rustfmt_v2.to_string_lossy().into_owned());
    upgraded_cfg.rust.backend_sha512 =
        Some(ket_lang::sha512_hex(&fs::read(&fake_rustfmt_v2).unwrap()));
    let opts_v2 = CanonicalProjectionOptions::canonical(
        upgraded_cfg,
        CanonicalVisibilityContext::checkout_standard(),
    )
    .unwrap();
    let out_v2 = tmp.path().join("ext_v2");
    reg.export_polyglot_graph_with_options(&graph, &out_v2, &opts_v2)
        .unwrap();
    assert!(fs::read_to_string(out_v2.join("src/lib.rs"))
        .unwrap()
        .contains("/* v2 */"));
    assert_eq!(
        reg.canonical_projection_cache().stats().backend_invocations,
        3,
        "Upgrading Rust formatter must invalidate only Rust while TS remains cached"
    );
    assert_eq!(graph.merkle_root_hex(), merkle_before);
    assert_eq!(
        graph.find_by_module_and_name("lib", "val").unwrap().body,
        rs_node.body
    );

    let mut mismatch_cfg = cfg.clone();
    mismatch_cfg.rust.backend_version = Some("9.9.9-stable".to_owned());
    let mismatch_err = reg
        .export_polyglot_graph_with_options(
            &graph,
            &tmp.path().join("mismatch_out"),
            &CanonicalProjectionOptions::canonical(
                mismatch_cfg,
                CanonicalVisibilityContext::checkout_standard(),
            )
            .unwrap(),
        )
        .unwrap_err();
    assert!(
        mismatch_err.contains("version mismatch"),
        "Expected version mismatch error, got: {mismatch_err}"
    );

    let mut missing_cfg = cfg.clone();
    missing_cfg.rust.backend_path = Some(tmp.path().join("no-such-rustfmt").to_string_lossy().into_owned());
    missing_cfg.rust.backend_sha512 = None;
    let missing_out = tmp.path().join("missing_out");
    let missing_err = reg
        .export_polyglot_graph_with_options(
            &graph,
            &missing_out,
            &CanonicalProjectionOptions::canonical(
                missing_cfg,
                CanonicalVisibilityContext::checkout_standard(),
            )
            .unwrap(),
        )
        .unwrap_err();
    assert!(
        missing_err.contains("unavailable"),
        "Expected clear unavailable backend error, got: {missing_err}"
    );
    assert!(
        !missing_out.join("src/lib.rs").exists() && !missing_out.join("src/lib.ts").exists(),
        "Unavailable formatter must not emit partial output"
    );

    let mut crash_cfg = cfg;
    crash_cfg.rust.backend_path = Some(failing_rustfmt.to_string_lossy().into_owned());
    crash_cfg.rust.backend_sha512 = None;
    let crash_out = tmp.path().join("crash_out");
    let crash_err = reg
        .export_polyglot_graph_with_options(
            &graph,
            &crash_out,
            &CanonicalProjectionOptions::canonical(
                crash_cfg,
                CanonicalVisibilityContext::checkout_standard(),
            )
            .unwrap(),
        )
        .unwrap_err();
    assert!(
        crash_err.contains("simulated formatter crash") || crash_err.contains("failed"),
        "Expected clear failure diagnostic, got: {crash_err}"
    );
    assert!(
        !crash_out.join("src/lib.rs").exists() && !crash_out.join("src/lib.ts").exists(),
        "Formatter failure must not mutate or leave partial files"
    );

    let preserved_out = tmp.path().join("preserved_still_works");
    reg.export_polyglot_graph_with_options(
        &graph,
        &preserved_out,
        &CanonicalProjectionOptions::preserved(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(preserved_out.join("src/lib.rs")).unwrap(),
        "pub fn val(x:i32)->i32{x+1}\n"
    );
    let _: SemanticGraph = reg.ingest_polyglot_repo(&preserved_out).unwrap().graph;
}
