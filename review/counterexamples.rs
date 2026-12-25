//! Each test passes when the specified failure is reproduced.
//! All workspaces contain only the small fixtures defined here.
use ket_core::{
    apply_patch_set, classify_op_pair, resolve_template, CausalPatch, Contract, GraphOp, KetRepo,
    PairRelation, QueryKind, SemanticGraph, SemanticNode,
};
use ket_daemon::{land_human_lens, open_human_lens, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{fs, process::Command};
use tempfile::{tempdir, TempDir};

fn node(id: &str, body: &str) -> SemanticNode {
    serde_json::from_value(json!({
        "id":id, "name":id, "kind":"function", "module":"m", "body":body,
        "contract":{"signature":"() => number"}
    }))
    .unwrap()
}

fn patch(id: &str, op: GraphOp) -> CausalPatch {
    serde_json::from_value(json!({
        "id":id, "author":id, "intent":id, "baseFrontier":"F0", "mutates":[op]
    }))
    .unwrap()
}

fn edit(id: &str, body: &str) -> GraphOp {
    GraphOp::MutateBody {
        node_id: id.into(),
        new_body: body.into(),
        new_edges: vec![],
    }
}

fn resolution(body: &str) -> CausalPatch {
    patch(
        "R",
        GraphOp::ResolveSuperposition {
            node_id: "x".into(),
            unified_body: body.into(),
            unified_contract: node("x", "").contract,
            unified_edges: vec![],
            supersedes: vec!["A".into(), "B".into()],
        },
    )
}

fn solve(base: &SemanticGraph, ps: &[CausalPatch]) -> KetRepo {
    let mut r = KetRepo::new(base.clone(), vec![]);
    for p in ps {
        r.submit_patch(p.clone());
    }
    r.solve(None);
    r
}

#[test]
fn commuting_resolution_and_fresh_edit_produce_different_bodies() {
    let base = SemanticGraph::new([node("x", "0")]);
    let a = patch("A", edit("x", "1"));
    let b = patch("B", edit("x", "2"));
    let r = resolution("3");
    let c = patch("C", edit("x", "4"));
    assert_eq!(
        classify_op_pair(&r.mutates[0], &c.mutates[0]),
        PairRelation::Commutes
    );
    let ab = solve(&base, &[a.clone(), b.clone(), r.clone(), c.clone()]);
    let ba = solve(&base, &[a, b, c, r]);
    assert_eq!(ab.landed_patches.len(), 4);
    assert_eq!(ba.landed_patches.len(), 4);
    assert_eq!(ab.graph.get_node("x").unwrap().body, "4");
    assert_eq!(ba.graph.get_node("x").unwrap().body, "3");
}

#[test]
fn resolving_x_drops_an_uncontested_edit_to_y_reported_as_landed() {
    let base = SemanticGraph::new([node("x", "0"), node("y", "0")]);
    let mut a = patch("A", edit("x", "1"));
    a.mutates.push(edit("y", "9"));
    let b = patch("B", edit("x", "2"));
    let mut r = solve(&base, &[a, b]);
    assert_eq!(r.active_superpositions.len(), 1);
    r.submit_patch(resolution("3"));
    assert_eq!(r.solve(None).advanced_patch_ids, ["A", "B", "R"]);
    assert_eq!(r.graph.get_node("x").unwrap().body, "3");
    assert_eq!(r.graph.get_node("y").unwrap().body, "0");
}

#[test]
fn partial_advance_commits_a_known_dangling_reference() {
    let base = SemanticGraph::new([node("x", "1"), node("y", "@{z}()"), node("z", "2")]);
    let a = patch(
        "A",
        GraphOp::ChangeContract {
            node_id: "x".into(),
            new_contract: Contract {
                signature: "() => string".into(),
                behavior_tags: vec![],
            },
            new_body: "'1'".into(),
            new_edges: vec![],
        },
    );
    let mut b = patch("B", edit("y", "3"));
    b.assumes.push(base.assume_contract("x").unwrap());
    let mut c = patch(
        "C",
        GraphOp::RemoveNode {
            node_id: "z".into(),
        },
    );
    c.assumes.push(base.assume_contract("y").unwrap());
    let reduced = apply_patch_set(&base, &[a.clone(), c.clone()]);
    assert_eq!(reduced.structural_conflicts.len(), 1);
    let r = solve(&base, &[a, b, c]);
    assert_eq!(r.pending_patches.len(), 1);
    assert_eq!(r.pending_patches[0].id, "B");
    assert_eq!(r.landed_patches.len(), 2);
    let y = r.graph.get_node("y").unwrap();
    assert!(resolve_template(&y.body, &r.graph, Some(y))
        .unwrap_err()
        .contains("Dangling"));
}

#[test]
fn partitioning_bypasses_the_duplicate_name_rule() {
    let base = SemanticGraph::default();
    let mut v = node("v", "2");
    v.name = "u".into();
    let ps = [
        patch(
            "A",
            GraphOp::AddNode {
                node: node("u", "1"),
            },
        ),
        patch("B", GraphOp::AddNode { node: v }),
    ];
    assert_eq!(apply_patch_set(&base, &ps).structural_conflicts.len(), 1);
    let r = solve(&base, &ps);
    assert_eq!(r.landed_patches.len(), 2);
    assert_eq!(r.graph.find_by_name("u").len(), 2);
}

#[test]
fn module_query_is_invalidated_inside_one_frontier() {
    let mut summary = node("summary", "0");
    summary.module = "other".into();
    let base = SemanticGraph::new([summary]);
    let mut a = patch("A", edit("summary", "empty"));
    a.assumes
        .push(base.assume_query(QueryKind::ModuleNodes, "m"));
    let b = patch(
        "B",
        GraphOp::AddNode {
            node: node("x", "1"),
        },
    );
    assert_eq!(
        apply_patch_set(&base, &[a.clone(), b.clone()])
            .causal_conflicts
            .len(),
        1
    );
    let ab = solve(&base, &[a.clone(), b.clone()]);
    let ba = solve(&base, &[b, a.clone()]);
    assert_eq!(ab.landed_patches.len(), 2);
    assert!(ab.graph.check_assumption(&a.assumes[0]).is_err());
    assert_eq!(ba.landed_patches.len(), 1);
    assert_eq!(ba.pending_patches[0].id, "A");
}

const ZERO: &str = "export function f() { return 0; }";
const ONE: &str = "export function f() { return 1; }";
const TWO: &str = "export function f() { return 2; }";

fn reopen(dir: &TempDir) -> KetWorkspaceServer {
    KetWorkspaceServer::new(
        dir.path().join("src"),
        Some(dir.path().join("store")),
        McpProfile::Full,
    )
    .unwrap()
}

fn fixture(src: &str) -> (TempDir, KetWorkspaceServer) {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/m.ts"), src).unwrap();
    let ws = reopen(&dir);
    (dir, ws)
}

fn land(ws: &mut KetWorkspaceServer, actor: &str, symbol: &str, code: &str, queue: bool) -> Value {
    ws.call_tool(
        "ket_land",
        &json!({
            "actorId":actor,"module":"m","symbol":symbol,"code":code,"solve":!queue
        }),
    )
    .unwrap()
}

fn read(ws: &mut KetWorkspaceServer, actor: &str) -> Value {
    ws.call_tool("ket_read", &json!({"actorId":actor,"symbol":"f"}))
        .unwrap()
}

fn export(ws: &KetWorkspaceServer) -> TempDir {
    let output = tempdir().unwrap();
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        output.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    output
}

#[test]
fn two_f0_readers_overwrite_each_other_in_default_mode() {
    let (_d, mut ws) = fixture(ZERO);
    for actor in ["a", "b"] {
        assert_eq!(read(&mut ws, actor)["frontier"], "F0");
    }
    assert_eq!(land(&mut ws, "a", "f", ONE, false)["status"], "collapsed");
    assert_eq!(land(&mut ws, "b", "f", TWO, false)["status"], "collapsed");
    assert_eq!(ws.repo.landed_patches[1].base_frontier, "F1");
    assert!(ws.repo.active_superpositions.is_empty());
    assert_eq!(read(&mut ws, "a")["code"], TWO);
}

#[test]
fn rename_plus_body_edit_conflicts_through_the_real_adapter() {
    let (_d, mut ws) = fixture(ZERO);
    assert_eq!(
        land(&mut ws, "a", "f", "export function g() { return 0; }", true)["status"],
        "queued"
    );
    assert_eq!(
        land(&mut ws, "b", "f", ONE, false)["status"],
        "superposition"
    );
    assert_eq!(ws.repo.frontier_id(), "F0");
}

#[test]
fn replay_turns_two_sequential_commits_into_a_conflict() {
    let (d, mut ws) = fixture(ZERO);
    assert_eq!(land(&mut ws, "a", "f", ONE, false)["status"], "collapsed");
    assert_eq!(read(&mut ws, "b")["code"], ONE);
    assert_eq!(land(&mut ws, "b", "f", TWO, false)["status"], "collapsed");
    assert_eq!(ws.repo.frontier_id(), "F2");
    assert_eq!(ws.log.entries.len(), 2);
    assert!(ws
        .envs
        .materialize_graph(&ws.envs.environments["dev"].patch_ids)
        .unwrap_err()
        .contains("1 superpositions"));
    drop(ws);
    let mut restarted = reopen(&d);
    assert_eq!(restarted.repo.frontier_id(), "F0");
    assert_eq!(read(&mut restarted, "c")["code"], ZERO);
    assert_eq!(restarted.repo.active_superpositions.len(), 1);
}

#[test]
fn checkpoint_changes_the_meaning_of_an_empty_prod_history() {
    let (d, mut ws) = fixture(ZERO);
    assert_eq!(land(&mut ws, "a", "f", ONE, false)["status"], "collapsed");
    let prod = |s: &KetWorkspaceServer| {
        let ids = &s.envs.environments["prod"].patch_ids;
        assert!(ids.is_empty());
        s.envs.materialize_graph(ids).unwrap()
    };
    assert_ne!(prod(&ws), ws.repo.graph);
    ws.persist_all().unwrap();
    drop(ws);
    let after = reopen(&d);
    assert_eq!(prod(&after), after.repo.graph);
    assert!(prod(&after)
        .get_node("fn_m_f")
        .unwrap()
        .body
        .contains("return 1"));
}

#[test]
fn immediate_land_advances_a_queued_patch_without_logging_it() {
    let (d, mut ws) = fixture(ZERO);
    assert_eq!(land(&mut ws, "a", "f", ONE, true)["status"], "queued");
    assert_eq!(
        land(
            &mut ws,
            "b",
            "g",
            "export function g() { return 2; }",
            false
        )["status"],
        "collapsed"
    );
    assert_eq!(ws.repo.landed_patches.len(), 2);
    assert_eq!(read(&mut ws, "a")["code"], ONE);
    assert_eq!(ws.log.entries.len(), 1);
    assert_eq!(ws.log.entries[0].patch.author, "b");
    drop(ws);
    assert_eq!(read(&mut reopen(&d), "a")["code"], ZERO);
}

#[test]
fn excision_marks_a_record_but_keeps_the_code() {
    let (_d, mut ws) = fixture(ZERO);
    assert_eq!(land(&mut ws, "a", "f", ONE, false)["status"], "collapsed");
    let res = ws
        .call_tool("ket_excise_actor", &json!({"actorId":"a"}))
        .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["partition"]["malicious"].as_array().unwrap().len(), 1);
    assert_eq!(read(&mut ws, "b")["code"], ONE);
    assert_eq!(ws.envs.environments["dev"].patch_ids.len(), 1);
}

#[test]
fn a_stale_lens_reverts_an_untouched_sibling() {
    let first = format!("{ZERO}\nexport function g() {{ return 0; }}");
    let (_d, mut ws) = fixture(&first);
    let out = export(&ws);
    assert_eq!(
        land(&mut ws, "agent", "f", ONE, false)["status"],
        "collapsed"
    );
    let file = out.path().join("m.ts");
    let local = fs::read_to_string(&file)
        .unwrap()
        .replace("g() { return 0", "g() { return 2");
    assert!(local.contains("return 2"));
    fs::write(file, local).unwrap();
    let (ids, _, _) = land_human_lens(out.path(), &mut ws, "dev", "edit g").unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(read(&mut ws, "a")["code"], ZERO);
    assert!(ws
        .repo
        .graph
        .get_node("fn_m_g")
        .unwrap()
        .body
        .contains("return 2"));
}

fn evaluate(code: &str, expr: &str) -> String {
    let result = Command::new("node")
        .args([
            "--input-type=module",
            "--eval",
            &format!("{code}\nconsole.log({expr})"),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().into()
}

#[test]
fn opening_without_edits_drops_executable_statements() {
    let source = "export let counter = 0;\ncounter += 1;";
    let (_d, ws) = fixture(source);
    let projected = fs::read_to_string(export(&ws).path().join("m.ts")).unwrap();
    assert_eq!(evaluate(source, "counter"), "1");
    assert_eq!(evaluate(&projected, "counter"), "0");
}

#[test]
fn a_successful_rename_captures_a_local_parameter() {
    let source = "export const tax = 1;\nexport function price(fee = 2) { return tax + fee; }";
    let (_d, mut ws) = fixture(source);
    let before = fs::read_to_string(export(&ws).path().join("m.ts")).unwrap();
    assert_eq!(evaluate(&before, "price()"), "3");
    assert_eq!(
        land(&mut ws, "a", "tax", "export const fee = 1;", false)["status"],
        "collapsed"
    );
    let after = fs::read_to_string(export(&ws).path().join("m.ts")).unwrap();
    assert!(after.contains("return fee + fee;"));
    assert_eq!(evaluate(&after, "price()"), "4");
}

fn check_file(path: &std::path::Path, file: &str) -> (bool, String) {
    let mut cmd = if let Some(tsc) = std::env::var_os("TSC_JS") {
        let mut node = Command::new("node");
        node.arg(tsc);
        node
    } else {
        Command::new(if cfg!(windows) { "tsc.cmd" } else { "tsc" })
    };
    let result = cmd
        .current_dir(path)
        .args([
            "--noEmit",
            "--strict",
            "--skipLibCheck",
            "--allowImportingTsExtensions",
            "--module",
            "NodeNext",
            "--target",
            "ES2023",
            file,
        ])
        .output()
        .expect("Install tsc on PATH or set TSC_JS to typescript/bin/tsc");
    (
        result.status.success(),
        String::from_utf8(result.stdout).unwrap(),
    )
}

fn typecheck(ws: &KetWorkspaceServer) -> (bool, String) {
    check_file(export(ws).path(), "m.ts")
}

#[test]
fn multiline_parameter_change_and_new_caller_land_but_tsc_rejects() {
    let initial = "export function f(\n  x: number\n) { return x; }";
    let changed = initial.replace("number", "string");
    let caller = "export function g() { return f(42); }";
    let (_a, mut wa) = fixture(initial);
    assert_eq!(
        land(&mut wa, "a", "f", &changed, false)["status"],
        "collapsed"
    );
    assert!(typecheck(&wa).0);
    let (_b, mut wb) = fixture(initial);
    assert_eq!(
        land(&mut wb, "b", "g", caller, false)["status"],
        "collapsed"
    );
    assert!(typecheck(&wb).0);

    let (_d, mut ws) = fixture(initial);
    let before = ws.repo.graph.assume_contract("fn_m_f").unwrap();
    assert_eq!(land(&mut ws, "a", "f", &changed, true)["status"], "queued");
    assert_eq!(
        land(&mut ws, "b", "g", caller, false)["status"],
        "collapsed"
    );
    assert_eq!(ws.repo.landed_patches.len(), 2);
    assert!(ws.repo.landed_patches[1].assumes.contains(&before));
    assert!(ws.repo.graph.check_assumption(&before).is_ok());
    let (passed, diagnostic) = typecheck(&ws);
    assert!(!passed && diagnostic.contains("TS2345"), "{diagnostic}");
    println!("{diagnostic}");
}

#[test]
fn a_rename_and_an_edit_commute_but_jointly_capture_a_binding() {
    let src = "export const tax = 1;\nexport function price() { return tax; }";
    let run = |rename: bool, change: bool| {
        let (_d, mut ws) = fixture(src);
        if rename {
            assert_eq!(
                land(&mut ws, "a", "tax", "export const fee = 1;", change)["ok"],
                true
            );
        }
        if change {
            assert_eq!(
                land(
                    &mut ws,
                    "b",
                    "price",
                    "export function price(fee = 2) { return tax + fee; }",
                    false
                )["status"],
                "collapsed"
            );
        }
        if rename && change {
            assert_eq!(ws.repo.landed_patches.len(), 2);
            let a = &ws.repo.landed_patches[0];
            let b = &ws.repo.landed_patches[1];
            for op in &a.mutates {
                for other in &b.mutates {
                    assert_eq!(classify_op_pair(op, other), PairRelation::Commutes);
                }
            }
            assert!(typecheck(&ws).0);
        }
        let result = fs::read_to_string(export(&ws).path().join("m.ts")).unwrap();
        evaluate(&result, "price()")
    };
    assert_eq!(run(false, false), "1");
    assert_eq!(run(true, false), "1");
    assert_eq!(run(false, true), "3");
    assert_eq!(run(true, true), "4");
}

#[test]
fn move_to_empty_module_projects_two_modules_onto_one_file() {
    let (_d, mut ws) = fixture(&format!("{ZERO}\nexport function g() {{ return 2; }}"));
    ws.repo.submit_patch(patch(
        "move",
        GraphOp::MoveNode {
            node_id: "fn_m_g".into(),
            target_module: "n".into(),
        },
    ));
    assert_eq!(ws.repo.solve(None).advanced_patch_ids, ["move"]);
    assert_eq!(ws.repo.graph.get_modules().len(), 2);
    let out = export(&ws);
    assert!(!out.path().join("n.ts").exists());
    let code = fs::read_to_string(out.path().join("m.ts")).unwrap();
    assert!(code.contains("function g("));
    assert!(!code.contains("function f("));
}

#[test]
fn real_sample_loses_its_barrel_module_without_edits() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sample-messy-app/src");
    let store = tempdir().unwrap();
    let ws =
        KetWorkspaceServer::new(&src, Some(store.path().to_owned()), McpProfile::Full).unwrap();
    assert!(check_file(&src, "service.ts").0);
    let out = export(&ws);
    assert!(!out.path().join("index.ts").exists());
    let (passed, diagnostic) = check_file(out.path(), "service.ts");
    assert!(
        !passed && diagnostic.contains("TS2307") && diagnostic.contains("./index.ts"),
        "{diagnostic}"
    );
    println!("{diagnostic}");
}

#[test]
fn reusing_an_old_name_replaces_the_renamed_node() {
    let (_d, mut ws) = fixture(ZERO);
    assert_eq!(
        land(
            &mut ws,
            "a",
            "g",
            "export function g() { return 1; }",
            false
        )["status"],
        "collapsed"
    );
    let id = ws.resolve_symbol_alias("g").unwrap();
    assert_eq!(
        land(
            &mut ws,
            "a",
            "g",
            "export function h() { return 1; }",
            false
        )["status"],
        "collapsed"
    );
    assert_eq!(ws.resolve_symbol_alias("h").unwrap(), id);
    assert!(ws.resolve_symbol_alias("g").is_none());
    assert_eq!(
        land(
            &mut ws,
            "a",
            "g",
            "export function g() { return 2; }",
            false
        )["status"],
        "collapsed"
    );
    assert_eq!(ws.resolve_symbol_alias("g").unwrap(), id);
    assert!(ws.resolve_symbol_alias("h").is_none());
}

#[test]
fn inserting_one_key_marks_an_unchanged_node_dirty() {
    let base = SemanticGraph::new([node("x", "1")]);
    let mut next = base.clone();
    let mut added = node("y", "2");
    added.module = "other".into();
    next.upsert_node(added);
    assert_eq!(base.get_node("x"), next.get_node("x"));
    assert_eq!(
        base.diff_node_ids(&next),
        ["x".into(), "y".into()].into_iter().collect()
    );
    assert_eq!(
        base.dirty_modules(&next),
        ["m".into(), "other".into()].into_iter().collect()
    );
}
