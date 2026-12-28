use ket_core::{GraphOp, NodeKind};
use ket_daemon::{
    check_lens_edit_offline, dry_check_human_lens, human_lens_status, init_ket_workspace_in,
    land_human_lens, land_human_lens_detailed, load_lens_conflicts_sidecar, open_human_lens,
    refresh_lens_conflicts_sidecar, sync_human_lens, update_lens_conflicts_sidecar,
    ConcurrentChangeKind, KetWorkspaceServer, LensCheckEditRequest, LensLandStatus,
    LocalLensManifest, McpProfile,
};
use ket_lang::verify_ts_syntax_and_witnesses;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

const SOURCE: &str = "export function a() { return 1; }\n\nexport function b() { return 2; }\n";

fn server(dir: &Path) -> KetWorkspaceServer {
    let mut ws = KetWorkspaceServer::new(dir.join("project"), None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn open(ws: &KetWorkspaceServer) -> TempDir {
    let lens = tempdir().unwrap();
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    lens
}

fn setup(extra: &[(&str, &str)]) -> (TempDir, KetWorkspaceServer, TempDir) {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.ts"), SOURCE).unwrap();
    for (path, text) in extra {
        fs::write(root.join(path), text).unwrap();
    }
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let ws = server(tmp.path());
    let lens = open(&ws);
    (tmp, ws, lens)
}

fn land(ws: &mut KetWorkspaceServer, lens: &TempDir) -> Vec<String> {
    let (patches, processed, frontier) = land_human_lens(lens.path(), ws, "dev", "edit").unwrap();
    assert_eq!(frontier, ws.repo.frontier_id());
    assert_eq!(processed.is_empty(), patches.is_empty());
    processed
}

fn sync(ws: &KetWorkspaceServer, lens: &TempDir) -> (Vec<String>, Vec<String>) {
    sync_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap()
}

fn manifest(lens: &TempDir) -> LocalLensManifest {
    serde_json::from_slice(&fs::read(lens.path().join(".ket-lens/manifest.json")).unwrap()).unwrap()
}

#[test]
fn sequential_lands_refresh_manifest_and_diff_only_new_edits_after_restart() {
    let (root, mut ws, lens) = setup(&[]);
    let path = lens.path().join("m.ts");
    let old = manifest(&lens);
    let first = SOURCE.replace("return 1", "return 10");
    fs::write(&path, &first).unwrap();
    assert_eq!(land(&mut ws, &lens), ["m.ts"]);
    let next = manifest(&lens);
    assert_eq!(next.base_frontier, ws.repo.frontier_id());
    assert_ne!(next.file_hashes, old.file_hashes);
    assert_ne!(next.base_file_nodes, old.base_file_nodes);
    ws.persist_all().unwrap();
    drop(ws);
    let mut ws = server(root.path());
    assert!(land(&mut ws, &lens).is_empty());
    assert_eq!(ws.log.entries.len(), 1);
    fs::write(path, first.replace("return 2", "return 20")).unwrap();
    assert_eq!(land(&mut ws, &lens), ["m.ts"]);
    let ops = &ws.log.entries.last().unwrap().patch.mutates;
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].target_node_id(), "fn_m_b");
}

#[test]
fn assets_round_trip_through_two_lenses_including_binary_and_tombstones() {
    let (root, mut ws, local) = setup(&[("package.json", "{}"), ("a.css", "body {}")]);
    let peer = open(&ws);
    let assets: &[(&str, &[u8])] = &[
        ("package.json", b"{\"name\":\"@{example}\"}\r\n"),
        ("a.css", b"body { color: cyan; }\n"),
        ("tsconfig.json", b"{ }"),
        ("page.mdx", b"# Hi\n\n@@{x}\n"),
        ("Cargo.toml", b"[package]\n"),
        ("image.png", &[137, 80, 78, 71, 0, 254, 255]),
    ];
    for (rel, bytes) in assets {
        fs::write(local.path().join(rel), bytes).unwrap();
    }
    assert_eq!(land(&mut ws, &local).len(), assets.len());
    assert!(land(&mut ws, &local).is_empty());
    for pair in ws.log.entries.windows(2) {
        assert!(pair[1].patch.parents.contains(&pair[0].patch.id));
    }
    assert_eq!(
        ws.log
            .entries
            .iter()
            .filter(|e| matches!(e.patch.mutates[0], GraphOp::MutateBody { .. }))
            .count(),
        2
    );
    ws.persist_all().unwrap();
    drop(ws);
    let mut ws = server(root.path());
    assert_eq!(sync(&ws, &peer).0.len(), assets.len());
    let fresh = open(&ws);
    for (rel, bytes) in assets {
        assert_eq!(fs::read(peer.path().join(rel)).unwrap(), *bytes);
        assert_eq!(fs::read(fresh.path().join(rel)).unwrap(), *bytes);
        assert_eq!(manifest(&peer).base_file_nodes[*rel].len(), 1);
    }
    fs::write(local.path().join("image.png"), [0, 255, 2]).unwrap();
    assert_eq!(land(&mut ws, &local), ["image.png"]);
    sync(&ws, &peer);
    assert_eq!(
        fs::read(peer.path().join("image.png")).unwrap(),
        [0, 255, 2]
    );
    fs::write(peer.path().join("page.mdx"), "wip").unwrap();
    for (rel, _) in assets {
        fs::remove_file(local.path().join(rel)).unwrap();
    }
    assert_eq!(land(&mut ws, &local).len(), assets.len());
    assert!(ws
        .repo
        .graph
        .nodes
        .values()
        .all(|n| n.kind != NodeKind::Asset));
    assert_eq!(sync(&ws, &peer).1, ["page.mdx"]);
    assert_eq!(fs::read(peer.path().join("page.mdx")).unwrap(), b"wip");
    assert!(!peer.path().join("package.json").exists());
    fs::write(local.path().join("package.json"), "{}").unwrap();
    assert_eq!(land(&mut ws, &local), ["package.json"]);
    assert!(land(&mut ws, &local).is_empty());
}

#[test]
fn sync_merges_siblings_preserves_local_edits_and_deletions_then_lands_only_local_changes() {
    let (_root, mut ws, local) = setup(&[
        ("gone.ts", "export const gone = 1;"),
        ("removed.ts", "export const removed = 2;"),
    ]);
    let peer = open(&ws);
    let path = local.path().join("m.ts");
    let dirty = format!(
        "// local note\n{}// keep me\n",
        SOURCE.replace("return 1", "return 10")
    );
    fs::write(&path, dirty).unwrap();
    fs::remove_file(local.path().join("removed.ts")).unwrap();
    fs::remove_file(peer.path().join("gone.ts")).unwrap();
    let incoming = SOURCE.replace("return 2", "return 22");
    fs::write(peer.path().join("m.ts"), &incoming).unwrap();
    land(&mut ws, &peer);
    let (updated, preserved) = sync(&ws, &local);
    assert_eq!(updated, ["gone.ts", "m.ts"]);
    assert_eq!(preserved, ["m.ts", "removed.ts"]);
    assert!(!local.path().join("gone.ts").exists());
    assert!(!local.path().join("removed.ts").exists());
    assert!(!manifest(&local).file_hashes.contains_key("gone.ts"));
    let merged = fs::read_to_string(&path).unwrap();
    for expected in ["// local note", "return 10", "return 22", "// keep me"] {
        assert!(merged.contains(expected), "{merged}");
    }
    assert!(sync(&ws, &local).0.is_empty());
    assert_eq!(land(&mut ws, &local), ["m.ts", "removed.ts"]);
    assert_eq!(ws.log.entries[2].patch.mutates.len(), 1);
    assert_eq!(
        ws.log.entries[2].patch.mutates[0].target_node_id(),
        "fn_m_a"
    );
    assert!(land(&mut ws, &local).is_empty());
}

#[test]
fn repeated_sync_preserves_overlap_and_local_additions_while_updating_clean_symbols() {
    let (_root, mut ws, local) = setup(&[]);
    let peer = open(&ws);
    let path = local.path().join("m.ts");
    fs::write(
        &path,
        format!(
            "{}export const mine = 1;\n",
            SOURCE.replace("return 1", "return 10")
        ),
    )
    .unwrap();
    for i in [3, 4] {
        let remote = format!(
            "{}export const theirs = {i};\n",
            SOURCE
                .replace("return 1", "return 11")
                .replace("return 2", &format!("return {i}"))
        );
        fs::write(peer.path().join("m.ts"), remote).unwrap();
        land(&mut ws, &peer);
        sync(&ws, &local);
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("return 10"));
        assert!(content.contains("mine = 1"));
        assert!(content.contains(&format!("return {i}")));
        assert!(content.contains(&format!("theirs = {i}")));
        assert_eq!(content.matches("theirs").count(), 1);
    }
}

#[test]
fn move_to_new_module_retains_identity_edges_and_updates_projected_imports() {
    let (_root, mut ws, lens) = setup(&[(
        "entry.ts",
        "import { a } from './m';\nexport function call() { return a(); }\n",
    )]);
    let prior = ws
        .repo
        .graph
        .get_node("fn_entry_call")
        .unwrap()
        .edges
        .clone();
    assert!(prior.iter().any(|e| e.to == "fn_m_a"));
    fs::write(
        lens.path().join("m.ts"),
        "export function b() { return 2; }\n",
    )
    .unwrap();
    fs::write(
        lens.path().join("new.ts"),
        "export function a() { return 1; }\n",
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens), ["m.ts", "new.ts"]);
    assert!(
        matches!(&ws.log.entries[0].patch.mutates[..],[GraphOp::MoveNode{node_id,target_module,target_file_path}] if node_id=="fn_m_a" && target_module=="new" && target_file_path.as_deref()==Some("new.ts"))
    );
    assert_eq!(ws.repo.graph.get_node("fn_m_a").unwrap().module, "new");
    assert_eq!(
        ws.repo.graph.get_node("fn_entry_call").unwrap().edges,
        prior
    );
    assert!(fs::read_to_string(lens.path().join("entry.ts"))
        .unwrap()
        .contains("./new"));
    assert!(land(&mut ws, &lens).is_empty());
}

#[test]
fn move_and_edit_from_a_deleted_file_preserves_identity_in_an_existing_module() {
    let (_root, mut ws, lens) = setup(&[("old.ts", "export function work() { return 9; }")]);
    fs::remove_file(lens.path().join("old.ts")).unwrap();
    fs::write(
        lens.path().join("m.ts"),
        format!("{SOURCE}\nexport function work() {{ return 42; }}\n"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens), ["m.ts", "old.ts"]);
    let ops = &ws.log.entries[0].patch.mutates;
    assert!(matches!(
        &ops[..],
        [GraphOp::MoveNode { .. }, GraphOp::MutateBody { .. }]
    ));
    let node = ws.repo.graph.get_node("fn_old_work").unwrap();
    assert_eq!(node.module, "m");
    assert_eq!(node.file_path.as_deref(), Some("m.ts"));
    assert!(node.body.contains("return 42"));
    assert!(!manifest(&lens).base_file_nodes.contains_key("old.ts"));
    assert!(land(&mut ws, &lens).is_empty());
}

#[test]
fn rejected_landing_keeps_the_old_base_and_ignored_files_stay_untracked() {
    let (_root, mut ws, lens) = setup(&[]);
    fs::write(lens.path().join(".ketignore"), "ignored.*\n").unwrap();
    fs::write(lens.path().join("ignored.bin"), [0, 255]).unwrap();
    fs::create_dir(lens.path().join("node_modules")).unwrap();
    fs::write(lens.path().join("node_modules/test.json"), "{}").unwrap();
    assert!(land_human_lens(lens.path(), &mut ws, "unknown", "oops").is_err());
    assert_eq!(manifest(&lens).base_frontier, "F0");
    assert_eq!(human_lens_status(lens.path()).unwrap().1.len(), 1);
    assert_eq!(land(&mut ws, &lens), [".ketignore"]);
}

#[test]
fn lens_projection_and_graph_op_ingress_block_ntfs_path_bypasses() {
    use ket_core::NodeProjection;
    use ket_lang::asset_node;
    use serde_json::json;

    let (_root, mut ws, lens) = setup(&[]);
    let bypasses = [
        ".ket./config.json",
        ".git /hooks/post-checkout",
        "foo::$DATA",
        "CON",
        "NUL.txt",
        "COM1",
        "KET~1/config.json",
        "GIT~1/hooks/post-checkout",
        "src\\lib.ts",
        "src/bad\0file.ts",
    ];

    for bad in bypasses {
        let mut tampered = ws.repo.graph.clone();
        tampered.upsert_node(asset_node(bad, b"tampered"));
        let fresh_dir = tempfile::tempdir().unwrap();
        assert!(
            open_human_lens(&ws.registry, &tampered, fresh_dir.path(), "F1").is_err(),
            "open_human_lens should reject '{bad}'"
        );
        assert!(
            sync_human_lens(&ws.registry, &tampered, lens.path(), "F1").is_err(),
            "sync_human_lens should reject '{bad}'"
        );

        let edit_err = ws.call_tool(
            "ket_edit",
            &json!({
                "actorId": "dev",
                "language": "asset",
                "module": bad,
                "code": "tampered",
                "intent": "bad asset"
            }),
        );
        assert!(edit_err.is_err(), "ket_edit asset should reject '{bad}'");

        let check_err = ws.call_tool(
            "ket_check",
            &json!({
                "actorId": "dev",
                "language": "asset",
                "module": bad,
                "code": "tampered"
            }),
        );
        assert!(check_err.is_err(), "ket_check asset should reject '{bad}'");

        let add_err = ws.land_ops_patch(
            "dev",
            "bad add",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::AddNode {
                node: asset_node(bad, b"tampered"),
            }],
        );
        assert!(add_err.is_err(), "land_ops AddNode should reject '{bad}'");

        let move_err = ws.land_ops_patch(
            "dev",
            "bad move",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MoveNode {
                node_id: "fn_m_a".into(),
                target_module: bad.into(),
                target_file_path: None,
            }],
        );
        assert!(move_err.is_err(), "land_ops MoveNode should reject '{bad}'");

        let move_path_err = ws.land_ops_patch(
            "dev",
            "bad move file path",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MoveNode {
                node_id: "fn_m_a".into(),
                target_module: "safe_mod".into(),
                target_file_path: Some(bad.into()),
            }],
        );
        assert!(
            move_path_err.is_err(),
            "land_ops MoveNode target_file_path should reject '{bad}'"
        );

        let proj_err = ws.land_ops_patch(
            "dev",
            "bad projection",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::SetProjection {
                node_id: "fn_m_a".into(),
                projection: NodeProjection {
                    file_path: Some(bad.into()),
                    directive: None,
                    order_rank: None,
                    leading_trivia: None,
                    exported: true,
                    is_default_export: false,
                    external_imports: vec![],
                },
            }],
        );
        assert!(
            proj_err.is_err(),
            "land_ops SetProjection should reject '{bad}'"
        );
    }
}

#[test]
fn overlapping_lens_sync_preserves_symbol_base_and_raises_superposition_on_land() {
    let (_root, mut ws, lens_a) = setup(&[]);
    let lens_b = open(&ws);

    let a_edit = SOURCE
        .replace("return 1", "return 10")
        .replace("return 2", "return 22");
    fs::write(lens_a.path().join("m.ts"), &a_edit).unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);
    assert_eq!(ws.repo.frontier_id(), "F1");

    let b_edit = SOURCE.replace("return 1", "return 20");
    fs::write(lens_b.path().join("m.ts"), &b_edit).unwrap();
    let (updated, preserved) = sync(&ws, &lens_b);
    assert_eq!(updated, ["m.ts"]);
    assert_eq!(preserved, ["m.ts"]);

    let on_disk = fs::read_to_string(lens_b.path().join("m.ts")).unwrap();
    assert!(on_disk.contains("return 20"), "{on_disk}");
    assert!(on_disk.contains("return 22"), "{on_disk}");

    let m = manifest(&lens_b);
    assert_eq!(m.base_frontier, "F1");
    assert_eq!(
        m.preserved_node_bases
            .get("fn_m_a")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );
    assert!(!m.preserved_node_bases.contains_key("fn_m_b"));
    assert!(m.preserved_file_bases.is_empty());

    let dry = dry_check_human_lens(lens_b.path(), &ws, Some("dev"), true).unwrap();
    assert!(!dry.ok);
    assert_eq!(dry.prospective_superpositions.len(), 1);
    assert_eq!(dry.prospective_superpositions[0].node_id, "fn_m_a");
    assert_eq!(dry.prospective_superpositions[0].symbol, "m::a");
    assert!(ws.repo.active_superpositions.is_empty());

    let err = land_human_lens(lens_b.path(), &mut ws, "dev", "concurrent edit on a").unwrap_err();
    assert!(
        err.contains("Superposition")
            && err.contains("m::a")
            && err.contains("fn_m_a")
            && err.contains("ket diff a")
            && err.contains("ket resolve a --from-lens"),
        "{err}"
    );
    assert!(!err.contains("did not advance"), "{err}");
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    let sup = &ws.repo.active_superpositions[0];
    assert_eq!(sup.node_id, "fn_m_a");
    assert!(sup.base.body.contains("return 1"), "{}", sup.base.body);
    assert_eq!(sup.variants.len(), 2);
    assert!(sup.variants.iter().any(|v| v.body.contains("return 10")));
    assert!(sup.variants.iter().any(|v| v.body.contains("return 20")));
    assert!(ws.repo.graph.get_node("fn_m_a").unwrap().body.contains("return 10"));
}

#[test]
fn repeated_syncs_retain_original_f0_base_across_restart_and_mixed_land() {
    let (root, mut ws, lens_a) = setup(&[]);
    let lens_b = open(&ws);

    fs::write(
        lens_b.path().join("m.ts"),
        SOURCE.replace("return 1", "return 99"),
    )
    .unwrap();

    fs::write(
        lens_a.path().join("m.ts"),
        SOURCE
            .replace("return 1", "return 11")
            .replace("return 2", "return 21"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);
    sync(&ws, &lens_b);
    assert_eq!(manifest(&lens_b).base_frontier, "F1");
    assert_eq!(
        manifest(&lens_b).preserved_node_bases["fn_m_a"].base_frontier,
        "F0"
    );

    fs::write(
        lens_a.path().join("m.ts"),
        SOURCE
            .replace("return 1", "return 12")
            .replace("return 2", "return 22"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);
    sync(&ws, &lens_b);
    assert_eq!(manifest(&lens_b).base_frontier, "F2");
    assert_eq!(
        manifest(&lens_b).preserved_node_bases["fn_m_a"].base_frontier,
        "F0"
    );
    assert!(!manifest(&lens_b).preserved_node_bases.contains_key("fn_m_b"));

    let mixed = fs::read_to_string(lens_b.path().join("m.ts"))
        .unwrap()
        .replace("return 22", "return 200");
    fs::write(lens_b.path().join("m.ts"), mixed).unwrap();

    ws.persist_all().unwrap();
    drop(ws);
    let mut ws = server(root.path());

    let report = land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "mixed land").unwrap();
    assert!(!report.ok);
    assert!(report.partial);
    assert_eq!(report.status, LensLandStatus::Superposition);
    assert_eq!(report.landed_patches.len(), 1);
    assert_eq!(report.superpositions.len(), 1);
    assert_eq!(report.superpositions[0].node_id, "fn_m_a");
    let formatted = report.format_human();
    assert!(
        formatted.contains("Partially landed") && formatted.contains("Superposition on m::a"),
        "{formatted}"
    );
    assert_eq!(ws.repo.frontier_id(), "F3");
    assert!(ws
        .repo
        .graph
        .get_node("fn_m_b")
        .unwrap()
        .body
        .contains("return 200"));
    assert!(ws
        .repo
        .graph
        .get_node("fn_m_a")
        .unwrap()
        .body
        .contains("return 12"));
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    assert_eq!(ws.repo.active_superpositions[0].node_id, "fn_m_a");

    let m = manifest(&lens_b);
    assert_eq!(m.base_frontier, "F3");
    assert_eq!(
        m.preserved_node_bases
            .get("fn_m_a")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );
    assert!(!m.preserved_node_bases.contains_key("fn_m_b"));
}

#[test]
fn preserved_bases_clear_on_disjoint_land_and_when_matching_live_frontier() {
    let (_root, mut ws, lens_a) = setup(&[]);
    let lens_b = open(&ws);

    fs::write(
        lens_a.path().join("m.ts"),
        SOURCE.replace("return 2", "return 22"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);

    fs::write(
        lens_b.path().join("m.ts"),
        SOURCE.replace("return 1", "return 10"),
    )
    .unwrap();
    sync(&ws, &lens_b);
    assert_eq!(
        manifest(&lens_b)
            .preserved_node_bases
            .get("fn_m_a")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );
    assert_eq!(land(&mut ws, &lens_b), ["m.ts"]);
    assert!(ws.repo.active_superpositions.is_empty());
    let after_land = manifest(&lens_b);
    assert_eq!(after_land.base_frontier, "F2");
    assert!(after_land.preserved_node_bases.is_empty());
    assert!(after_land.preserved_file_bases.is_empty());

    sync(&ws, &lens_a);
    fs::write(
        lens_a.path().join("m.ts"),
        fs::read_to_string(lens_a.path().join("m.ts"))
            .unwrap()
            .replace("return 10", "return 30"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);

    fs::write(
        lens_b.path().join("m.ts"),
        fs::read_to_string(lens_b.path().join("m.ts"))
            .unwrap()
            .replace("return 10", "return 40"),
    )
    .unwrap();
    sync(&ws, &lens_b);
    assert_eq!(
        manifest(&lens_b)
            .preserved_node_bases
            .get("fn_m_a")
            .map(|p| p.base_frontier.as_str()),
        Some("F2")
    );

    fs::write(
        lens_b.path().join("m.ts"),
        fs::read_to_string(lens_b.path().join("m.ts"))
            .unwrap()
            .replace("return 40", "return 30"),
    )
    .unwrap();
    sync(&ws, &lens_b);
    let cleared = manifest(&lens_b);
    assert!(cleared.preserved_node_bases.is_empty());
    assert!(cleared.preserved_file_bases.is_empty());
}

#[test]
fn overlapping_asset_sync_preserves_file_base_and_raises_superposition() {
    let (_root, mut ws, lens_a) = setup(&[("notes.md", "initial\n")]);
    let lens_b = open(&ws);

    fs::write(lens_a.path().join("notes.md"), "agent A version\n").unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["notes.md"]);

    fs::write(lens_b.path().join("notes.md"), "agent B version\n").unwrap();
    let (_updated, preserved) = sync(&ws, &lens_b);
    assert_eq!(preserved, ["notes.md"]);
    let m = manifest(&lens_b);
    assert_eq!(m.base_frontier, "F1");
    assert_eq!(
        m.preserved_file_bases
            .get("notes.md")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );

    let err = land_human_lens(lens_b.path(), &mut ws, "dev", "concurrent asset edit").unwrap_err();
    assert!(
        err.contains("Superposition") && err.contains("notes.md"),
        "{err}"
    );
    assert!(!err.contains("did not advance"), "{err}");
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    assert_eq!(ws.repo.active_superpositions[0].variants.len(), 2);
}

#[test]
fn legacy_manifest_without_preserved_base_fields_deserializes_and_syncs_cleanly() {
    let (_root, mut ws, lens_a) = setup(&[]);
    let lens_b = open(&ws);

    let manifest_path = lens_b.path().join(".ket-lens/manifest.json");
    let mut raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let obj = raw.as_object_mut().unwrap();
    obj.remove("baseNodeNames");
    obj.remove("preservedNodeBases");
    obj.remove("preservedFileBases");
    obj.remove("lazyAssets");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

    let loaded = LocalLensManifest::load(lens_b.path()).unwrap();
    assert_eq!(loaded.base_frontier, "F0");
    assert!(loaded.preserved_node_bases.is_empty());
    assert!(loaded.preserved_file_bases.is_empty());
    assert!(loaded.base_node_names.is_empty());

    fs::write(
        lens_a.path().join("m.ts"),
        SOURCE.replace("return 1", "return 10"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);

    fs::write(
        lens_b.path().join("m.ts"),
        SOURCE.replace("return 1", "return 20"),
    )
    .unwrap();
    sync(&ws, &lens_b);
    assert_eq!(
        manifest(&lens_b)
            .preserved_node_bases
            .get("fn_m_a")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );
    assert!(land_human_lens(lens_b.path(), &mut ws, "dev", "legacy concurrent edit").is_err());
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    assert_eq!(ws.repo.active_superpositions[0].node_id, "fn_m_a");
}

#[test]
fn manifest_bindings_preserve_across_sync_and_fail_closed_on_in_repo_key_file() {
    use ket_daemon::{
        load_lens_registry, register_lens, unregister_lens, LensBinding, LensRegistryEntry,
    };

    let (root, mut ws, lens_a) = setup(&[]);
    let lens_b = open(&ws);
    let external_key = root.path().join("ket-home/agents/agent-b/key.json");
    let external_cert = root.path().join("ket-home/agents/agent-b/cert.json");
    fs::create_dir_all(external_key.parent().unwrap()).unwrap();
    fs::write(&external_key, b"{}").unwrap();
    fs::write(&external_cert, b"{}").unwrap();

    let mut m = LocalLensManifest::load(lens_b.path()).unwrap();
    m.apply_binding(LensBinding {
        store_root: Some(ws.store_root.canonicalize().unwrap()),
        source_dir: Some(ws.source_dir.canonicalize().unwrap()),
        actor_id: Some("agent-b".into()),
        goal_id: Some("goal-bind".into()),
        key_file: Some(external_key.clone()),
        cert_file: Some(external_cert.clone()),
    });
    m.save(lens_b.path()).unwrap();

    fs::write(
        lens_a.path().join("m.ts"),
        SOURCE.replace("return 1", "return 99"),
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);
    sync(&ws, &lens_b);

    let after_sync = LocalLensManifest::load(lens_b.path()).unwrap();
    assert_eq!(after_sync.base_frontier, "F1");
    assert_eq!(after_sync.actor_id.as_deref(), Some("agent-b"));
    assert_eq!(after_sync.goal_id.as_deref(), Some("goal-bind"));
    assert_eq!(after_sync.key_file.as_deref(), Some(external_key.as_path()));
    assert_eq!(
        after_sync.cert_file.as_deref(),
        Some(external_cert.as_path())
    );

    let mut bad_in_lens = after_sync.clone();
    bad_in_lens.key_file = Some(lens_b.path().join("leaked-key.json"));
    let err = bad_in_lens.save(lens_b.path()).unwrap_err();
    assert!(err.contains("strictly outside"), "{err}");

    let mut bad_in_repo = after_sync.clone();
    bad_in_repo.key_file = Some(ws.source_dir.join("leaked-key.json"));
    let err = bad_in_repo.save(lens_b.path()).unwrap_err();
    assert!(err.contains("strictly outside"), "{err}");

    let mut bad_relative = after_sync;
    bad_relative.key_file = Some(std::path::PathBuf::from("../key.json"));
    let err = bad_relative.save(lens_b.path()).unwrap_err();
    assert!(err.contains("absolute path"), "{err}");

    let manifest_path = lens_b.path().join(".ket-lens/manifest.json");
    let mut raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    raw["keyFile"] = serde_json::json!(lens_b.path().join(".ket-lens/secret.json"));
    fs::write(&manifest_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
    let load_err = LocalLensManifest::load(lens_b.path()).unwrap_err();
    assert!(load_err.contains("strictly outside"), "{load_err}");

    register_lens(
        &ws.store_root,
        LensRegistryEntry {
            path: lens_a.path().to_path_buf(),
            actor_id: Some("dev".into()),
            goal_id: Some("g1".into()),
            cert_id: None,
            cert_file: None,
            key_file: None,
            allowed_modules: vec!["m".into()],
            allowed_tracks: vec!["dev".into()],
            created_at: 100,
        },
    )
    .unwrap();
    let reg = load_lens_registry(&ws.store_root).unwrap();
    assert_eq!(reg.lenses.len(), 1);
    assert_eq!(reg.lenses[0].actor_id.as_deref(), Some("dev"));
    let removed = unregister_lens(&ws.store_root, lens_a.path()).unwrap();
    assert!(removed.is_some());
    assert!(load_lens_registry(&ws.store_root).unwrap().lenses.is_empty());
}

#[test]
fn check_edit_detects_ts_rename_move_delete_and_contract_drift_with_sidecar() {
    let (_root, mut ws, lens_a) = setup(&[(
        "entry.ts",
        "import { a } from './m';\nexport function callA(): number { return a(); }\n",
    )]);
    let lens_b = open(&ws);

    fs::write(
        lens_a.path().join("m.ts"),
        "export function a(scale: number): number { return 1 * scale; }\n\nexport function b() { return 2; }\n",
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts"]);

    fs::write(
        lens_b.path().join("entry.ts"),
        "import { a } from './m';\nexport function callA(): number { return a() + 5; }\n",
    )
    .unwrap();
    let req_entry = LensCheckEditRequest::from_lens_file(
        lens_b.path(),
        &manifest(&lens_b),
        "entry.ts",
    )
    .unwrap();
    let drift_report = check_lens_edit_offline(&ws.store_root, &req_entry).unwrap();
    assert!(!drift_report.clean);
    assert_eq!(drift_report.contract_drifts.len(), 1);
    assert_eq!(drift_report.contract_drifts[0].callee_node_id, "fn_m_a");
    assert!(drift_report.contract_drifts[0]
        .referenced_by
        .iter()
        .any(|c| c == "entry::callA"));
    update_lens_conflicts_sidecar(lens_b.path(), &drift_report).unwrap();
    let sidecar = load_lens_conflicts_sidecar(lens_b.path())
        .unwrap()
        .unwrap();
    assert!(sidecar.files.contains_key("entry.ts"));

    fs::write(
        lens_a.path().join("m.ts"),
        "export function a(scale: number): number { return 1 * scale; }\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("moved.ts"),
        "export function b() { return 2; }\n",
    )
    .unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["m.ts", "moved.ts"]);

    fs::write(
        lens_b.path().join("m.ts"),
        "export function a() { return 99; }\n\nexport function b() { return 200; }\n",
    )
    .unwrap();
    let req_m =
        LensCheckEditRequest::from_lens_file(lens_b.path(), &manifest(&lens_b), "m.ts").unwrap();
    let overlap_report = check_lens_edit_offline(&ws.store_root, &req_m).unwrap();
    assert!(!overlap_report.clean);
    assert!(overlap_report
        .concurrent_modifications
        .iter()
        .any(|w| w.node_id == "fn_m_a" && w.change_kind == ConcurrentChangeKind::ContractChanged));
    assert!(overlap_report
        .concurrent_modifications
        .iter()
        .any(|w| w.node_id == "fn_m_b" && w.change_kind == ConcurrentChangeKind::Moved));

    let refreshed = refresh_lens_conflicts_sidecar(&ws, lens_b.path()).unwrap();
    assert!(refreshed.files.contains_key("m.ts"));
    assert!(refreshed.files.contains_key("entry.ts"));

    fs::remove_file(lens_a.path().join("moved.ts")).unwrap();
    assert_eq!(land(&mut ws, &lens_a), ["moved.ts"]);
    let deleted_report = check_lens_edit_offline(&ws.store_root, &req_m).unwrap();
    assert!(deleted_report
        .concurrent_modifications
        .iter()
        .any(|w| w.node_id == "fn_m_b" && w.change_kind == ConcurrentChangeKind::Deleted));
}
