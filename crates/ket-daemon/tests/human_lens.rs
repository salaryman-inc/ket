use ket_core::{GraphOp, NodeKind, VerificationResult, VerificationTimings};
use ket_daemon::{
    check_lens_edit_offline, clear_lens_reads, dry_check_human_lens, human_lens_status,
    init_ket_workspace_in, land_human_lens, land_human_lens_detailed, load_lens_conflicts_sidecar,
    load_lens_reads, open_agent_lens, open_human_lens, record_lens_file_read,
    refresh_lens_conflicts_sidecar, sync_human_lens, update_lens_conflicts_sidecar,
    ConcurrentChangeKind, KetWorkspaceServer, LensCheckEditRequest, LensLandStatus,
    LocalLensManifest, McpProfile, DEFAULT_MAX_LENS_READ_ENTRIES,
};
use ket_lang::verify_ts_syntax_and_witnesses;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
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
    let (root, mut ws, local) = setup(&[("metadata.json", "{}"), ("a.css", "body {}")]);
    let peer = open(&ws);
    let assets: &[(&str, &[u8])] = &[
        ("metadata.json", b"{\"name\":\"@{example}\"}\r\n"),
        ("a.css", b"body { color: cyan; }\n"),
        ("tsconfig.json", b"{ }"),
        ("page.mdx", b"# Hi\n\n@@{x}\n"),
        ("settings.toml", b"[package]\n"),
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
    assert!(!peer.path().join("metadata.json").exists());
    fs::write(local.path().join("metadata.json"), "{}").unwrap();
    assert_eq!(land(&mut ws, &local), ["metadata.json"]);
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
                    external_imports: ket_core::SharedExternalImports::default(),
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
            && err.contains("Incompatible source edits at byte")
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
    let ownership = report.superpositions[0].resolution.as_ref().unwrap();
    assert_eq!(ownership.owner_actor_id, "dev");
    assert!(ownership.can_self_resolve);
    let formatted = report.format_human();
    assert!(formatted.contains("canSelfResolve=true"), "{formatted}");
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
        session_id: None,
        metadata: std::collections::BTreeMap::new(),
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

fn fast_ok_server(dir: &Path) -> KetWorkspaceServer {
    let mut ws = KetWorkspaceServer::new(dir.join("project"), None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|_graph, _witnesses| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
    ws
}

#[test]
fn polyglot_openapi_sql_graphql_and_tauri_contract_drift_trigger_causal_conflict_on_lens_check_and_land(
) {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(root.join("src-tauri/src")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("openapi.json"),
        r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{"operationId":"listItems","responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"sku":{"type":"string"}}}}}}}}}}}"#,
    )
    .unwrap();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE users (\n  id INTEGER PRIMARY KEY,\n  email TEXT NOT NULL\n);\n",
    )
    .unwrap();
    fs::write(
        root.join("schema.graphql"),
        "type Query {\n  user(id: ID!): User\n}\ntype User {\n  id: ID!\n  name: String!\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src-tauri/src/lib.rs"),
        "#[tauri::command]\npub fn quote_order(subtotal: i64) -> i64 {\n    subtotal + 10\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/App.svelte"),
        "<script lang=\"ts\">\nexport async function submitOrder(subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { subtotal });\n}\n</script>\n<main>ok</main>\n",
    )
    .unwrap();
    fs::write(
        root.join("src/api.ts"),
        "export async function fetchItems() {\n  return await fetch(\"/api/items\");\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/repo.py"),
        "def find_user_email(db):\n    return db.execute(\"SELECT email FROM users\")\n",
    )
    .unwrap();
    fs::write(
        root.join("src/gql.ts"),
        "export function loadUser(gql: any) {\n  return gql`query { user(id: \"1\") { id } }`;\n}\n",
    )
    .unwrap();

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws = fast_ok_server(tmp.path());
    let lens_a = open(&ws);
    let lens_b = open(&ws);

    fs::write(
        lens_a.path().join("openapi.json"),
        r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{"operationId":"listItems","responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"itemCode":{"type":"string"}}}}}}}}}}}"#,
    )
    .unwrap();
    fs::write(
        lens_a.path().join("schema.sql"),
        "CREATE TABLE users (\n  id INTEGER PRIMARY KEY,\n  email VARCHAR(255) NOT NULL\n);\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("schema.graphql"),
        "type Query {\n  user(id: ID!, tenant: String!): User\n}\ntype User {\n  id: ID!\n  name: String!\n}\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("src-tauri/src/lib.rs"),
        "#[tauri::command]\npub fn quote_order(subtotal: i64, currency: String) -> i64 {\n    let _ = currency;\n    subtotal + 10\n}\n",
    )
    .unwrap();
    let landed_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "Update polyglot schemas")
        .unwrap();
    assert!(landed_a.ok, "provider edits should land: {landed_a:?}");

    fs::write(
        lens_b.path().join("src/api.ts"),
        "export async function fetchItems() {\n  const res = await fetch(\"/api/items\");\n  return res;\n}\n",
    )
    .unwrap();
    fs::write(
        lens_b.path().join("src/repo.py"),
        "def find_user_email(db):\n    rows = db.execute(\"SELECT email FROM users\")\n    return rows\n",
    )
    .unwrap();
    fs::write(
        lens_b.path().join("src/gql.ts"),
        "export function loadUser(gql: any) {\n  const q = gql`query { user(id: \"1\") { id } }`;\n  return q;\n}\n",
    )
    .unwrap();
    fs::write(
        lens_b.path().join("src/App.svelte"),
        "<script lang=\"ts\">\nexport async function submitOrder(subtotal: number): Promise<number> {\n  const total = await invoke<number>(\"quote_order\", { subtotal });\n  return total;\n}\n</script>\n<main>ok</main>\n",
    )
    .unwrap();

    let check = dry_check_human_lens(lens_b.path(), &ws, Some("dev"), true).unwrap();
    assert!(!check.ok, "polyglot contract drift must fail ket check: {check:?}");
    let check_ids: Vec<&str> = check
        .prospective_causal_conflicts
        .iter()
        .filter_map(|c| c.node_id.as_deref())
        .collect();
    assert!(
        check_ids.contains(&"http_route_get_api_items"),
        "expected OpenAPI HttpRoute causal conflict: {check_ids:?}"
    );
    assert!(
        check_ids.contains(&"db_table_users") || check_ids.contains(&"db_col_users_email"),
        "expected SQL DbTable/DbColumn causal conflict: {check_ids:?}"
    );
    assert!(
        check_ids.contains(&"gql_op_query_user"),
        "expected GraphQL operation causal conflict: {check_ids:?}"
    );
    assert!(
        check_ids.contains(&"tauri_cmd_quote_order"),
        "expected TauriCommand causal conflict: {check_ids:?}"
    );

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "Stale polyglot consumers")
            .unwrap();
    assert!(!land_b.ok);
    assert_eq!(land_b.status, LensLandStatus::CausalConflict);
    let land_ids: Vec<&str> = land_b
        .causal_conflicts
        .iter()
        .filter_map(|c| c.node_id.as_deref())
        .collect();
    assert!(land_ids.contains(&"http_route_get_api_items"), "{land_ids:?}");
    assert!(
        land_ids.contains(&"db_table_users") || land_ids.contains(&"db_col_users_email"),
        "{land_ids:?}"
    );
    assert!(land_ids.contains(&"gql_op_query_user"), "{land_ids:?}");
    assert!(land_ids.contains(&"tauri_cmd_quote_order"), "{land_ids:?}");
    let human = land_b.format_human();
    assert!(human.contains("Causal conflict"), "{human}");
    assert!(human.contains("ket diff"), "{human}");
    assert!(human.contains("ket sync"), "{human}");
}

#[test]
fn preserved_base_caller_after_sync_still_pins_callee_assumption_to_original_base_frontier() {
    let (_root, mut ws, lens_a) = setup(&[(
        "caller.ts",
        "import { a } from './m';\nexport function runCaller(): number { return a(); }\n",
    )]);
    let lens_b = open(&ws);

    fs::write(
        lens_b.path().join("caller.ts"),
        "import { a } from './m';\nexport function runCaller(): number { return a() + 10; }\n",
    )
    .unwrap();

    fs::write(
        lens_a.path().join("m.ts"),
        "export function a(scale: number): number { return 1 * scale; }\n\nexport function b() { return 2; }\n",
    )
    .unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "Change a signature")
        .unwrap();
    assert!(land_a.ok, "{land_a:?}");

    let (_updated, preserved) = sync(&ws, &lens_b);
    assert!(preserved.contains(&"caller.ts".to_string()), "{preserved:?}");
    let m_after_sync = manifest(&lens_b);
    assert_eq!(m_after_sync.base_frontier, "F1");
    assert_eq!(
        m_after_sync
            .preserved_node_bases
            .get("fn_caller_runCaller")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );

    let check = dry_check_human_lens(lens_b.path(), &ws, Some("dev"), true).unwrap();
    assert!(
        !check.ok,
        "preserved F0 caller must still fail check against F1 callee contract: {check:?}"
    );
    assert!(
        check
            .prospective_causal_conflicts
            .iter()
            .any(|c| c.node_id.as_deref() == Some("fn_m_a")),
        "expected fn_m_a causal conflict after sync: {check:?}"
    );

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "Land stale preserved caller")
            .unwrap();
    assert!(!land_b.ok);
    assert_eq!(land_b.status, LensLandStatus::CausalConflict);
    assert!(
        land_b
            .causal_conflicts
            .iter()
            .any(|c| c.node_id.as_deref() == Some("fn_m_a")),
        "{land_b:?}"
    );
}

#[test]
fn lens_record_read_is_lock_free_caps_bulk_reads_and_resets_only_on_successful_land() {
    let _ = exercise_lens_record_read();
}

#[test]
fn lens_record_read_under_50ms() {
    let elapsed = exercise_lens_record_read();
    assert!(
        elapsed < Duration::from_millis(50),
        "record_lens_file_read took {elapsed:?}, exceeding 50ms budget"
    );
}

fn exercise_lens_record_read() -> Duration {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir(&root).unwrap();
    let mut bulk_source = String::new();
    for i in 0..300 {
        use std::fmt::Write as _;
        let _ = writeln!(bulk_source, "export function f_{i}(): number {{ return {i}; }}");
    }
    fs::write(root.join("bulk.ts"), &bulk_source).unwrap();
    fs::write(root.join("m.ts"), SOURCE).unwrap();
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws = fast_ok_server(tmp.path());
    let lens = open(&ws);
    let m = manifest(&lens);

    let lock_path = ws.store_root.join(".ket/lock");
    let _ = fs::remove_file(&lock_path);
    assert!(!lock_path.exists());

    let start = Instant::now();
    let sym_rep =
        record_lens_file_read(lens.path(), &m, "m.ts", Some("a"), DEFAULT_MAX_LENS_READ_ENTRIES)
            .unwrap();
    let elapsed = start.elapsed();
    assert!(!lock_path.exists(), "record_lens_file_read must not lock .ket/");
    assert_eq!(sym_rep.recorded.len(), 1);
    assert_eq!(sym_rep.recorded[0].node_id, "fn_m_a");
    assert_eq!(sym_rep.recorded[0].symbol.as_deref(), Some("a"));
    assert_eq!(sym_rep.recorded[0].base_frontier, "F0");

    let ignored_rep = record_lens_file_read(
        lens.path(),
        &m,
        ".ket-lens/manifest.json",
        None,
        DEFAULT_MAX_LENS_READ_ENTRIES,
    )
    .unwrap();
    assert!(ignored_rep.ignored);
    assert!(ignored_rep.recorded.is_empty());

    let cap = 16;
    for i in 0..40 {
        let sym = format!("f_{i}");
        record_lens_file_read(lens.path(), &m, "bulk.ts", Some(&sym), cap).unwrap();
    }
    let log = load_lens_reads(lens.path()).unwrap().unwrap();
    assert_eq!(log.entries.len(), cap, "reads.json must enforce LRU cap");
    assert_eq!(log.entries.first().unwrap().symbol.as_deref(), Some("f_24"));
    assert_eq!(log.entries.last().unwrap().symbol.as_deref(), Some("f_39"));

    let noop = land_human_lens_detailed(lens.path(), &mut ws, "dev", "no-op land").unwrap();
    assert!(noop.ok);
    assert!(noop.landed_patches.is_empty());
    assert!(
        load_lens_reads(lens.path()).unwrap().is_some(),
        "no-op land must preserve recorded reads"
    );

    fs::write(
        lens.path().join("m.ts"),
        SOURCE.replace("return 2", "return 20"),
    )
    .unwrap();
    let dry = dry_check_human_lens(lens.path(), &ws, Some("dev"), true).unwrap();
    assert!(dry.ok);
    assert!(
        load_lens_reads(lens.path()).unwrap().is_some(),
        "dry_check_human_lens must never clear reads.json"
    );

    let landed = land_human_lens_detailed(lens.path(), &mut ws, "dev", "update b").unwrap();
    assert!(landed.ok, "{landed:?}");
    assert_eq!(landed.landed_patches.len(), 1);
    assert!(
        load_lens_reads(lens.path()).unwrap().is_none(),
        "successful land must clear .ket-lens/reads.json"
    );
    let last_patch = &ws.repo.landed_patches.last().unwrap();
    assert_eq!(last_patch.read_deps.len(), cap);
    assert!(last_patch.read_deps.contains(&"fn_bulk_f_39".to_string()));
    assert!(!clear_lens_reads(lens.path()).unwrap());
    elapsed
}

#[test]
fn text_lens_sync_and_land_signs_a_separate_resolution() {
    let (root, mut ws, a) = setup(&[("example.zig", "a\nb\nc\n")]);
    let b = open(&ws);
    let id = ws
        .repo
        .graph
        .find_asset_by_path("example.zig")
        .unwrap()
        .id
        .clone();
    fs::write(a.path().join("example.zig"), "A\nb\nc\n").unwrap();
    land(&mut ws, &a);
    fs::write(b.path().join("example.zig"), "a\nb\nC\n").unwrap();
    sync(&ws, &b);
    let mut defaults = manifest(&b);
    defaults.goal_id = Some("merge".into());
    defaults.session_id = Some("merge-session".into());
    defaults.metadata.insert("ticket".into(), "M-1".into());
    defaults.save(b.path()).unwrap();
    let report = land_human_lens_detailed(b.path(), &mut ws, "dev", "second").unwrap();
    let resolution = &ws.log.entries.last().unwrap().patch;
    assert_eq!(resolution.session_id(), Some("merge-session"));
    assert_eq!(resolution.goal_id.as_deref(), Some("merge"));
    assert_eq!(resolution.metadata["ticket"], "M-1");
    assert!(
        report.ok,
        "{report:?} {:?}",
        ws.repo
            .active_superpositions
            .first()
            .map(|s| ws.text_merge(s))
    );
    assert_eq!(report.landed_patches.len(), 2);
    assert_eq!(
        fs::read_to_string(b.path().join("example.zig")).unwrap(),
        "A\nb\nC\n"
    );
    let fresh = server(root.path());
    assert_eq!(fresh.repo.graph.get_node(&id).unwrap().body, "A\nb\nC\n");
    assert!(fresh.repo.active_superpositions.is_empty());
    assert!(fresh.log.verify_integrity(Some(&fresh.keys)).ok);
}

#[test]
fn text_asset_threshold_crossings_roundtrip_and_missing_blobs_fail_closed() {
    let padding = "123456789abcdef\n".repeat(65535);
    let initial = format!("a\n{padding}z");
    let (root, mut ws, a) = setup(&[("notes.xyz", &initial)]);
    let b = open(&ws);
    let left = format!("a long enough first line\n{padding}z");
    let right = format!("a\n{padding}Z");
    fs::write(a.path().join("notes.xyz"), &left).unwrap();
    land(&mut ws, &a);
    let node = ws.repo.graph.find_asset_by_path("notes.xyz").unwrap();
    assert!(node.blob_ref.is_some());
    assert_eq!(ws.text_asset(node).unwrap(), left);
    let mut unavailable = node.clone();
    unavailable.blob_ref.as_mut().unwrap().chunk_manifest = None;
    assert!(ws
        .text_asset(&unavailable)
        .unwrap_err()
        .contains("unavailable"));
    fs::write(b.path().join("notes.xyz"), right).unwrap();
    sync(&ws, &b);
    land(&mut ws, &b);
    let mut fresh = server(root.path());
    let node = fresh.repo.graph.find_asset_by_path("notes.xyz").unwrap();
    assert_eq!(
        fresh.text_asset(node).unwrap(),
        format!("a long enough first line\n{padding}Z")
    );
    fs::write(b.path().join("notes.xyz"), "").unwrap();
    land(&mut fresh, &b);
    let empty = fresh.repo.graph.find_asset_by_path("notes.xyz").unwrap();
    assert_eq!(fresh.text_asset(empty).unwrap(), "");
    assert!(empty.blob_ref.is_none());
}

#[test]
fn text_policy_and_unverified_variants_fail_closed() {
    let (_root, mut ws, a) = setup(&[("demo.zig", "a\nb\nc\n")]);
    let b = open(&ws);
    let mut policy = ws.superposition_policy.clone();
    policy.opaque_paths.insert("demo.zig".into());
    ws.set_superposition_policy(policy).unwrap();
    fs::write(a.path().join("demo.zig"), "A\nb\nc\n").unwrap();
    land(&mut ws, &a);
    fs::write(b.path().join("demo.zig"), "a\nb\nC\n").unwrap();
    sync(&ws, &b);
    assert!(land_human_lens(b.path(), &mut ws, "dev", "opaque").is_err());
    let sup = ws.repo.active_superpositions[0].clone();
    assert!(ws.text_merge(&sup).unwrap_err().contains("Opaque"));
    ws.set_superposition_policy(ket_daemon::workspace::SuperpositionPolicy::default())
        .unwrap();
    assert_eq!(
        ws.text_merge(&sup).unwrap().resolve(&[]).unwrap(),
        "A\nb\nC\n"
    );
    let preview = serde_json::json!({
        "nodeId":sup.node_id, "actorId":"dev", "prepareOnly":true, "previewText":true
    });
    let result = ws.call_tool("ket_resolve", &preview).unwrap();
    assert_eq!(result["textMerge"]["clean"][0], "A\nb\nC\n");
    assert!(result.get("unsignedPatch").is_none());
    let mut stale = sup.clone();
    stale.base.body.clear();
    assert!(ws.text_merge(&stale).is_err());
    let mut three = sup.clone();
    three.variants.push(sup.variants[0].clone());
    assert!(ws.text_merge(&three).is_err());
    for path in [".env", "foo.key", "lib.ts"] {
        let node = ket_lang::asset_node(path, b"protected");
        assert!(ws.text_asset(&node).is_err());
    }
    let mut promoted = sup.base.clone();
    promoted.language = "missing-handler".into();
    assert!(ws.text_asset(&promoted).is_err());
    let request = serde_json::json!({"nodeId":sup.node_id,"actorId":"dev","prepareOnly":true,"textMerge":{"strategy":"ket-lines-v2","parents":[],"choices":[]}});
    assert!(ws.call_tool("ket_resolve", &request).is_err());
    assert_eq!(ws.repo.active_superpositions.len(), 1);
    ws.policies
        .get_mut("dev")
        .unwrap()
        .allowed_read_modules
        .clear();
    ws.persist_all().unwrap();
    let denied = ws.call_tool("ket_resolve", &preview).unwrap();
    assert_ne!(denied["ok"], true);
    assert!(denied.get("textMerge").is_none());
    assert!(
        ws.repo.active_superpositions[0]
            .resolution
            .as_ref()
            .unwrap()
            .escalated
    );
}

#[test]
fn text_history_keeps_assigned_handlers_and_missing_pins_fail_closed() {
    let (root, mut ws, lens) = setup(&[("module.zig", "before\n")]);
    let initial = ws.repo.graph.merkle_root_hex();
    fs::write(lens.path().join("module.zig"), "after\n").unwrap();
    land(&mut ws, &lens);
    let historical = ws.load_frontier_snapshot_readonly("F0").unwrap().unwrap();
    let old = historical.find_asset_by_path("module.zig").unwrap();
    let live = ws.repo.graph.find_asset_by_path("module.zig").unwrap();
    assert_eq!(old.id, live.id);
    assert_eq!(ws.text_asset(old).unwrap(), "before\n");
    let prior = ws.registry.clone();
    let mut claimed = ket_lang::create_default_language_registry();
    claimed.register_lazy("zig", &[".zig"], || {
        panic!("must not load a handler for fallback")
    });
    ws.registry = Arc::new(claimed);
    assert!(ws.text_asset(old).is_err());
    assert!(ws.text_asset(live).is_err());
    ws.registry = prior;
    assert_eq!(ws.text_asset(live).unwrap(), "after\n");
    assert_eq!(initial, historical.merkle_root_hex());
    ws.external_plugins
        .push(ket_lang::registry::ExternalLanguagePluginPin {
            id: "zig".into(),
            extensions: vec![".zig".into()],
            entry_path: root.path().join("missing-plugin").display().to_string(),
            expected_sha512: "0".repeat(128),
        });
    ws.persist_all().unwrap();
    let result = KetWorkspaceServer::new(root.path().join("project"), None, McpProfile::Full);
    assert!(matches!(result, Err(reason) if reason.contains("Plugin entry not found")));
}

#[test]
fn source_merge_dirty_sync_and_signed_concurrent_landing() {
    for (base, id) in [
        (
            "export function order() { const n = 1; return n + 2; }",
            "fn_m_order",
        ),
        (
            "export class Order { first() { return 1; } last() { return 2; } }",
            "cls_m_Order",
        ),
    ] {
        for sync_first in [true, false] {
            let source = format!("{base}\n\nexport function fee() {{ return 3; }}\n");
            let (root, mut ws, a) = setup(&[("m.ts", &source)]);
            let b = open(&ws);
            let remote = source.replace("1;", "fee();");
            let local = source
                .replace("2;", "20;")
                .replace("return 3;", "return 4;");
            let expected = remote
                .replace("2;", "20;")
                .replace("return 3;", "return 4;");
            fs::write(a.path().join("m.ts"), remote).unwrap();
            land(&mut ws, &a);
            fs::write(b.path().join("m.ts"), local).unwrap();
            if sync_first {
                sync(&ws, &b);
                assert_eq!(fs::read_to_string(b.path().join("m.ts")).unwrap(), expected);
                assert_eq!(ws.log.entries.len(), 1);
                assert!(manifest(&b).preserved_node_bases.contains_key(id));
            }
            let report = land_human_lens_detailed(b.path(), &mut ws, "dev", "local").unwrap();
            assert!(
                report.ok,
                "{report:?} {:?}",
                ws.repo
                    .active_superpositions
                    .first()
                    .map(|s| ws.source_merge(s))
            );
            assert_eq!(report.landed_patches.len(), 3);
            let fresh = server(root.path());
            let node = fresh.repo.graph.get_node(id).unwrap();
            assert!(!node.edges.is_empty());
            assert!(node.symbol_spans.len() >= 2);
            assert_eq!(
                fs::read_to_string(open(&fresh).path().join("m.ts")).unwrap(),
                expected
            );
            let entries = &fresh.log.entries;
            let writers =
                entries
                    .iter()
                    .filter(|entry| {
                        entry.patch.mutates.iter().any(
                            |op| matches!(op, GraphOp::MutateBody {node_id,..} if node_id == id),
                        )
                    })
                    .map(|entry| entry.patch.id.clone())
                    .collect::<Vec<_>>();
            let resolution = entries
                .iter()
                .find(|entry| {
                    matches!(
                        entry.patch.mutates.as_slice(),
                        [GraphOp::ResolveSuperposition { .. }]
                    )
                })
                .unwrap();
            assert_eq!(writers.len(), 2);
            assert_eq!(resolution.patch.parents, writers);
            assert!(!resolution.patch.assumes.is_empty());
            assert!(fresh.log.verify_integrity(Some(&fresh.keys)).ok);
        }
    }
}

#[test]
fn source_merge_ignores_tampered_cache_and_unsigned_variants() {
    let source = "export function f() { let n = 1; return n + 2; }\n";
    let (_root, mut ws, first) = setup(&[("m.ts", source)]);
    let local = open(&ws);
    let path = local.path().join("m.ts");
    let dirty = source.replace("2;", "20;");
    fs::write(&path, &dirty).unwrap();
    fs::write(first.path().join("m.ts"), source.replace("1;", "10;")).unwrap();
    land(&mut ws, &first);
    for item in fs::read_dir(local.path().join(".ket-lens/source")).unwrap() {
        fs::write(item.unwrap().path(), "invalid").unwrap();
    }
    sync(&ws, &local);
    assert_eq!(fs::read_to_string(&path).unwrap(), dirty);
    ws.superposition_policy
        .independent_resolver_modules
        .insert("m".into());
    let report = land_human_lens_detailed(local.path(), &mut ws, "dev", "second").unwrap();
    assert_eq!(report.status, LensLandStatus::Superposition);
    let sup = &ws.repo.active_superpositions[0];
    assert!(ws.source_merge(sup).is_ok());
    ws.repo.pending_patches[0].signature = None;
    assert!(ws.source_merge(sup).is_err());
    assert_eq!(sup.variants.len(), 2);
}

#[test]
fn colliding_rust_module_paths_round_trip_through_human_and_agent_lenses() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(root.join("src")).unwrap();

    let src_foo_orig = "pub fn from_src() -> i32 {\n    1\n}\n\npub fn shared_name() -> i32 {\n    10\n}\n";
    let root_foo_orig = "pub fn from_root() -> i32 {\n    2\n}\n\npub fn shared_name() -> i32 {\n    20\n}\n";
    let dash_ab_orig = "pub fn from_dash() -> i32 {\n    3\n}\n\npub fn common() -> i32 {\n    30\n}\n";
    let under_ab_orig = "pub fn from_under() -> i32 {\n    4\n}\n\npub fn common() -> i32 {\n    40\n}\n";

    fs::write(root.join("src/foo.rs"), src_foo_orig).unwrap();
    fs::write(root.join("foo.rs"), root_foo_orig).unwrap();
    fs::write(root.join("src/a-b.rs"), dash_ab_orig).unwrap();
    fs::write(root.join("src/a_b.rs"), under_ab_orig).unwrap();

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(home);

    let lens_a = open(&ws);
    let lens_b = open(&ws);
    let agent_lens = tempdir().unwrap();
    let agent_manifest = open_agent_lens(
        &ws.registry,
        &ws.repo.graph,
        agent_lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();

    let expected_files = [
        ("src/foo.rs", src_foo_orig, ["from_src", "shared_name"]),
        ("foo.rs", root_foo_orig, ["from_root", "shared_name"]),
        ("src/a-b.rs", dash_ab_orig, ["from_dash", "common"]),
        ("src/a_b.rs", under_ab_orig, ["from_under", "common"]),
    ];

    for (dir, m) in [
        (lens_a.path(), manifest(&lens_a)),
        (agent_lens.path(), agent_manifest),
    ] {
        let mut all_node_ids = std::collections::BTreeSet::new();
        for (rel, content, expected_names) in expected_files {
            assert_eq!(fs::read_to_string(dir.join(rel)).unwrap(), content, "{rel}");
            let file_nodes = m
                .base_file_nodes
                .get(rel)
                .unwrap_or_else(|| panic!("missing base_file_nodes for {rel}"));
            let node_names = m
                .base_node_names
                .get(rel)
                .unwrap_or_else(|| panic!("missing base_node_names for {rel}"));
            let decls = m
                .base_declarations
                .get(rel)
                .unwrap_or_else(|| panic!("missing base_declarations for {rel}"));
            assert_eq!(file_nodes.len(), expected_names.len(), "{rel}: {file_nodes:?}");
            assert_eq!(node_names.len(), expected_names.len(), "{rel}: {node_names:?}");
            for (nid, name) in node_names {
                assert!(
                    all_node_ids.insert(nid.clone()),
                    "node {nid} attributed to multiple colliding files"
                );
                let graph_node = ws.repo.graph.get_node(nid).unwrap();
                assert_eq!(graph_node.file_path.as_deref(), Some(rel));
                assert!(expected_names.contains(&name.as_str()), "{rel}: {name}");
                assert!(decls.contains_key(name), "{rel}: missing decl hash for {name}");
            }
        }
    }

    let root_foo_v2 = format!(
        "{}\npub fn added_in_root() -> i32 {{\n    99\n}}\n",
        root_foo_orig
            .replace("    2\n", "    200\n")
            .replace("    20\n", "    2000\n")
    );
    let dash_ab_v2 = dash_ab_orig
        .replace("    3\n", "    300\n")
        .replace("    30\n", "    3000\n");
    fs::write(lens_a.path().join("foo.rs"), &root_foo_v2).unwrap();
    fs::write(lens_a.path().join("src/a-b.rs"), &dash_ab_v2).unwrap();

    let landed = land(&mut ws, &lens_a);
    assert_eq!(landed, vec!["foo.rs", "src/a-b.rs"]);

    assert_eq!(
        fs::read_to_string(lens_a.path().join("src/foo.rs")).unwrap(),
        src_foo_orig
    );
    assert_eq!(
        fs::read_to_string(lens_a.path().join("src/a_b.rs")).unwrap(),
        under_ab_orig
    );

    let (updated, preserved) = sync(&ws, &lens_b);
    assert!(preserved.is_empty(), "{preserved:?}");
    assert!(updated.contains(&"foo.rs".to_string()), "{updated:?}");
    assert!(updated.contains(&"src/a-b.rs".to_string()), "{updated:?}");
    assert_eq!(
        fs::read_to_string(lens_b.path().join("foo.rs")).unwrap(),
        root_foo_v2
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("src/a-b.rs")).unwrap(),
        dash_ab_v2
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("src/foo.rs")).unwrap(),
        src_foo_orig
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("src/a_b.rs")).unwrap(),
        under_ab_orig
    );

    let root_foo_first_edit = root_foo_v2.replace("    200\n", "    201\n");
    let root_foo_second_edit = root_foo_v2.replace("    2000\n", "    2001\n");
    fs::write(lens_a.path().join("foo.rs"), &root_foo_first_edit).unwrap();
    assert_eq!(land(&mut ws, &lens_a), vec!["foo.rs"]);

    fs::write(lens_b.path().join("foo.rs"), &root_foo_second_edit).unwrap();
    let (merged_updated, merged_preserved) = sync(&ws, &lens_b);
    assert!(merged_updated.contains(&"foo.rs".to_string()), "{merged_updated:?}");
    assert_eq!(merged_preserved, vec!["foo.rs"]);
    let merged_root_foo = fs::read_to_string(lens_b.path().join("foo.rs")).unwrap();
    assert!(merged_root_foo.contains("201"), "{merged_root_foo}");
    assert!(merged_root_foo.contains("2001"), "{merged_root_foo}");
    assert_eq!(land(&mut ws, &lens_b), vec!["foo.rs"]);
    assert_eq!(
        fs::read_to_string(lens_b.path().join("src/foo.rs")).unwrap(),
        src_foo_orig
    );

    let src_foo_v2 = src_foo_orig.replace("    1\n", "    101\n");
    let under_ab_v2 = under_ab_orig.replace("    4\n", "    404\n");
    fs::write(lens_b.path().join("src/foo.rs"), &src_foo_v2).unwrap();
    fs::write(lens_b.path().join("src/a_b.rs"), &under_ab_v2).unwrap();
    assert_eq!(land(&mut ws, &lens_b), vec!["src/a_b.rs", "src/foo.rs"]);

    let (sync_a_updated, sync_a_preserved) = sync(&ws, &lens_a);
    assert!(sync_a_preserved.is_empty(), "{sync_a_preserved:?}");
    assert!(sync_a_updated.contains(&"src/foo.rs".to_string()), "{sync_a_updated:?}");
    assert!(sync_a_updated.contains(&"src/a_b.rs".to_string()), "{sync_a_updated:?}");
    assert_eq!(
        fs::read_to_string(lens_a.path().join("src/foo.rs")).unwrap(),
        src_foo_v2
    );
    assert_eq!(
        fs::read_to_string(lens_a.path().join("src/a_b.rs")).unwrap(),
        under_ab_v2
    );
    assert_eq!(
        fs::read_to_string(lens_a.path().join("src/a-b.rs")).unwrap(),
        dash_ab_v2
    );
    assert!(fs::read_to_string(lens_a.path().join("foo.rs"))
        .unwrap()
        .contains("2001"));

    let final_agent = tempdir().unwrap();
    let final_agent_manifest = open_agent_lens(
        &ws.registry,
        &ws.repo.graph,
        final_agent.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    for rel in ["src/foo.rs", "foo.rs", "src/a-b.rs", "src/a_b.rs"] {
        assert!(final_agent_manifest.base_file_nodes.contains_key(rel), "{rel}");
        assert!(final_agent_manifest.base_node_names.contains_key(rel), "{rel}");
        assert!(final_agent_manifest.base_declarations.contains_key(rel), "{rel}");
    }
    assert_eq!(
        fs::read_to_string(final_agent.path().join("src/foo.rs")).unwrap(),
        src_foo_v2
    );
    assert_eq!(
        fs::read_to_string(final_agent.path().join("src/a-b.rs")).unwrap(),
        dash_ab_v2
    );
    assert_eq!(
        fs::read_to_string(final_agent.path().join("src/a_b.rs")).unwrap(),
        under_ab_v2
    );
    let final_root_foo = fs::read_to_string(final_agent.path().join("foo.rs")).unwrap();
    assert!(final_root_foo.contains("201") && final_root_foo.contains("2001"));
}

#[test]
fn pathless_graph_nodes_retain_projection_metadata_and_edit_compatibility() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(home);

    let alpha: ket_core::SemanticNode = serde_json::from_value(serde_json::json!({
        "id": "rs_fn_legacy_mod_alpha",
        "module": "legacy_mod",
        "kind": "function",
        "name": "alpha",
        "language": "rs",
        "body": "pub fn alpha() -> i32 { 1 }",
        "exported": true,
        "spanIndexed": true,
    }))
    .unwrap();
    let beta: ket_core::SemanticNode = serde_json::from_value(serde_json::json!({
        "id": "rs_fn_legacy_mod_beta",
        "module": "legacy_mod",
        "kind": "function",
        "name": "beta",
        "language": "rs",
        "body": "pub fn beta() -> i32 { 2 }",
        "exported": true,
        "spanIndexed": true,
    }))
    .unwrap();
    assert!(alpha.file_path.is_none());
    assert!(beta.file_path.is_none());
    ws.repo.graph.upsert_node(alpha);
    ws.repo.graph.upsert_node(beta);
    ws.repo
        .frontier_snapshots
        .insert(ws.repo.frontier_id(), ws.repo.graph.clone());
    ws.tracks.base_graph = ws.repo.graph.clone();

    let lens_a = open(&ws);
    let lens_b = open(&ws);
    let agent_lens = tempdir().unwrap();
    let agent_m = open_agent_lens(
        &ws.registry,
        &ws.repo.graph,
        agent_lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();

    for m in [manifest(&lens_a), agent_m] {
        let names = m
            .base_node_names
            .get("src/legacy_mod.rs")
            .expect("pathless nodes must project to src/legacy_mod.rs");
        assert_eq!(names.len(), 2);
        assert_eq!(names.get("rs_fn_legacy_mod_alpha").map(String::as_str), Some("alpha"));
        assert_eq!(names.get("rs_fn_legacy_mod_beta").map(String::as_str), Some("beta"));
        assert_eq!(m.base_file_nodes["src/legacy_mod.rs"].len(), 2);
        assert!(m.base_declarations["src/legacy_mod.rs"].contains_key("alpha"));
        assert!(m.base_declarations["src/legacy_mod.rs"].contains_key("beta"));
    }

    let path = lens_a.path().join("src/legacy_mod.rs");
    let updated_src = fs::read_to_string(&path)
        .unwrap()
        .replace("{ 1 }", "{ 42 }");
    fs::write(&path, updated_src).unwrap();
    assert_eq!(land(&mut ws, &lens_a), vec!["src/legacy_mod.rs"]);
    assert!(ws
        .repo
        .graph
        .get_node("rs_fn_legacy_mod_alpha")
        .unwrap()
        .body
        .contains("42"));
    assert!(ws
        .repo
        .graph
        .get_node("rs_fn_legacy_mod_beta")
        .unwrap()
        .body
        .contains('2'));

    let (updated, preserved) = sync(&ws, &lens_b);
    assert!(preserved.is_empty(), "{preserved:?}");
    assert_eq!(updated, vec!["src/legacy_mod.rs"]);
    let synced = fs::read_to_string(lens_b.path().join("src/legacy_mod.rs")).unwrap();
    assert!(synced.contains("42") && synced.contains("beta"), "{synced}");
}
