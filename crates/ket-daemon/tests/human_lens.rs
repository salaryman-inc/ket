use ket_core::{GraphOp, NodeKind};
use ket_daemon::{
    human_lens_status, init_ket_workspace_in, land_human_lens, open_human_lens, sync_human_lens,
    KetWorkspaceServer, LocalLensManifest, McpProfile,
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
