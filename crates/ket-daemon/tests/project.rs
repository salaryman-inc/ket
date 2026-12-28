use ket_daemon::{
    land_human_lens, open_human_lens, sync_human_lens, KetWorkspaceServer, McpProfile,
};
use ket_lang::binary_asset_digest;
use serde_json::json;
use std::fs;

#[test]
fn binary_checkpoint_deduplicates_and_validates_raw_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let payload = vec![0xff; 64 * 1024];
    for name in ["a.png", "b.png"] {
        fs::write(root.join(name), &payload).unwrap();
    }
    let ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    let graph = &ws.repo.graph;
    let nodes: Vec<_> = graph.nodes.values().collect();
    assert_eq!(nodes.len(), 2);
    assert!(nodes[0].body.is_empty() && nodes[1].body.is_empty());
    let digest = binary_asset_digest(nodes[0]).unwrap();
    assert_eq!(Some(digest), binary_asset_digest(nodes[1]));
    let chunk_path = ws.object_store.chunk_store().chunk_path(digest).unwrap();
    assert_eq!(fs::read(&chunk_path).unwrap(), payload);
    assert!(
        fs::metadata(root.join(".ket/checkpoints/genesis.pack"))
            .unwrap()
            .len()
            < 4096
    );
    let cp = ws
        .object_store
        .load_named_checkpoint("genesis")
        .unwrap()
        .unwrap();
    let subset = ws
        .object_store
        .hydrate_subset(&cp, &[nodes[0].id.clone()])
        .unwrap();
    assert_eq!(
        ws.object_store
            .read_asset_bytes(subset.get_node(&nodes[0].id).unwrap())
            .unwrap(),
        payload
    );
    fs::remove_file(root.join("a.png")).unwrap();
    let reopened = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    assert_eq!(graph, &reopened.repo.graph);
    fs::write(chunk_path, b"corrupted").unwrap();
    assert!(ws
        .object_store
        .read_asset_bytes(subset.get_node(&nodes[0].id).unwrap())
        .is_err());
    assert!(ket_daemon::workspace::maintenance::fsck(root, false, None).is_err());
}

#[test]
fn lens_skips_ignored_additions_edits_and_deletions() {
    let src = tempfile::tempdir().unwrap();
    let lens = tempfile::tempdir().unwrap();
    for file in ["hidden", "deleted", "edited"] {
        fs::write(
            src.path().join(format!("{file}.ts")),
            format!("export const {file} = 1;\n"),
        )
        .unwrap();
    }
    let mut ws = KetWorkspaceServer::new(src.path(), None, McpProfile::Full).unwrap();
    let root = lens.path();
    ws.ensure_agent("local").unwrap();
    fs::write(root.join(".ketignore"), "hidden.ts\n").unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, "F0").unwrap();
    assert!(!root.join("hidden.ts").exists());
    fs::write(root.join(".gitignore"), "*.ts\n").unwrap();
    fs::write(root.join("edited.ts"), "local").unwrap();
    fs::write(root.join("new.ts"), "local").unwrap();
    fs::remove_file(root.join("deleted.ts")).unwrap();
    let (patches, files, _) = land_human_lens(root, &mut ws, "local", "edit").unwrap();
    assert_eq!(patches.len(), 2);
    assert_eq!(files, [".gitignore", ".ketignore"]);
    sync_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    assert_eq!(fs::read_to_string(root.join("edited.ts")).unwrap(), "local");
    assert!(!root.join("deleted.ts").exists());
}

#[test]
fn daemon_check_land_and_reopen_use_project_aliases_types_and_installed_package() {
    let src = tempfile::tempdir().unwrap();
    let root = src.path();
    fs::create_dir_all(root.join("node_modules/dep")).unwrap();
    fs::create_dir_all(root.join("node_modules/@types/context")).unwrap();
    fs::create_dir_all(root.join("src/app")).unwrap();
    fs::write(
        root.join("node_modules/dep/index.d.ts"),
        "export function twice(n: number): number;",
    )
    .unwrap();
    fs::write(
        root.join("node_modules/@types/context/index.d.ts"),
        "declare const ctx: number;",
    )
    .unwrap();
    fs::write(root.join("base.json"), r#"{"compilerOptions":{"moduleResolution":"bundler","module":"esnext","jsx":"preserve","types":["context"],"paths":{"@/*":["./src/*"]}}}"#).unwrap();
    fs::write(
        root.join("tsconfig.json"),
        r#"{"extends":"./base.json","include":["src/**/*.ts","src/**/*.tsx"]}"#,
    )
    .unwrap();
    fs::write(root.join("src/value.ts"), "export const value = 21;").unwrap();
    let original = "import { twice } from 'dep';\nimport { value } from '@/value';\nexport function page(): number { return twice(value); }";
    fs::write(root.join("src/app/page.tsx"), original).unwrap();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    let editor = ket_crypto::ActorKeyPair::generate("editor").unwrap();
    ws.register_public_key_agent("editor", &editor.public_key_b64, ket_crypto::CapabilityPolicy::default());
    let edit = json!({"actorId":"editor", "symbol":"page", "code":"export function page(): number { return twice(value + ctx); }"});
    let res = ws.call_tool("ket_check", &edit).unwrap();
    assert_eq!(res["ok"], true, "{res}");
    let mut land_req = edit;
    land_req["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &land_req).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    land_req["prepareOnly"] = json!(false);
    land_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &editor).unwrap());
    let res = ws.call_tool("ket_land", &land_req).unwrap();
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(
        fs::read_to_string(root.join("src/app/page.tsx")).unwrap(),
        original
    );
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    ws.register_public_key_agent("editor", &editor.public_key_b64, ket_crypto::CapabilityPolicy::default());
    let res = ws.call_tool("ket_check", &json!({"actorId":"editor", "symbol":"page", "code":"export function page(): number { return twice('wrong'); }"})).unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert!(res.to_string().contains("TS2345"), "{res}");
}
