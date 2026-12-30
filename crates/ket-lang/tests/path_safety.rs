use ket_core::SemanticGraph;
use ket_lang::{
    asset_node, create_default_language_registry, output_path, resolve_output_file, try_asset_node,
    write_output_file, ProjectIgnores,
};
use std::path::Path;

const BYPASS_PATHS: &[&str] = &[
    ".ket./config.json",
    ".ket /config.json",
    ".git./hooks/post-checkout",
    ".git /hooks/post-checkout",
    ".ket-lens./manifest.json",
    ".ket-lens /manifest.json",
    "foo::$DATA",
    "src/file:stream",
    "CON",
    "con",
    "PRN",
    "AUX",
    "NUL",
    "NUL.txt",
    "COM1",
    "com9.ts",
    "LPT1",
    "lpt9.rs",
    "KET~1/config.json",
    "GIT~1/hooks/post-checkout",
    "KET-LE~1/manifest.json",
    ".GIT~1/config",
    ".KET~1/state.json",
    "GI1A2B~1/hooks/post-checkout",
    "src\\lib.ts",
    ".ket\\config.json",
    "src/bad\0file.ts",
    "src/bad\nfile.ts",
    "src/bad\x1ffile.ts",
    "../outside.ts",
];

#[test]
fn output_path_and_asset_validation_block_all_ntfs_and_control_bypasses() {
    let dir = tempfile::tempdir().unwrap();
    for bad in BYPASS_PATHS {
        assert!(
            output_path(dir.path(), bad).is_err(),
            "output_path should reject '{bad}'"
        );
        assert!(
            resolve_output_file(dir.path(), bad).is_err(),
            "resolve_output_file should reject '{bad}'"
        );
        assert!(
            write_output_file(dir.path(), bad, b"payload").is_err(),
            "write_output_file should reject '{bad}'"
        );
        assert!(
            try_asset_node(bad, b"payload").is_err(),
            "try_asset_node should reject '{bad}'"
        );
    }

    for protected in [
        ".ket/config.json",
        ".KET/config.json",
        ".git/hooks/post-checkout",
        ".GIT/hooks/post-checkout",
        ".ket-lens/manifest.json",
    ] {
        assert!(
            output_path(dir.path(), protected).is_err(),
            "output_path should reject protected '{protected}'"
        );
        assert!(
            try_asset_node(protected, b"payload").is_err(),
            "try_asset_node should reject protected '{protected}'"
        );
    }
}

#[test]
fn project_ignores_blocks_ntfs_bypass_components_while_ignoring_exact_skip_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let mut ignores = ProjectIgnores::new(dir.path());

    for exact_skip in [
        ".git/hooks/post-checkout",
        ".ket/config.json",
        ".ket-lens/manifest.json",
        "node_modules/pkg/index.js",
    ] {
        assert!(
            ignores.ignored(Path::new(exact_skip), false).unwrap(),
            "exact skipped path '{exact_skip}' should be ignored"
        );
    }

    assert!(!ignores.ignored(Path::new("src/app.ts"), false).unwrap());

    for bad in [
        ".ket./config.json",
        ".git /hooks/post-checkout",
        "foo::$DATA",
        "CON",
        "NUL.txt",
        "COM1",
        "KET~1/config.json",
        "GIT~1/hooks/post-checkout",
        "KET-LE~1/manifest.json",
        ".GIT~1/config",
        ".KET~1/state.json",
        "src/bad\0file.ts",
        "src/bad\nfile.ts",
        "../outside.ts",
    ] {
        assert!(
            ignores.ignored(Path::new(bad), false).is_err(),
            "ProjectIgnores::ignored should reject '{bad}'"
        );
    }

    #[cfg(unix)]
    assert!(ignores.ignored(Path::new("src\\lib.ts"), false).is_err());
}

#[test]
fn export_polyglot_graph_refuses_tampered_ntfs_asset_nodes() {
    let reg = create_default_language_registry();
    for bad in [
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
    ] {
        let out = tempfile::tempdir().unwrap();
        let graph = SemanticGraph::new(vec![asset_node(bad, b"pwned")]);
        assert!(
            reg.export_polyglot_graph(&graph, out.path()).is_err(),
            "export_polyglot_graph should reject '{bad}'"
        );
        assert!(!out.path().join(".ket").exists());
        assert!(!out.path().join(".git").exists());
    }
}

#[cfg(unix)]
#[test]
fn output_and_resolve_refuse_symlink_escape_outside_root() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), root.path().join("escaped")).unwrap();

    assert!(output_path(root.path(), "escaped/pwn.txt").is_err());
    assert!(resolve_output_file(root.path(), "escaped/pwn.txt").is_err());
    assert!(write_output_file(root.path(), "escaped/pwn.txt", b"no").is_err());
    assert!(!outside.path().join("pwn.txt").exists());
}

#[test]
fn project_files_fast_walker_matches_project_ignores_oracle() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    std::fs::write(root.join(".gitignore"), "*.log\nbuild/\n!keep.log\n").unwrap();
    std::fs::create_dir_all(root.join("src/nested/deep")).unwrap();
    std::fs::create_dir_all(root.join("build/sub")).unwrap();
    std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(root.join(".claude")).unwrap();
    std::fs::create_dir_all(root.join("empty_dir")).unwrap();

    std::fs::write(root.join("root.log"), "ignored").unwrap();
    std::fs::write(root.join("keep.log"), "whitelisted").unwrap();
    std::fs::write(root.join("build/sub/out.js"), "ignored").unwrap();
    std::fs::write(root.join("node_modules/pkg/index.js"), "skipped").unwrap();
    std::fs::write(root.join(".claude/settings.local.json"), "{}").unwrap();
    std::fs::write(root.join(".claude/shared.json"), "{}").unwrap();
    std::fs::write(root.join("src/app.ts"), "export const x = 1;").unwrap();
    std::fs::write(root.join("src/nested/.ketignore"), "*.tmp\n!important.tmp\n").unwrap();
    std::fs::write(root.join("src/nested/a.tmp"), "ignored").unwrap();
    std::fs::write(root.join("src/nested/important.tmp"), "kept").unwrap();
    std::fs::write(root.join("src/nested/deep/code.rs"), "pub fn f() {}").unwrap();
    std::fs::write(root.join("src/nested/deep/debug.log"), "ignored").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(root.join("src/app.ts"), root.join("src/link.ts")).unwrap();
        symlink(root.join("src/nested"), root.join("src/dir_link")).unwrap();
    }

    let fast_files = ket_lang::project_files(root).unwrap();

    let mut oracle_ignores = ProjectIgnores::new(root);
    let mut dirs = vec![root.to_path_buf()];
    let mut oracle_files = Vec::new();
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let rel = path.strip_prefix(root).unwrap();
            if oracle_ignores.ignored(rel, kind.is_dir()).unwrap() {
                continue;
            }
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file() {
                oracle_files.push(path);
            }
        }
    }
    oracle_files.sort();
    assert_eq!(fast_files, oracle_files);
    assert!(fast_files.iter().any(|p| p.ends_with("keep.log")));
    assert!(fast_files.iter().any(|p| p.ends_with("important.tmp")));
    assert!(!fast_files.iter().any(|p| p.ends_with("root.log")));
    assert!(!fast_files.iter().any(|p| p.ends_with("settings.local.json")));
    assert!(fast_files.iter().any(|p| p.ends_with(".claude/shared.json")));
}

#[test]
fn chunk_store_write_batch_publishes_deduplicates_and_sweeps_stale_staging() {
    let dir = tempfile::tempdir().unwrap();
    let ket_dir = dir.path().join(".ket");
    std::fs::create_dir_all(&ket_dir).unwrap();
    let stale_staging = ket_dir.join(".staging-chunks-crashed");
    std::fs::create_dir_all(&stale_staging).unwrap();
    std::fs::write(stale_staging.join("partial"), b"incomplete").unwrap();

    let store = ket_lang::ChunkStore::open(dir.path()).unwrap();
    let batched = store.with_write_batch();
    let codecs = ket_lang::StorageCodecRegistry::default();

    let mut refs = Vec::new();
    let shared_payload = vec![0x00, 0xCA, 0xFE, 0xBA, 0xBE, 0x42, 0x99];
    for idx in 0..40u32 {
        let payload = if idx % 5 == 0 {
            shared_payload.clone()
        } else {
            let mut b = vec![0u8; 4096];
            for (j, byte) in b.iter_mut().enumerate() {
                *byte = ((idx as usize * 31 + j * 17) & 0xff) as u8;
            }
            b
        };
        let br = batched
            .ingest_bytes(
                &payload,
                "application/octet-stream",
                Some(&format!("assets/bin_{idx}.bin")),
                None,
                &codecs,
            )
            .unwrap();
        refs.push((br, payload));
    }
    batched.flush_batch().unwrap();

    assert!(
        !stale_staging.exists(),
        "stale chunk staging directory must be swept"
    );
    for entry in std::fs::read_dir(&ket_dir).unwrap().flatten() {
        assert!(
            !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".staging-chunks-"),
            "no chunk staging directory may remain after flush"
        );
    }

    let reader = ket_lang::ChunkStore::open_readonly(dir.path());
    for (br, expected) in &refs {
        let mf_hash = br.chunk_manifest.as_deref().unwrap();
        reader.verify_manifest_and_chain(mf_hash, &codecs).unwrap();
        let restored = reader.reconstruct_blob_with_registry(br, &codecs).unwrap();
        assert_eq!(&restored, expected);
    }
}
