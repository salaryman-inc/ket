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
