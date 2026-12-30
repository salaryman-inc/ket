use ket_core::{NodeKind, Witness};
use ket_lang::{
    asset_bytes_with_store, create_default_language_registry, try_asset_node_with_store,
    ChunkStore, StorageCodecRegistry,
};
use std::fs;
use std::path::Path;
use std::process::Command;

fn put(root: &Path, path: &str, content: impl AsRef<[u8]>) {
    let file = root.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, content).unwrap();
}

#[test]
fn ignores_nested_rules_and_exports_assets_without_typescript() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, ".gitignore", "*.ts\n*.tmp\n/generated/\n");
    put(
        root,
        ".ketignore",
        "private/**\n!public.tmp\n!node_modules/\n",
    );
    put(root, "lib/.ketignore", "secret*\n!keep.tmp\n");
    for dir in [
        ".ket",
        ".git",
        ".venv",
        "target",
        "node_modules",
        "generated",
        "private",
        ".ket-lens",
    ] {
        put(root, &format!("{dir}/invalid.py"), [0xff]);
    }
    for path in ["lib/secret.rs", "lib/other.tmp", "skip.ts"] {
        put(root, path, "ignored");
    }
    let binary = [0, 0xff, b'@', b'{', 0x84, b'\r', b'\n'];
    for path in [
        "public.tmp",
        "lib/keep.tmp",
        "lib/icon.png",
        "bin.rs",
        "extra.wasm",
    ] {
        put(root, path, binary);
    }
    put(root, "Cargo.lock", "# @{lock}\r\nversion = 4\r\n");
    put(root, "large", vec![b'X'; 1_100_000]);
    let registry = create_default_language_registry();
    let chunk_store = ChunkStore::open(root).unwrap();
    let codecs = StorageCodecRegistry::default();
    let project = registry
        .ingest_polyglot_repo_with_store(root, Some(&chunk_store), &codecs)
        .unwrap();
    assert!(project.languages_detected.is_empty());
    assert_eq!(project.assets_ingested, 10);
    for path in ["public.tmp", "lib/keep.tmp", "lib/icon.png", "bin.rs", "extra.wasm", "large"] {
        let asset = project.graph.find_asset_by_path(path).unwrap();
        assert!(asset.body.is_empty(), "binary/large asset {path} must not inline body");
        assert!(asset.blob_ref.is_some(), "binary/large asset {path} must carry BlobRef");
    }
    let out = tempfile::tempdir().unwrap();
    let written = registry
        .export_polyglot_graph(&project.graph, out.path())
        .unwrap();
    assert_eq!(written.len(), 10);
    for path in [
        "public.tmp",
        "lib/keep.tmp",
        "lib/icon.png",
        "bin.rs",
        "extra.wasm",
        "Cargo.lock",
        "large",
    ] {
        assert_eq!(
            fs::read(root.join(path)).unwrap(),
            fs::read(out.path().join(path)).unwrap()
        );
    }
    let mut edited = project.graph.clone();
    let old_wasm = edited.find_asset_by_path("extra.wasm").unwrap().clone();
    let mut replacement = try_asset_node_with_store(
        "extra.wasm",
        &[0xff, 2],
        &chunk_store,
        old_wasm.blob_ref.as_deref(),
        &codecs,
    )
    .unwrap();
    replacement.id = old_wasm.id;
    assert_eq!(
        asset_bytes_with_store(&replacement, Some(&chunk_store), &codecs).unwrap(),
        [0xff, 2]
    );
    edited.upsert_node(replacement);
    let written = registry
        .export_dirty_modules(&project.graph, &edited, out.path())
        .unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(fs::read(out.path().join("extra.wasm")).unwrap(), [0xff, 2]);
}

#[test]
fn svelte_interprets_relative_imports_and_project_types() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(
        root,
        "tsconfig.json",
        r#"{"extends":"./base.json","include":["src/**/*.ts"]}"#,
    );
    put(
        root,
        "base.json",
        r#"{"compilerOptions":{"module":"ESNext","moduleResolution":"bundler","strict":true,"types":["widget"],"paths":{"@/*":["./src/*"]}}}"#,
    );
    put(
        root,
        "node_modules/@types/widget/index.d.ts",
        "declare const widget: number;",
    );
    put(
        root,
        "node_modules/dep/index.d.ts",
        "export function dep(x: number): number;",
    );
    put(root, "src/lib.ts", "export const value = 1;");
    put(
        root,
        "src/routes/Page.svelte",
        r#"<script lang="ts">
import { dep } from "dep";
import { value } from "../lib";
import { value as other } from "@/lib";
export function total(): number { return dep(widget + value + other); }
</script><div>{total()}</div>"#,
    );
    let registry = create_default_language_registry();
    let mut graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let adapter = registry.get_adapter("svelte").unwrap();
    let good = adapter.verify(&graph, &[]).unwrap();
    assert!(good.ok, "{good:?}");
    let mut function = graph
        .nodes
        .values()
        .find(|n| n.name == "total")
        .unwrap()
        .clone();
    function.body = "export function total(): number { return dep('bad'); }".into();
    function.symbol_spans.clear();
    graph.upsert_node(function);
    let bad = adapter.verify(&graph, &[]).unwrap();
    assert!(!bad.ok, "{bad:?}");
    assert!(bad.type_errors.join("").contains("TS2345"), "{bad:?}");
    assert!(!root.join("src/routes/Page.svelte.ts").exists());
}

#[test]
fn cargo_uses_real_workspace_lock_and_path_dependency_for_checks_and_witnesses() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['app','support']\nresolver='2'\n",
    );
    put(
        root,
        "support/Cargo.toml",
        "[package]\nname='support'\nversion='0.1.0'\nedition='2021'\n",
    );
    put(root, "support/src/lib.rs", "pub fn number() -> i32 { 41 }");
    put(root, "app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nsupport={path='../support'}\n");
    put(
        root,
        "app/src/lib.rs",
        "mod extra;\nuse crate::extra::one;\npub fn answer() -> i32 { support::number() + one() }",
    );
    put(root, "app/src/extra.rs", "pub fn one() -> i32 { 1 }");
    assert!(Command::new("cargo")
        .current_dir(root)
        .args(["generate-lockfile", "--offline"])
        .status()
        .unwrap()
        .success());
    let registry = create_default_language_registry();
    let mut graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let mut function = graph
        .nodes
        .values()
        .find(|n| n.name == "answer")
        .unwrap()
        .clone();
    let good = registry
        .verify_polyglot_graph(
            &graph,
            &[Witness {
                id: "answer".into(),
                description: "real crate".into(),
                target_nodes: vec![function.id.clone()],
                code: "assert_eq!(answer(), 42);".into(),
            }],
        )
        .unwrap();
    assert!(good.ok, "{good:?}");
    assert_eq!(good.witness_results.len(), 1);
    function.body = "pub fn answer() -> i32 { support::missing() }".into();
    function.symbol_spans.clear();
    graph.upsert_node(function);
    let bad = registry.verify_polyglot_graph(&graph, &[]).unwrap();
    assert!(
        !bad.ok && bad.type_errors.join("").contains("missing"),
        "{bad:?}"
    );
    assert!(!root.join("target").exists());
}

#[test]
fn python_witness_imports_dependency_installed_only_in_project_venv() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(
        root,
        "pyproject.toml",
        "[project]\nname='test'\nversion='1.0'\n",
    );
    put(
        root,
        "src/api.py",
        "from ket_venv_dependency import offset\n\ndef add_one(x):\n    return x + offset\n",
    );
    let python = if cfg!(windows) { "python" } else { "python3" };
    assert!(Command::new(python)
        .current_dir(root)
        .args(["-m", "venv", "--without-pip", ".venv"])
        .status()
        .unwrap()
        .success());
    let venv = root.join(if cfg!(windows) {
        ".venv/Scripts/python.exe"
    } else {
        ".venv/bin/python"
    });
    assert!(Command::new(venv).args(["-c", "from pathlib import Path; import sysconfig; (Path(sysconfig.get_path('purelib'))/'ket_venv_dependency.py').write_text('offset=1')"]).status().unwrap().success());
    let registry = create_default_language_registry();
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let target = graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Function)
        .unwrap();
    let witness = Witness {
        id: "venv".into(),
        description: "virtual environment".into(),
        target_nodes: vec![target.id.clone()],
        code: "assert add_one(41) == 42".into(),
    };
    let mut good = registry
        .verify_polyglot_graph(&graph, std::slice::from_ref(&witness))
        .unwrap();
    if !good.ok
        && good.sandbox.as_ref().is_some_and(|s| {
            s.violations
                .contains(&ket_core::SandboxViolationKind::SandboxUnavailable)
        })
    {
        let opt_in = ket_lang::SandboxPolicy::default().with_unsafe_allow_unsandboxed(true);
        good = registry
            .verify_polyglot_graph_with_sandbox(&graph, std::slice::from_ref(&witness), &opt_in)
            .unwrap();
    }
    assert!(good.ok, "{good:?}");
    assert_eq!(good.witness_results.len(), 1);
    put(
        root,
        "src/api.py",
        "import unavailable_ket_module\n\ndef check():\n    return 1\n",
    );
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let mut bad = registry.verify_polyglot_graph(&graph, &[]).unwrap();
    if !bad.ok
        && bad.sandbox.as_ref().is_some_and(|s| {
            s.violations
                .contains(&ket_core::SandboxViolationKind::SandboxUnavailable)
        })
    {
        let opt_in = ket_lang::SandboxPolicy::default().with_unsafe_allow_unsandboxed(true);
        bad = registry
            .verify_polyglot_graph_with_sandbox(&graph, &[], &opt_in)
            .unwrap();
    }
    assert!(
        !bad.ok && bad.type_errors.join("").contains("unavailable_ket_module"),
        "{bad:?}"
    );
}
