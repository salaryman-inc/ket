//! Real filters, graph linking, signed MCP edits and pointer-only lens synchronization.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use ket_core::{EdgeKind, VerificationResult};
use ket_crypto::sign_patch;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens, open_human_lens, sync_human_lens, KetWorkspaceServer,
    McpProfile,
};
use ket_lang::{derived::regenerate, sha512_hex};
use serde_json::json;
use std::{fs, path::Path, process::Command, sync::Arc};

const SIDE: &str = "icon.bin.ket-derived";

fn compile(dir: &Path) -> String {
    let src = dir.join("filter.c");
    fs::write(&src,r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(int argc,char **argv){
    if(getenv("HOME") || !getenv("SOURCE_DATE_EPOCH") || strcmp(getenv("SOURCE_DATE_EPOCH"),"0")) return 3;
    if(argc>1 && !strcmp(argv[1],"random")){struct timespec t; clock_gettime(CLOCK_REALTIME,&t); printf("%ld",t.tv_nsec); return 0;}
    if(argc>1 && !strcmp(argv[1],"read")) return fopen(argv[2],"r") ? 0 : 4;
    if(argc>1 && !strcmp(argv[1],"large")) {
        for(int i=0;i<33554433;i++) putchar(65);
        return 0;
    }
    if(argc==1) putchar(0);
    int c;
    while((c=getchar())!=EOF) putchar(c);
    return 0;
}
"#).unwrap();
    let tool = dir.join("filter");
    assert!(Command::new("cc")
        .arg(src)
        .arg("-o")
        .arg(&tool)
        .status()
        .unwrap()
        .success());
    let pin = sha512_hex(&fs::read(&tool).unwrap());
    fs::rename(tool, dir.join(&pin)).unwrap();
    pin
}

fn declare(root: &Path, pin: &str, args: &[&str]) {
    let recipe =
        json!({"recipeId":"icon","sources":["logo.svg"],"toolFingerprint":pin,"args":args});
    fs::write(root.join(SIDE), json!({"recipe":recipe}).to_string()).unwrap();
}

#[test]
fn derived_filters() {
    let tools = tempfile::tempdir().unwrap();
    std::env::set_var("KET_DERIVED_TOOLS", tools.path());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("logo.svg"), "before").unwrap();
    declare(root, &"0".repeat(128), &[]);
    assert!(regenerate(root, SIDE)
        .unwrap_err()
        .contains("missing pinned tool"));
    let pin = compile(tools.path());
    declare(root, &pin, &[]);
    #[cfg(target_os = "linux")]
    if ket_lang::sandbox::probe_sandbox_capabilities().backend
        != ket_lang::sandbox::SandboxBackend::LinuxBubblewrap
    {
        assert!(regenerate(root, SIDE).is_err());
        return;
    }
    regenerate(root, SIDE).unwrap();
    assert_eq!(fs::read(root.join("icon.bin")).unwrap(), b"\0before");
    declare(root, &pin, &["large"]);
    assert!(regenerate(root, SIDE).unwrap_err().contains("output limit"));
    declare(root, &pin, &["random"]);
    let err = regenerate(root, SIDE).unwrap_err();
    assert!(err.contains("non-deterministic"), "{err}");
    declare(
        root,
        &pin,
        &["read", root.join("logo.svg").to_str().unwrap()],
    );
    assert!(regenerate(root, SIDE).unwrap_err().contains("sandbox"));
    assert_eq!(fs::read(root.join("icon.bin")).unwrap(), b"\0before");
    declare(root, &pin, &[]);
    regenerate(root, SIDE).unwrap();
    check_lenses(root, tools.path(), &pin);
}

fn check_lenses(root: &Path, tools: &Path, pin: &str) {
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, key) = init_ket_workspace_in(root, "dev", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_owned());
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: ket_core::VerificationTimings::default(),
        sandbox: None,
    })));
    let graph = &ws.repo.graph;
    let source = &graph.find_asset_by_path("logo.svg").unwrap().id;
    let output = graph.find_asset_by_path("icon.bin").unwrap();
    assert!(output
        .edges
        .iter()
        .any(|e| e.kind == EdgeKind::DerivedFrom && e.to == *source));
    assert!(graph.incoming_referrers(source).contains(&output.id));
    let mut args = json!({"actorId":"dev","nodeId":source,"code":"changed","intent":"change logo"});
    let dry = ws.call_tool("ket_check", &args).unwrap();
    assert_eq!(dry["ok"], false, "{dry}");
    assert!(dry.to_string().contains("stale DerivedFrom"), "{dry}");
    let lens = tempfile::tempdir().unwrap();
    let peer = tempfile::tempdir().unwrap();
    for work in [lens.path(), peer.path()] {
        open_human_lens(&ws.registry, &ws.repo.graph, work, &ws.repo.frontier_id()).unwrap();
        assert_eq!(fs::read(work.join("icon.bin")).unwrap(), b"\0before");
    }
    fs::write(lens.path().join("logo.svg"), "after").unwrap();
    assert!(!ws.check_dir_readonly(lens.path()).unwrap().ok);
    regenerate(lens.path(), SIDE).unwrap();
    reject_forged_lock(&ws, lens.path());
    let check = ws.check_dir_readonly(lens.path()).unwrap();
    assert!(check.ok, "{check:?}");
    land_human_lens(lens.path(), &mut ws, "dev", "regenerate").unwrap();
    sync_human_lens(
        &ws.registry,
        &ws.repo.graph,
        peer.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    assert_eq!(fs::read(peer.path().join("icon.bin")).unwrap(), b"\0after");
    let node = ws.repo.graph.find_asset_by_path("icon.bin").unwrap();
    assert!(node.edges.iter().any(|e| e.kind == EdgeKind::DerivedFrom));
    assert!(node.body.is_empty());
    assert_eq!(
        node.blob_ref.as_ref().unwrap().sha512,
        sha512_hex(b"\0after")
    );
    assert!(!fs::read_to_string(root.join(".ket/log.jsonl"))
        .unwrap()
        .contains("ket-blob:"));
    declare(lens.path(), pin, &["text"]);
    regenerate(lens.path(), SIDE).unwrap();
    land_human_lens(lens.path(), &mut ws, "dev", "valid utf8 output").unwrap();
    let text = ws.repo.graph.find_asset_by_path("icon.bin").unwrap();
    assert!(text.body.is_empty());
    assert_eq!(text.blob_ref.as_ref().unwrap().sha512, sha512_hex(b"after"));
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, &key).unwrap());
    let land = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(land["ok"], false, "{land}");
    assert!(land.to_string().contains("stale DerivedFrom"), "{land}");
    fs::write(tools.join(pin), b"wrong").unwrap();
    let wrong = ws.check_dir_readonly(lens.path()).unwrap();
    assert!(wrong.type_errors.join("").contains("fingerprint mismatch"));
    fs::remove_file(tools.join(pin)).unwrap();
    let failed = ws.check_dir_readonly(lens.path()).unwrap();
    assert!(
        !failed.ok && failed.type_errors.join("").contains("missing pinned tool"),
        "{failed:?}"
    );
}

fn reject_forged_lock(ws: &KetWorkspaceServer, dir: &Path) {
    let lock = fs::read(dir.join(SIDE)).unwrap();
    let mut forged: serde_json::Value = serde_json::from_slice(&lock).unwrap();
    let bad = b"\0forged";
    forged["outputHash"] = json!(sha512_hex(bad));
    fs::write(dir.join(SIDE), forged.to_string()).unwrap();
    fs::write(dir.join("icon.bin"), bad).unwrap();
    let result = ws.check_dir_readonly(dir).unwrap();
    assert!(!result.ok && result.type_errors.join("").contains("stale DerivedFrom"));
    fs::write(dir.join(SIDE), lock).unwrap();
    fs::write(dir.join("icon.bin"), b"\0after").unwrap();
}

#[test]
fn resource_registry_links_multiple_sources_and_rejects_cycles() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for path in ["a.svg", "b.svg", "first.bin", "last.bin"] {
        fs::write(root.join(path), path).unwrap();
    }
    let declare_sources = |name: &str, sources: &[&str]| {
        let recipe = json!({"recipeId":"pack","sources":sources,"toolFingerprint":"1".repeat(128)});
        fs::write(
            root.join(format!("{name}.ket-derived")),
            json!({"recipe":recipe}).to_string(),
        )
        .unwrap();
    };
    declare_sources("first.bin", &["a.svg", "b.svg"]);
    declare_sources("last.bin", &["first.bin"]);
    let store = ket_lang::ChunkStore::open(root).unwrap();
    let registry = ket_lang::resource::create_default_resource_registry();
    let ingest = || {
        registry.ingest_directory(
            root,
            Some(&store),
            &ket_lang::StorageCodecRegistry::default(),
        )
    };
    let graph = ingest().unwrap();
    let first = graph.find_asset_by_path("first.bin").unwrap();
    let last = graph.find_asset_by_path("last.bin").unwrap();
    let deps = ket_lang::derived::contracts(&graph).unwrap();
    assert_eq!(deps[&first.id].source_node_ids.len(), 2);
    assert!(deps[&first.id].output_blob_ref.is_some());
    for src in ["a.svg", "b.svg"] {
        let node = graph.find_asset_by_path(src).unwrap();
        let cone = graph.dirty_cone(&[node.id.clone()].into());
        assert!(cone.contains(&first.id) && cone.contains(&last.id));
    }
    declare_sources("first.bin", &["last.bin"]);
    assert!(ingest().unwrap_err().contains("dependency cycle"));
}
