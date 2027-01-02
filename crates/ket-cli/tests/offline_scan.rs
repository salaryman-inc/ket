use ket_workspace::range::inventory::scan::scan;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn cli(root: &Path, args: &[&str], success: bool) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_ket"))
        .arg("scan")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.success(), success, "{result:?}");
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn explicit_errors_and_paginated_snapshots() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert_eq!(cli(root, &["--rev", "HEAD"], false)["status"], "fatal");
    assert_eq!(
        cli(&root.join("missing"), &[], false)["error"],
        "invalid_directory"
    );
    assert_eq!(cli(root, &[], true)["status"], "complete");
    for i in 0..501 {
        fs::write(root.join(format!("{i}.txt")), "plain").unwrap();
    }
    let snapshot = cli(root, &[], true);
    assert_eq!(snapshot["status"], "partial");
    assert_eq!(
        snapshot["pages"][0]["changes"].as_array().unwrap().len(),
        500
    );
    assert_eq!(snapshot["pages"][1]["changes"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["pages"][0]["pin"].as_str().unwrap().len(), 128);
    assert_eq!(snapshot["pages"][0]["pin"], snapshot["pages"][1]["pin"]);
    assert_eq!(snapshot, serde_json::to_value(scan(root, None)).unwrap());
    assert!(!root.join(".ket").exists());
}

#[test]
fn binary_and_sensitive_inputs_are_excluded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("binary.blood"), b"hidden\0data").unwrap();
    fs::write(root.join("private.pem"), "credential").unwrap();
    fs::write(
        root.join("valid.blood"),
        "namespace demo\nfn value() -> u64 { 1 }\n",
    )
    .unwrap();
    let report = cli(root, &[], true);
    assert_eq!(report["status"], "partial");
    assert_eq!(report["formats"]["blood"]["binaryFiles"], 1);
    assert_eq!(report["skipped"]["sensitive"], 1);
    assert_eq!(report["pages"][0]["changes"][0]["value"]["name"], "value");
    assert!(!report.to_string().contains("credential"));
    assert!(!report.to_string().contains("binary.blood"));
}

#[cfg(unix)]
mod checkout {
    use super::{cli, fs, scan, Command, Path, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    fn git(root: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.org",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn sha256_git_objects() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git(root, &["init", "-q", "--object-format=sha256"]);
        fs::write(
            root.join("demo.blood"),
            "namespace demo\nfn price() -> u64 { 7 }\n",
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "initial"]);
        let head = git(root, &["rev-parse", "HEAD"]);
        assert_eq!(head.len(), 64);
        assert_eq!(cli(root, &["--rev", "HEAD"], true)["input"]["commit"], head);
    }

    fn contents(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut result = BTreeMap::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            let bytes = if path.is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else if path.is_dir() {
                result.extend(contents(&path));
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            result.insert(path, bytes);
        }
        result
    }

    fn relationships(report: &Value) -> BTreeSet<(String, String, String)> {
        report["pages"][0]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["value"])
            .filter(|v| v["type"] == "relationship")
            .map(|v| {
                (
                    v["source"].as_str().unwrap().into(),
                    v["target"].as_str().unwrap().into(),
                    v["kind"].to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn revision_and_read_only_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &tmp.path().join("project");
        fs::create_dir(root).unwrap();
        git(root, &["init", "-q"]);
        let module = "namespace shop.cart\nfn price() -> u64 { 3 }\n";
        fs::write(root.join("a.blood"), module).unwrap();
        fs::write(
            root.join("z.blood"),
            "namespace checkout\nfn total() -> u64 { shop.cart.price() }\n",
        )
        .unwrap();
        let graph = ket_lang::create_default_language_registry()
            .ingest_polyglot_repo(root)
            .unwrap()
            .graph;
        let id = |n: &str| format!("n-{}", ket_lang::sha512_hex(n.as_bytes()));
        let mut expected = BTreeSet::new();
        for n in graph.nodes.values() {
            for edge in &n.edges {
                expected.insert((
                    id(&n.id),
                    id(&edge.to),
                    serde_json::to_string(&edge.kind).unwrap(),
                ));
            }
        }
        assert!(!expected.is_empty());
        let outside = tmp.path().join("outside.blood");
        fs::write(&outside, "namespace outside\nfn forbidden() -> u64 { 8 }\n").unwrap();
        symlink(&outside, root.join("link.blood")).unwrap();
        symlink(tmp.path(), root.join("escape")).unwrap();
        fs::write(
            root.join(".env.blood"),
            "namespace private\nfn confidential() -> u64 { 2 }\n",
        )
        .unwrap();
        fs::write(root.join(".gitignore"), "ignored.blood\n").unwrap();
        fs::write(
            root.join("ignored.blood"),
            "namespace hidden\nfn invisible() -> u64 { 0 }\n",
        )
        .unwrap();
        let marker = tmp.path().join("ran");
        let script = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
        fs::write(root.join("ket.plugins"),r#"{"manifest":{"rogue":{"entryPath":"./run","url":"https://invalid.example/PRIVATE_TOKEN"}}}"#).unwrap();
        fs::write(root.join("run"), &script).unwrap();
        fs::set_permissions(root.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "first"]);
        let first = git(root, &["rev-parse", "HEAD"]);
        let original = cli(root, &[], true);
        fs::write(root.join("a.blood"), module.replace('3', "4")).unwrap();
        git(root, &["commit", "-qam", "second"]);
        git(root, &["pack-refs", "--all"]);
        git(root, &["repack", "-ad"]);
        fs::write(
            root.join("z.blood"),
            "namespace checkout\nfn dirty() -> u64 { 9 }\n",
        )
        .unwrap();
        for hook in ["post-checkout", "post-index-change", "fsmonitor"] {
            let path = root.join(".git/hooks").join(hook);
            fs::write(&path, &script).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        git(root, &["config", "core.fsmonitor", ".git/hooks/fsmonitor"]);
        git(root, &["config", "filter.fixture.smudge", "./run"]);
        fs::write(root.join(".gitattributes"), "*.blood filter=fixture\n").unwrap();
        let before = contents(root);
        let mut modes = vec![];
        for path in before
            .keys()
            .map(PathBuf::as_path)
            .chain([root.as_path()])
            .filter(|p| !p.is_symlink())
        {
            let permissions = path.metadata().unwrap().permissions();
            let mut locked = permissions.clone();
            locked.set_readonly(true);
            fs::set_permissions(path, locked).unwrap();
            modes.push((path, permissions));
        }
        let current = cli(root, &[], true);
        let old = cli(root, &["--rev", "HEAD~1"], true);
        assert_eq!(before, contents(root));
        for (path, mode) in modes {
            fs::set_permissions(path, mode).unwrap();
        }
        assert!(!marker.exists());
        assert_eq!(old["input"]["commit"], first);
        let tree = cli(
            root,
            &["--rev", old["input"]["tree"].as_str().unwrap()],
            true,
        );
        assert!(tree["input"]["commit"].is_null());
        assert_eq!(relationships(&tree), expected);
        assert_eq!(old["input"]["sha256"], original["input"]["sha256"]);
        assert_ne!(old["input"]["sha256"], current["input"]["sha256"]);
        assert_eq!(current["input"]["kind"], "directory");
        assert_eq!(relationships(&old), expected);
        assert!(current.to_string().contains("dirty"));
        assert!(!old.to_string().contains("dirty"));
        for report in [&current, &old] {
            assert_eq!(report["status"], "partial");
            assert_eq!(report["skipped"]["plugin_request"], 1);
            assert_eq!(report["skipped"]["link_or_special"], 2);
            assert_eq!(report["skipped"]["sensitive"], 1);
            for needle in [
                "PRIVATE_TOKEN",
                "forbidden",
                "invisible",
                "confidential",
                "touch ",
                ".env.blood",
            ] {
                assert!(!report.to_string().contains(needle));
            }
        }
        assert!(scan(root, Some("--help")).is_fatal());
        fs::write(
            root.join(".git/objects/info/alternates"),
            tmp.path().to_str().unwrap(),
        )
        .unwrap();
        assert!(scan(root, Some("HEAD")).is_fatal());
    }
}
