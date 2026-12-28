use ket_crypto::ActorKeyPair;
use ket_daemon::plugins::{Artifact, Package, Release};
use std::{fs, path::Path, process::Command};
const TOY: &[u8] = include_bytes!("../../ket-lang/tests/fixtures/plugin_v2.py");

fn release(
    key: &ActorKeyPair,
    id: &str,
    version: &str,
    ext: &str,
    file: &str,
    bytes: &[u8],
) -> Release {
    let package = Package {
        id: id.into(),
        version: version.parse().unwrap(),
        protocol: "ket.plugin/v2".into(),
        semantic_schema: 1,
        storage_version: 1,
        extensions: vec![ext.into()],
        signatures: vec![],
        media_types: vec![],
        capabilities: if id == "toy" {
            ["language".into()].into()
        } else {
            ["resource".into(), "codec".into()].into()
        },
        platforms: [(
            "any".into(),
            Artifact {
                file: file.into(),
                sha512: ket_lang::sha512_hex(bytes),
            },
        )]
        .into(),
    };
    Release {
        signature: key.sign_bytes(&package.payload().unwrap()).unwrap(),
        package,
    }
}

fn ket(root: &Path, args: &[&str], success: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("home"))
        .env_remove("KET_AUTO_INSTALL_PLUGINS")
        .args(args)
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.success(), success, "{args:?} {msg}");
    msg
}

#[test]
fn signed_mixed_workspace_offline_and_lenses() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let src = dir.path().join("src");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&src).unwrap();
    let run = |args: &[&str]| ket(&root, args, true);
    let key = ActorKeyPair::generate("publisher").unwrap();
    let toy = release(&key, "toy", "1.0.0", ".toy", "toy.py", TOY);
    let data = release(&key, "data", "1.0.0", ".data", "data.bin", b"data");
    let old = release(&key, "toy", "0.9.0", ".toy", "old.py", b"old");
    fs::write(
        src.join("index.json"),
        serde_json::to_vec(&[toy, old, data]).unwrap(),
    )
    .unwrap();
    fs::write(src.join("toy.py"), TOY).unwrap();
    fs::write(src.join("old.py"), b"old").unwrap();
    fs::write(src.join("data.bin"), b"data").unwrap();
    fs::write(root.join("foo.toy"), "fn foo() {}\n").unwrap();
    fs::write(root.join("asset.data"), "text").unwrap();
    run(&[
        "plugin",
        "source",
        "add",
        "local",
        src.to_str().unwrap(),
        "--public-key",
        &key.public_key_b64,
    ]);
    let miss = ket(
        &root,
        &["init", "--offline", "--auto-install-plugins"],
        false,
    );
    assert!(
        miss.contains("toy@1.0.0") && miss.contains("data@1.0.0"),
        "{miss}"
    );
    run(&["plugin", "sync", "--discover", "--path", "asset.data"]);
    assert!(!dir.path().join("home/plugins/toy").exists());
    run(&["init", "--auto-install-plugins"]);
    run(&["plugin", "verify"]);
    run(&["plugin", "test", src.join("toy.py").to_str().unwrap()]);
    assert!(run(&["plugin", "list"]).contains("toy@1.0.0"));
    run(&["plugin", "bundle", "../bundle"]);
    fs::write(root.join("foo.toy"), "fn foo() { green }\n").unwrap();
    assert!(run(&["diff"]).contains("green"));
    run(&["land", "-m", "green"]);
    run(&["sync"]);
    run(&["push", ".", "../published"]);
    run(&[
        "clone",
        "../published",
        "../cloned",
        "--auto-install-plugins",
    ]);
    assert_eq!(
        fs::read_to_string(dir.path().join("cloned/foo.toy")).unwrap(),
        "fn foo() { green }\n"
    );
    run(&["plugin", "install", "toy@0.9.0"]);
    assert!(run(&["plugin", "list"]).contains("toy@0.9.0"));
    run(&["plugin", "install", "toy@1.0.0"]);
    fs::rename(&src, dir.path().join("gone")).unwrap();
    run(&["plugin", "sync", "--offline"]);
    let cache = dir
        .path()
        .join("home/plugins/toy")
        .join(ket_lang::sha512_hex(TOY))
        .join("toy.py");
    fs::remove_file(&cache).unwrap();
    run(&[
        "checkout",
        "F0",
        "--out",
        "../partial",
        "--path",
        "asset.data",
        "--offline",
    ]);
    assert!(!cache.exists());
    assert!(dir.path().join("partial/asset.data").is_file());
    assert!(!dir.path().join("partial/foo.toy").exists());
    assert!(ket(
        &root,
        &["checkout", "F0", "--out", "../full", "--offline"],
        false
    )
    .contains("Missing offline"));
    fs::write(&cache, TOY).unwrap();
    run(&[
        "checkout",
        "F0",
        "--out",
        "../full",
        "--plugin-root",
        "../bundle",
        "--offline",
    ]);
    assert_eq!(
        fs::read_to_string(dir.path().join("full/foo.toy")).unwrap(),
        "fn foo() {}\n"
    );
    fs::write(cache, b"modified").unwrap();
    assert!(ket(&root, &["plugin", "verify"], false).contains("SHA-512"));
}

#[test]
fn untrusted_ambiguous_incompatible_and_tampered() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let key = ActorKeyPair::generate("publisher").unwrap();
    let mut a = release(&key, "toy", "1.0.0", ".toy", "toy.py", TOY);
    let b = release(&key, "other", "1.0.0", ".toy", "other.bin", b"x");
    let publish = |index: &[Release]| {
        fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(index).unwrap(),
        )
        .unwrap();
    };
    let add = [
        "plugin",
        "source",
        "add",
        "src",
        "..",
        "--public-key",
        &key.public_key_b64,
    ];
    publish(&[a.clone(), b]);
    ket(&root, &add, true);
    fs::write(root.join("foo.toy"), "fn foo() {}").unwrap();
    assert!(ket(&root, &["init", "--auto-install-plugins"], false).contains("Ambiguous"));
    fs::write(dir.path().join("toy.py"), b"modified").unwrap();
    assert!(ket(&root, &["plugin", "install", "toy"], false).contains("SHA-512"));
    a.package.storage_version = 9;
    publish(&[a.clone()]);
    assert!(ket(&root, &["plugin", "install", "toy"], false).contains("signature"));
    a.signature = key.sign_bytes(&a.package.payload().unwrap()).unwrap();
    publish(&[a]);
    assert!(ket(&root, &["plugin", "install", "toy"], false).contains("Incompatible"));
    ket(&root, &["plugin", "source", "remove", "src"], true);
    assert!(ket(&root, &["plugin", "install", "toy", "--offline"], false).contains("No trusted"));
}

#[test]
fn signed_magic_selects_only_matching_artifacts_and_warm_init_needs_no_source() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("one");
    let second = tmp.path().join("two");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&second).unwrap();
    let key = ActorKeyPair::generate("publisher").unwrap();
    let mut r = release(&key, "toy", "1.0.0", ".toy", "toy.py", TOY);
    r.package.signatures.push(hex::encode("fn marker"));
    r.signature = key.sign_bytes(&r.package.payload().unwrap()).unwrap();
    fs::write(
        tmp.path().join("index.json"),
        serde_json::to_vec(&[r]).unwrap(),
    )
    .unwrap();
    fs::write(tmp.path().join("toy.py"), TOY).unwrap();
    ket(
        &root,
        &[
            "plugin",
            "source",
            "add",
            "trusted",
            "..",
            "--public-key",
            &key.public_key_b64,
        ],
        true,
    );
    for dir in [&root, &second] {
        fs::write(dir.join("custom.zzz"), "fn marker() {}\n").unwrap();
    }
    ket(&root, &["init", "--auto-install-plugins"], true);
    fs::remove_file(tmp.path().join("toy.py")).unwrap();
    fs::remove_file(tmp.path().join("index.json")).unwrap();
    ket(
        &second,
        &["init", "--auto-install-plugins", "--offline"],
        true,
    );
    let manifest = fs::read_to_string(second.join(".ket-lens/manifest.json")).unwrap();
    assert!(manifest.contains("toy_custom_zzz_marker"), "{manifest}");
    ket(&second, &["plugin", "remove", "toy"], true);
    assert!(ket(&second, &["plugin", "list"], true).trim().is_empty());
}
