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
        } else if matches!(id, "header" | "data") {
            ["resource.diff".into(), "resource.inspect".into()].into()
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

#[test]
fn reviewed_contract_history_offline_mirror_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let source = dir.path().join("registry");
    let home = dir.path().join("home/plugins");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&source).unwrap();
    let key = ActorKeyPair::generate("publisher").unwrap();
    let next = [TOY, b"\n"].concat();
    let first = release(&key, "toy", "1.0.0", ".toy", "first.py", TOY);
    let second = release(&key, "toy", "2.0.0", ".toy", "second.py", &next);
    fs::write(
        source.join("index.json"),
        serde_json::to_vec(&[first, second]).unwrap(),
    )
    .unwrap();
    fs::write(source.join("first.py"), TOY).unwrap();
    fs::write(source.join("second.py"), &next).unwrap();
    let run = |args: &[&str]| ket(&root, args, true);
    run(&[
        "plugin",
        "source",
        "add",
        "team",
        "../registry",
        "--public-key",
        &key.public_key_b64,
    ]);
    run(&["plugin", "install", "toy@1.0.0"]);
    fs::write(root.join("foo.toy"), "fn foo() {}\n").unwrap();
    fs::write(root.join("plain.abc"), "alpha\n").unwrap();
    run(&["init", "--auto-install-plugins"]);
    let current = || run(&["plugin", "show"]);
    let before = current();
    run(&["track", "create", "frozen"]);
    assert!(!before.contains(dir.path().to_str().unwrap()));
    let event: serde_json::Value = serde_json::from_str(&before).unwrap();
    let fork = dir.path().join("fork");
    fs::create_dir(&fork).unwrap();
    let mut draft = event["contract"].clone();
    draft["manifest"]["toy"]["publisher"] = serde_json::json!("0".repeat(128));
    fs::write(fork.join("ket.plugins"), draft.to_string()).unwrap();
    fs::write(fork.join("code.toy"), "fn other() {}").unwrap();
    assert!(ket(&fork, &["init", "--auto-install-plugins"], false).contains("Publisher mismatch"));
    draft["manifest"]["toy"]["publisher"] =
        event["contract"]["manifest"]["toy"]["publisher"].clone();
    draft["manifest"]["toy"]["operations"]["view"] = serde_json::json!(["language"]);
    draft["manifest"]["toy"]["optional"] = serde_json::json!(["view"]);
    fs::write(fork.join("ket.plugins"), draft.to_string()).unwrap();
    ket(&fork, &["init", "--auto-install-plugins"], true);
    fs::write(home.join("policy.json"), r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    assert!(!ket(&fork, &["plugin", "resolve", "view"], true).contains("toy"));
    assert!(ket(&fork, &["plugin", "resolve", "edit"], false).contains("revoked"));
    fs::remove_file(home.join("policy.json")).unwrap();
    assert!(run(&[
        "plugin",
        "show",
        "--since",
        event["digest"].as_str().unwrap()
    ])
    .is_empty());
    run(&["plugin", "install", "toy@2.0.0"]);
    assert_eq!(current(), before);
    assert!(run(&["diff"]).contains("2.0.0"));
    run(&["land", "-m", "upgrade toy"]);
    assert!(current().contains("2.0.0"));
    assert_eq!(run(&["plugin", "show", "--frontier", "F0"]), before);
    assert_eq!(run(&["plugin", "show", "--track", "frozen"]), before);
    run(&["checkout", "track:frozen", "--out", "../frozen"]);
    assert!(fs::read_to_string(dir.path().join("frozen/ket.plugins"))
        .unwrap()
        .contains("1.0.0"));
    run(&["plugin", "bundle", "../bundle"]);
    let offline_root = dir.path().join("isolated/client");
    fs::create_dir_all(&offline_root).unwrap();
    ket(
        &offline_root,
        &[
            "plugin",
            "source",
            "add",
            "team",
            "../../bundle/team",
            "--public-key",
            &key.public_key_b64,
            "--offline",
        ],
        true,
    );
    ket(
        &offline_root,
        &["plugin", "--root", "../../bundle", "sync"],
        true,
    );
    ket(
        &offline_root,
        &["plugin", "--root", "../../bundle", "verify", "--offline"],
        true,
    );
    let old = ket_lang::sha512_hex(TOY);
    fs::remove_file(home.join("toy").join(&old).join("first.py")).unwrap();
    fs::rename(&source, dir.path().join("disconnected")).unwrap();
    let mirror = dir.path().join("retained");
    fs::create_dir(&mirror).unwrap();
    fs::write(mirror.join(&old), TOY).unwrap();
    fs::write(
        home.join("mirrors.json"),
        serde_json::json!({"team":mirror}).to_string(),
    )
    .unwrap();
    run(&["checkout", "F0", "--out", "../historical"]);
    fs::remove_file(mirror.join(&old)).unwrap();
    run(&[
        "plugin",
        "resolve",
        "verify",
        "--frontier",
        "F0",
        "--offline",
    ]);
    fs::write(home.join("policy.json"), r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    let error = ket(
        &root,
        &["plugin", "resolve", "verify", "--frontier", "F0"],
        false,
    );
    assert!(
        error.contains("Verify requires toy") && error.contains("revoked"),
        "{error}"
    );
    run(&[
        "checkout",
        "F0",
        "--path",
        "plain.abc",
        "--out",
        "../unrelated",
    ]);
    if ket_lang::sandbox::probe_sandbox_capabilities().full_isolation() {
        let mut toy = ket_lang::asset_node("foo.toy", b"fn foo() {}");
        toy.language = "toy".into();
        toy.kind = ket_core::NodeKind::Function;
        let graph = ket_core::SemanticGraph::new([
            toy,
            ket_lang::asset_node("ket.plugins", &fs::read(root.join("ket.plugins")).unwrap()),
        ]);
        let job = ket_daemon::verifier::Job {
            subject: ket_crypto::verification::Subject {
                repository: "private".into(),
                frontier_id: "F1".into(),
                merkle_root_hex: graph.merkle_root_hex(),
                authors: std::collections::BTreeSet::new(),
                state_sha512: ket_lang::sha512_hex(b"fixture"),
            },
            graph: graph.clone(),
            base: graph,
            track: "main".into(),
            witnesses: vec![],
            tests: ket_lang::suites::TestPolicy::default(),
            lease: String::new(),
        };
        fs::write(
            dir.path().join("input.job"),
            serde_json::to_vec(&job).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.path().join("worker.json"),
            serde_json::to_vec(&ActorKeyPair::generate("runner").unwrap()).unwrap(),
        )
        .unwrap();
        let args = [
            "runner",
            "--job",
            "../input.job",
            "--key",
            "../worker.json",
            "--builder-id",
            "fixture",
            "--toolchain",
            "fixture",
        ];
        run(&args);
        fs::write(home.join("policy.json"), r#"{"revoked":["toy@2.0.0"]}"#).unwrap();
        assert!(ket(&root, &args, false).contains("Verify requires toy"));
    }
    fs::write(home.join("policy.json"), r#"{"capabilities":[]}"#).unwrap();
    fs::write(root.join("foo.toy"), "fn foo() { changed }\n").unwrap();
    assert!(run(&["diff"]).contains("+fn foo() { changed }"));
    assert!(ket(&root, &["land", "-m", "blocked"], false).contains("Blocked"));
}

#[test]
fn portable_text_opaque_and_forged_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let mut c = ket_daemon::plugins::Contract::default();
    c.opaque.insert("private.raw".into());
    c.propose(&root).unwrap();
    for path in ["plain.raw", "private.raw"] {
        fs::write(root.join(path), "old\n").unwrap();
    }
    ket(&root, &["init"], true);
    for path in ["plain.raw", "private.raw"] {
        fs::write(root.join(path), "new\n").unwrap();
    }
    let out = ket(&root, &["diff"], true);
    assert_eq!(out.matches("+new").count(), 1, "{out}");
    assert!(out.contains("Opaque"), "{out}");
    c.schema_version = 2;
    assert!(c.propose(&root).is_err());
}

#[test]
fn signed_resource_edit_optional_view_and_disconnected_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let src = dir.path().join("catalog");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&src).unwrap();
    let key = ActorKeyPair::generate("publisher").unwrap();
    let mut releases = vec![];
    for (id, ext, bytes) in [
        (
            "records",
            ".records",
            include_bytes!("../../../plugins/resources/records.py").as_slice(),
        ),
        (
            "header",
            ".hdr",
            include_bytes!("../../../plugins/resources/header.py").as_slice(),
        ),
    ] {
        let file = format!("{id}.py");
        fs::write(src.join(&file), bytes).unwrap();
        ket(
            &root,
            &["plugin", "test", src.join(&file).to_str().unwrap()],
            true,
        );
        releases.push(release(&key, id, "1.0.0", ext, &file, bytes));
    }
    fs::write(
        src.join("index.json"),
        serde_json::to_vec(&releases).unwrap(),
    )
    .unwrap();
    ket(
        &root,
        &[
            "plugin",
            "source",
            "add",
            "local",
            src.to_str().unwrap(),
            "--public-key",
            &key.public_key_b64,
        ],
        true,
    );
    let original = "a=1\r\nb=@items.json#price\r\n";
    fs::write(root.join("demo.records"), original).unwrap();
    let binary = b"blob=\0\xff\x01";
    fs::write(root.join("binary.records"), binary).unwrap();
    fs::write(root.join("items.json"), "{\"price\": 1}\n").unwrap();
    fs::write(root.join("doc.md"), "# Hello\n\n[Catalog](items.json)\n").unwrap();
    fs::write(root.join("sample.hdr"), "KET1").unwrap();
    ket(&root, &["init", "--auto-install-plugins"], true);
    let mut large = vec![0u8; ket_lang::text_merge::MAX_BYTES + 1];
    large[..4].copy_from_slice(b"KET9");
    fs::write(root.join("sample.hdr"), large).unwrap();
    let diff = ket(&root, &["diff"], true);
    assert!(diff.contains("Header 4b455431 -> 4b455439"), "{diff}");
    fs::write(root.join("sample.hdr"), "KET2").unwrap();
    let diff = ket(&root, &["diff"], true);
    assert!(diff.contains("Header 4b455431 -> 4b455432"), "{diff}");
    fs::write(
        root.join("demo.records"),
        original.replace("a=1", "a=INVALID"),
    )
    .unwrap();
    ket(&root, &["land", "-m", "invalid"], false);
    fs::write(root.join("demo.records"), original.replace("a=1", "a=2")).unwrap();
    ket(&root, &["land", "-m", "change"], true);
    fs::rename(&src, dir.path().join("gone")).unwrap();
    for release in &releases {
        let artifact = &release.package.platforms["any"];
        fs::remove_file(
            dir.path()
                .join("home/plugins")
                .join(&release.package.id)
                .join(&artifact.sha512)
                .join(&artifact.file),
        )
        .unwrap();
    }
    fs::write(root.join("sample.hdr"), "KET3").unwrap();
    let diff = ket(&root, &["diff"], true);
    assert!(diff.contains("KET3") && !diff.contains("Header "), "{diff}");
    fs::write(root.join("demo.records"), original.replace("a=1", "a=3")).unwrap();
    let error = ket(&root, &["land", "-m", "blocked"], false);
    assert!(error.contains("plugin sync"), "{error}");
    ket(
        &root,
        &["checkout", "F0", "--out", "../restored", "--offline"],
        true,
    );
    assert_eq!(
        fs::read(dir.path().join("restored/binary.records")).unwrap(),
        binary
    );
    assert_eq!(
        fs::read(dir.path().join("restored/demo.records")).unwrap(),
        original.as_bytes()
    );
}
