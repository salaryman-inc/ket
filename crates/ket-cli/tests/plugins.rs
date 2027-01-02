use ket_crypto::ActorKeyPair;
use ket_workspace::plugins::{Artifact, Package, Release};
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
        let job = ket_workspace::verifier::Job {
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
    let mut c = ket_workspace::plugins::Contract::default();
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

fn migration_workspace(
    id: &str,
    ext: &str,
    bytes: &[u8],
    files: &[(&str, &[u8])],
) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let src = dir.path().join("catalog");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&src).unwrap();
    for (path, data) in files {
        fs::write(root.join(path), data).unwrap();
    }
    ket(&root, &["init"], true);
    ket(&root, &["track", "create", "frozen"], true);
    let key = ActorKeyPair::generate("publisher").unwrap();
    fs::write(src.join("handler.py"), bytes).unwrap();
    let one = release(&key, id, "1.0.0", ext, "handler.py", bytes);
    let mut three = release(&key, id, "3.0.0", ext, "handler.py", bytes);
    three.package.semantic_schema = 3;
    three.signature = key.sign_bytes(&three.package.payload().unwrap()).unwrap();
    let mut catalog = vec![one, three];
    if id == "toy" {
        for (version, code) in [
            ("1.1.0", [bytes, b"\n"].concat()),
            (
                "1.2.0",
                std::str::from_utf8(bytes)
                    .unwrap()
                    .replace("exported=True", "exported=False")
                    .into_bytes(),
            ),
            (
                "1.3.0",
                std::str::from_utf8(bytes)
                    .unwrap()
                    .replace("]) for f in p[\"files\"]]", "]*2) for f in p[\"files\"]]")
                    .into_bytes(),
            ),
        ] {
            let file = format!("toy-{version}.py");
            fs::write(src.join(&file), &code).unwrap();
            catalog.push(release(&key, id, version, ext, &file, &code));
        }
    }
    if id == "records" {
        let replacement = std::str::from_utf8(bytes)
            .unwrap()
            .replace("id=\"records\"", "id=\"ledger\"")
            .replace("semanticSchema=1", "semanticSchema=4")
            .replace("    data = b", r#"    if method == "plugin/migrate":
        return {n["id"]: [m["id"] for m in params["after"] if n["name"] == m["name"]] for n in params["before"]}
    data = b"#);
        fs::write(src.join("ledger.py"), &replacement).unwrap();
        let mut ledger = release(
            &key,
            "ledger",
            "4.0.0",
            ext,
            "ledger.py",
            replacement.as_bytes(),
        );
        ledger.package.semantic_schema = 4;
        ledger.package.capabilities.insert("migrate".into());
        ledger.signature = key.sign_bytes(&ledger.package.payload().unwrap()).unwrap();
        catalog.push(ledger);
    }
    fs::write(
        src.join("index.json"),
        serde_json::to_vec(&catalog).unwrap(),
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
    ket(&root, &["plugin", "install", &format!("{id}@1.0.0")], true);
    dir
}

fn migrate(root: &Path, args: &[&str]) -> serde_json::Value {
    let mut cmd = vec!["plugin", "migrate"];
    cmd.extend_from_slice(args);
    serde_json::from_str(&ket(root, &cmd, true)).unwrap()
}

#[test]
fn language_migration_preview_and_compensation() {
    let bytes = b"fn foo() {}\n";
    let dir = migration_workspace("toy", ".toy", TOY, &[("foo.toy", bytes)]);
    let root = dir.path().join("repo");
    let log = || fs::read(root.join(".ket/log.jsonl")).unwrap_or_default();
    let before = log();
    let preview = migrate(&root, &[]);
    assert_eq!(preview, migrate(&root, &[]));
    assert_eq!(log(), before);
    let plan = preview["plan"].as_str().unwrap();
    assert!(ket(&root, &["plugin", "migrate", "--apply", "bad"], false).contains("Stale"));
    assert_eq!(log(), before);
    let landed = migrate(&root, &["--apply", plan]);
    assert!(landed["patch"].is_string());
    assert!(ket(&root, &["plugin", "show", "--track", "frozen"], true).contains("null"));
    assert!(ket(&root, &["plugin", "show", "--frontier", "F0"], true).contains("null"));
    ket(&root, &["plugin", "install", "toy@3.0.0"], true);
    let preview = migrate(&root, &[]);
    let landed = migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    let patch = landed["patch"].as_str().unwrap();
    let rollback = migrate(&root, &["--rollback", patch]);
    let signed = log();
    migrate(
        &root,
        &[
            "--rollback",
            patch,
            "--apply",
            rollback["plan"].as_str().unwrap(),
        ],
    );
    assert!(log().starts_with(&signed));
    assert!(ket(&root, &["plugin", "show"], true).contains("1.0.0"));
    assert_eq!(fs::read(root.join("foo.toy")).unwrap(), bytes);
}

#[test]
fn opaque_resource_migration_and_rollback() {
    let bytes = b"key=@items.records#price\r\n";
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[("demo.records", bytes), ("items.records", b"price=42\n")],
    );
    let root = dir.path().join("repo");
    let preview = migrate(&root, &[]);
    let file = &preview["files"][0];
    assert!(file["after"]
        .as_array()
        .unwrap()
        .contains(&file["before"][0]));
    let landed = migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    let patch = landed["patch"].as_str().unwrap();
    let rollback = migrate(&root, &["--rollback", patch]);
    migrate(
        &root,
        &[
            "--rollback",
            patch,
            "--apply",
            rollback["plan"].as_str().unwrap(),
        ],
    );
    assert_eq!(fs::read(root.join("demo.records")).unwrap(), bytes);
}

#[test]
fn migration_failures_preserve_state_and_resume() {
    let dir = migration_workspace(
        "toy",
        ".toy",
        TOY,
        &[
            ("a.toy", b"fn a() {}\n"),
            ("broken.toy", b"missing function\n"),
        ],
    );
    let root = dir.path().join("repo");
    let log = || fs::read(root.join(".ket/log.jsonl")).unwrap_or_default();
    let before = log();
    assert!(ket(&root, &["plugin", "migrate"], false).contains("broken.toy"));
    let cache = fs::read_dir(root.join(".ket/schema-prep"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(cache, b"corrupt").unwrap();
    ket(&root, &["plugin", "migrate"], false);
    let policy = dir.path().join("home/plugins/policy.json");
    fs::write(&policy, r#"{"denyMigrationExclusions":true}"#).unwrap();
    let args = ["plugin", "migrate", "--exclude", "broken.toy"];
    assert!(ket(&root, &args, false).contains("denies"));
    fs::remove_file(&policy).unwrap();
    let preview = migrate(&root, &["--exclude", "broken.toy"]);
    let plan = preview["plan"].as_str().unwrap();
    let apply = [
        "plugin",
        "migrate",
        "--exclude",
        "broken.toy",
        "--apply",
        plan,
    ];
    fs::write(&policy, r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    assert!(ket(&root, &apply, false).contains("revoked"));
    fs::remove_file(&policy).unwrap();
    let worker = dir
        .path()
        .join("home/plugins/toy")
        .join(ket_lang::sha512_hex(TOY))
        .join("handler.py");
    fs::write(&worker, b"corrupt").unwrap();
    assert!(ket(&root, &apply, false).contains("SHA-512"));
    fs::remove_file(&worker).unwrap();
    ket(&root, &apply, false);
    fs::write(&worker, TOY).unwrap();
    assert_eq!(log(), before);
    ket(&root, &apply, true);
    assert_eq!(
        fs::read(root.join("broken.toy")).unwrap(),
        b"missing function\n"
    );
}

#[test]
fn migration_resource_replacement_and_plugin_free_replay() {
    let data = b"key=\0\xff\n";
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[("demo.records", data)],
    );
    let root = dir.path().join("repo");
    let preview = migrate(&root, &[]);
    migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    ket(&root, &["plugin", "remove", "records"], true);
    ket(&root, &["plugin", "install", "ledger"], true);
    let preview = migrate(&root, &[]);
    assert_eq!(preview["files"][0]["to"], "resource:plugin/ledger/4");
    migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    fs::remove_dir_all(dir.path().join("home/plugins")).unwrap();
    ket(
        &root,
        &[
            "checkout",
            "F2",
            "--path",
            "demo.records",
            "--out",
            "../restored",
        ],
        true,
    );
    assert_eq!(
        fs::read(dir.path().join("restored/demo.records")).unwrap(),
        data
    );
    assert!(ket(&root, &["plugin", "show", "--frontier", "F1"], true).contains("records"));
}

#[test]
fn migration_rejects_failed_resource_check() {
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[
            ("good.records", b"one=1\n"),
            ("reject.records", b"two=INVALID\n"),
        ],
    );
    let root = dir.path().join("repo");
    let state = || fs::read(root.join(".ket/state.json")).unwrap();
    let before = state();
    assert!(ket(&root, &["plugin", "migrate"], false).contains("verification failed"));
    assert_eq!(before, state());
}

#[test]
fn migration_explicit_demotion_and_unsafe_rollback() {
    let dir = migration_workspace("toy", ".toy", TOY, &[("foo.toy", b"fn foo() {}\n")]);
    let root = dir.path().join("repo");
    let preview = migrate(&root, &[]);
    let landed = migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    fs::write(root.join("foo.toy"), "fn foo() { green }\n").unwrap();
    ket(&root, &["land", "-m", "subsequent edit"], true);
    assert!(ket(
        &root,
        &[
            "plugin",
            "migrate",
            "--rollback",
            landed["patch"].as_str().unwrap()
        ],
        false
    )
    .contains("Unsafe rollback"));
    ket(&root, &["plugin", "remove", "toy"], true);
    let policy = dir.path().join("home/plugins/policy.json");
    fs::write(&policy, r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    assert!(ket(&root, &["plugin", "migrate"], false).contains("revoked"));
    assert!(ket(&root, &["plugin", "show"], true).contains("toy"));
    fs::remove_file(policy).unwrap();
    let preview = migrate(&root, &[]);
    assert_eq!(preview["files"][0]["to"], "asset");
    migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    assert_eq!(
        fs::read(root.join("foo.toy")).unwrap(),
        b"fn foo() { green }\n"
    );
}

#[test]
fn migration_signed_track_replay_and_outstanding_line_edits() {
    use ket_core::{GraphOp, SemanticGraph, TrackDefinition, TrackManager};
    let bytes = b"fn foo() {}\n";
    let dir = migration_workspace(
        "toy",
        ".toy",
        TOY,
        &[("foo.toy", bytes), ("notes.txt", b"start\n")],
    );
    let root = dir.path().join("repo");
    let preview = migrate(&root, &[]);
    let plan = preview["plan"].as_str().unwrap();
    ket(&root, &["track", "create", "later"], true);
    assert!(ket(&root, &["plugin", "migrate", "--apply", plan], false).contains("Stale"));
    let preview = migrate(&root, &[]);
    let migrated = migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    let ws = ket_workspace::KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        ket_workspace::McpProfile::Full,
        Some(dir.path().join("home")),
    )
    .unwrap();
    let signer = ws.local_signer().unwrap();
    let migration = ws.tracks.patch_catalog[migrated["patch"].as_str().unwrap()].clone();
    assert!(ket_crypto::verify_patch_signature(&migration, &signer));
    let original = ket_lang::asset_node("foo.toy", bytes);
    let notes = ket_lang::asset_node("notes.txt", b"start\n");
    let base = SemanticGraph::new([original.clone(), notes.clone()]);
    assert_eq!(base.merkle_root_hex(), preview["baseRoot"]);
    let replay = ket_core::apply_patch_set(&base, std::slice::from_ref(&migration));
    assert_eq!(replay.graph.merkle_root_hex(), preview["targetRoot"]);
    let mut broken = migration.clone();
    let mut receipt = ket_core::schema_change::Receipt::read(&broken).unwrap();
    receipt
        .lineage
        .insert(original.id.clone(), [notes.id.clone()].into());
    broken.intent = receipt.encode().unwrap();
    let rejected = ket_core::apply_patch_set(&base, &[broken]);
    assert!(!rejected.structural_conflicts.is_empty());
    assert_eq!(rejected.graph, base);
    let mut tracks = TrackManager::new(base);
    for name in ["old-lines", "migrated", "compatible"] {
        tracks
            .create_track(name, None, TrackDefinition::default())
            .unwrap();
    }
    tracks
        .tracks
        .get_mut("migrated")
        .unwrap()
        .patch_ids
        .push(migration.id.clone());
    tracks.record_patch(migration.clone());
    for (name, node_id) in [("old-lines", original.id), ("compatible", notes.id)] {
        let mut incoming = migration.clone();
        incoming.id = name.into();
        incoming.intent = "Line change".into();
        incoming.mutates = vec![GraphOp::MutateBody {
            node_id,
            new_body: "later\n".into(),
            new_edges: vec![],
            new_blob_ref: None,
            new_symbol_spans: Some(vec![]),
        }];
        incoming.authorization = None;
        ket_crypto::sign_patch(&mut incoming, &signer).unwrap();
        tracks.record_patch(incoming.clone());
        tracks
            .tracks
            .get_mut(name)
            .unwrap()
            .patch_ids
            .push(name.into());
        let result = tracks.track_integration_plan(name, "migrated");
        if name == "old-lines" {
            assert!(result.unwrap_err().contains("Migration conflict"));
        } else {
            result.unwrap();
        }
        assert_eq!(tracks.patch_catalog[name], incoming);
    }
}

#[test]
fn migration_compatibility_fixtures_and_reused_schema() {
    let bytes = b"fn foo() {}\n";
    let dir = migration_workspace("toy", ".toy", TOY, &[("foo.toy", bytes)]);
    let root = dir.path().join("repo");
    let preview = migrate(&root, &[]);
    fs::write(root.join("foo.toy"), "pending\n").unwrap();
    assert!(ket(
        &root,
        &[
            "plugin",
            "migrate",
            "--apply",
            preview["plan"].as_str().unwrap()
        ],
        false
    )
    .contains("Migration conflict"));
    fs::write(root.join("foo.toy"), bytes).unwrap();
    migrate(&root, &["--apply", preview["plan"].as_str().unwrap()]);
    ket(&root, &["plugin", "install", "toy@1.1.0"], true);
    let next = migrate(&root, &[]);
    assert_eq!(next["pinOnly"], true);
    migrate(&root, &["--apply", next["plan"].as_str().unwrap()]);
    ket(&root, &["plugin", "install", "toy@1.3.0"], true);
    assert!(ket(&root, &["plugin", "migrate"], false).contains("Ambiguous duplicate"));
    ket(&root, &["plugin", "install", "toy@1.2.0"], true);
    let next = migrate(&root, &[]);
    assert_eq!(next["pinOnly"], false);
    let log = || fs::read(root.join(".ket/log.jsonl")).unwrap();
    let before = log();
    ket(&root, &["land", "-m", "incorrect pin-only change"], false);
    assert_eq!(before, log());
    let next = migrate(&root, &["--refresh"]);
    migrate(&root, &["--apply", next["plan"].as_str().unwrap()]);
    assert_eq!(fs::read(root.join("foo.toy")).unwrap(), bytes);
}

#[path = "plugins/official_resources.rs"]
mod official_resources;

fn historical(root: &Path, args: &[&str]) -> serde_json::Value {
    serde_json::from_str(&ket(root, args, true)).unwrap()
}

#[test]
fn historical_text_promotion_attribution_and_rebuild() {
    let dir = migration_workspace("toy", ".toy", TOY, &[("foo.toy", b"fn first() {}\n")]);
    let root = dir.path().join("repo");
    let lock = root.join("ket.plugins");
    let draft = fs::read(&lock).unwrap();
    fs::remove_file(&lock).unwrap();
    for body in ["fn first() { change }\n", "fn second() { change }\n"] {
        fs::write(root.join("foo.toy"), body).unwrap();
        ket(&root, &["land", "-m", "edit unsupported source"], true);
    }
    fs::write(&lock, &draft).unwrap();
    let plan = migrate(&root, &[]);
    let migration = migrate(&root, &["--apply", plan["plan"].as_str().unwrap()]);
    let snapshot = || {
        [
            ".ket/log.jsonl",
            ".ket/state.json",
            ".ket/config.json",
            "ket.plugins",
            ".ket/plugins.lock.json",
        ]
        .map(|p| fs::read(root.join(p)).ok())
    };
    let before = snapshot();
    let audit = || historical(&root, &["log", "--json"]);
    let log = audit();
    assert!(log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["signatureVerified"] == true));
    let open = || {
        ket_workspace::KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            ket_workspace::McpProfile::Full,
            Some(dir.path().join("home")),
        )
        .unwrap()
    };
    let revisions = || {
        let ws = open();
        let roots: Vec<_> = (0..=ws.repo.frontier_index)
            .map(|i| {
                ws.load_frontier_snapshot_readonly(&format!("F{i}"))
                    .unwrap()
                    .unwrap()
                    .merkle_root_hex()
            })
            .collect();
        (ws.revision_id().unwrap(), roots)
    };
    let roots = revisions();
    let diff = |range: &str| historical(&root, &["diff", range, "--json"]);
    let baseline = diff("F2..F3");
    assert_eq!(baseline["changes"], serde_json::json!([]), "{baseline}");
    assert_eq!(baseline["migrations"][0], migration["patch"]);
    assert_eq!(baseline["authors"], serde_json::json!([]));
    assert_eq!(
        baseline["interpretation"][0]["view"], "derived",
        "{baseline}"
    );
    let recorded = historical(&root, &["diff", "F2..F3", "--recorded", "--json"]);
    assert!(!recorded["changes"].as_array().unwrap().is_empty());
    let edited = diff("F0..F3");
    assert_eq!(edited["patchIds"].as_array().unwrap().len(), 2, "{edited}");
    assert_eq!(
        edited["interpretation"][0]["lineage"][0]["evidence"],
        "inferred"
    );
    assert!(edited.to_string().contains("+fn second"));
    let lazy = historical(
        &root,
        &["plugin", "history", "--at", "F1", "--path", "foo.toy"],
    );
    let batch = || historical(&root, &["plugin", "index", "--format", "toy"]);
    let all = batch();
    assert_eq!(lazy[0], all[1]);
    assert_eq!(
        all[0]["interpretation"][0]["to"]["derived"][0]["name"],
        "first"
    );
    assert_eq!(
        all[1]["interpretation"][0]["recordedPatches"][0]["id"],
        edited["patchIds"][0]
    );
    assert_ne!(
        all[2]["interpretation"][0]["context"],
        all[3]["interpretation"][0]["context"]
    );
    let cache = root.join(".ket/history");
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 3);
    fs::write(
        fs::read_dir(&cache)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        b"partial",
    )
    .unwrap();
    assert_eq!(batch(), all);
    fs::remove_dir_all(&cache).unwrap();
    assert_eq!(batch(), all);
    assert_eq!(before, snapshot());
    assert_eq!(audit(), log);
    assert_eq!(revisions(), roots);
    let mut restricted = open();
    let signer = restricted.local_signer().unwrap();
    restricted
        .policies
        .get_mut(&signer.actor_id)
        .unwrap()
        .allowed_read_modules
        .clear();
    let denied = restricted.plugin_history(None, None, None, None).unwrap();
    assert!(denied.iter().all(|row| row.interpretation.is_empty()
        && row.diff.changes.is_empty()
        && row.diff.restricted_content_omitted));
    let policy = dir.path().join("home/plugins/policy.json");
    fs::write(&policy, r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    let fallback = diff("F0..F2");
    assert_eq!(fallback["interpretation"][0]["view"], "text", "{fallback}");
    assert!(fallback["changes"][0]["hunks"]
        .to_string()
        .contains("+fn second"));
    let across = diff("F0..F3");
    assert_eq!(across["interpretation"][0]["view"], "text", "{across}");
    assert_eq!(
        across["interpretation"][0]["to"]["recovery"],
        "receiptProjection"
    );
    assert!(across["changes"][0]["hunks"]
        .to_string()
        .contains("+fn second"));
    fs::remove_file(&policy).unwrap();
    let worker = dir
        .path()
        .join("home/plugins/toy")
        .join(ket_lang::sha512_hex(TOY))
        .join("handler.py");
    fs::remove_file(worker).unwrap();
    assert_eq!(diff("F0..F2")["interpretation"][0]["view"], "text");
    assert_eq!(before, snapshot());
}

#[test]
fn historical_resource_promotion_and_revoked_projection() {
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[("items.records", b"price=1\n")],
    );
    let root = dir.path().join("repo");
    let plan = migrate(&root, &[]);
    migrate(&root, &["--apply", plan["plan"].as_str().unwrap()]);
    let diff = || historical(&root, &["diff", "F0..F1", "--json"]);
    let promoted = diff();
    assert_eq!(promoted["changes"], serde_json::json!([]), "{promoted}");
    assert_eq!(
        promoted["interpretation"][0]["view"], "derived",
        "{promoted}"
    );
    fs::write(
        dir.path().join("home/plugins/policy.json"),
        r#"{"revoked":["records@1.0.0"]}"#,
    )
    .unwrap();
    let fallback = diff();
    assert_eq!(fallback["interpretation"][0]["view"], "text", "{fallback}");
    assert_eq!(fallback["changes"], serde_json::json!([]));
}

#[test]
fn historical_upgrade_tracks_evidence_and_unrecoverable_edits() {
    let dir = migration_workspace("toy", ".toy", TOY, &[("foo.toy", b"fn foo() {}\n")]);
    let root = dir.path().join("repo");
    let apply = || {
        let plan = migrate(&root, &[]);
        migrate(&root, &["--apply", plan["plan"].as_str().unwrap()])
    };
    apply();
    ket(&root, &["plugin", "install", "toy@3.0.0"], true);
    let upgrade = apply();
    let diff = |range: &str| historical(&root, &["diff", range, "--json"]);
    let only = diff("F1..F2");
    assert_eq!(only["changes"], serde_json::json!([]), "{only}");
    let file = &only["interpretation"][0];
    assert_eq!(file["from"]["schema"], 1);
    assert_eq!(file["to"]["schema"], 3);
    assert_eq!(file["handler"]["schema"], 3);
    assert_eq!(file["mappings"][0]["patch"], upgrade["patch"]);
    fs::write(root.join("foo.toy"), "fn foo() { green }\n").unwrap();
    ket(&root, &["land", "-m", "real edit"], true);
    let edited = diff("F1..F3");
    assert_eq!(edited["changes"].as_array().unwrap().len(), 1, "{edited}");
    assert_eq!(edited["patchIds"].as_array().unwrap().len(), 1);
    assert!(edited["interpretation"][0]["hunks"]
        .to_string()
        .contains("+fn foo() { green }"));
    let policy = dir.path().join("home/plugins/policy.json");
    fs::write(&policy, r#"{"revoked":["toy@1.0.0"]}"#).unwrap();
    let resumed = diff("F1..F3");
    assert_eq!(
        resumed["interpretation"][0]["from"]["recovery"], "receiptProjection",
        "{resumed}"
    );
    assert_eq!(resumed["changes"], edited["changes"]);
    fs::remove_dir_all(root.join(".ket/schema-prep/projections")).unwrap();
    let gap = diff("F1..F3");
    assert_eq!(gap["interpretation"][0]["view"], "gap");
    assert_eq!(gap["changes"], serde_json::json!([]));
    let audit = historical(&root, &["diff", "F1..F3", "--recorded", "--json"]);
    assert!(!audit["changes"].as_array().unwrap().is_empty());
}

#[test]
fn historical_ambiguous_rename_across_tracks() {
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[("items.records", b"old=1\n")],
    );
    let root = dir.path().join("repo");
    let plan = migrate(&root, &[]);
    migrate(&root, &["--apply", plan["plan"].as_str().unwrap()]);
    fs::write(root.join("items.records"), "a=1\nb=1\n").unwrap();
    ket(&root, &["land", "-m", "split"], true);
    let diff = historical(&root, &["diff", "track:frozen..F2", "--json"]);
    let candidate = &diff["interpretation"][0]["lineage"][0];
    assert_eq!(candidate["ambiguous"], true, "{diff}");
    assert_eq!(candidate["candidates"].as_array().unwrap().len(), 2);
    assert!(candidate.get("author").is_none());
    assert_eq!(
        diff["interpretation"][0]["recordedPatches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn historical_relinks_cached_files_in_each_revision() {
    let dir = migration_workspace(
        "records",
        ".records",
        include_bytes!("../../../plugins/resources/records.py"),
        &[
            ("demo.records", b"ref=@items.records#price\n"),
            ("items.records", b"cost=1\n"),
        ],
    );
    let root = dir.path().join("repo");
    let lock = root.join("ket.plugins");
    let draft = fs::read(&lock).unwrap();
    fs::remove_file(&lock).unwrap();
    fs::write(root.join("items.records"), "price=1\n").unwrap();
    ket(&root, &["land", "-m", "introduce price"], true);
    fs::write(lock, draft).unwrap();
    let plan = migrate(&root, &[]);
    migrate(&root, &["--apply", plan["plan"].as_str().unwrap()]);
    let history = historical(&root, &["plugin", "history", "--from", "F0", "--to", "F1"]);
    let before = &history[0]["interpretation"][0]["to"];
    let after = &history[1]["interpretation"][0]["to"];
    assert_eq!(before["sha512"], after["sha512"]);
    assert!(before["linkGap"].is_string(), "{history}");
    assert!(
        after["derived"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["links"].as_array().is_some_and(|links| !links.is_empty())),
        "{history}"
    );
    let lazy = historical(
        &root,
        &["plugin", "history", "--at", "F1", "--path", "demo.records"],
    );
    assert_eq!(
        lazy[0]["interpretation"][0],
        history[1]["interpretation"][0]
    );
    let promotion = historical(&root, &["diff", "F1..F2", "--json"]);
    assert_eq!(promotion["changes"], serde_json::json!([]), "{promotion}");
}
