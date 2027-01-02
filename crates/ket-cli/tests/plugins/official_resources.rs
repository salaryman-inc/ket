use super::{ket, migrate};
use ket_crypto::ActorKeyPair;
use ket_workspace::plugins::{Artifact, Package, Release};
use std::{env, fs, path::Path};

fn catalog(root: &Path, key: &ActorKeyPair, upgrade: bool) {
    let dir = root.parent().unwrap().join("catalog");
    fs::create_dir_all(&dir).unwrap();
    let mut index = vec![];
    for (id, version, extensions) in [
        ("markdown", "1.0.0", &[".md", ".mdx", ".txt"][..]),
        (
            "structured",
            "1.0.0",
            &[".json", ".yaml", ".yml", ".toml", ".csv"],
        ),
        (
            "media",
            "1.0.0",
            &[
                ".png", ".webp", ".jpg", ".jpeg", ".wav", ".flac", ".mp4", ".woff2", ".mkv",
                ".tga", ".exr",
            ],
        ),
        ("vector", "1.0.0", &[".svg", ".gltf"]),
        ("markdown", "1.1.0", &[".md", ".mdx", ".txt"]),
    ] {
        if !upgrade && version == "1.1.0" {
            continue;
        }
        let file = format!("{id}-{version}{}", env::consts::EXE_SUFFIX);
        let bin = Path::new(&env::var_os("KET_RESOURCE_BIN_DIR").unwrap())
            .join(format!("{id}{}", env::consts::EXE_SUFFIX));
        let bytes = fs::read(&bin).unwrap();
        fs::write(dir.join(&file), &bytes).unwrap();
        let package = Package {
            id: id.into(),
            version: version.parse().unwrap(),
            protocol: "ket.plugin/v2".into(),
            semantic_schema: 1,
            storage_version: 1,
            extensions: extensions.iter().map(|e| (*e).into()).collect(),
            signatures: vec![],
            media_types: vec![],
            capabilities: match id {
                "media" => ["resource".into(), "codec".into()].into(),
                "vector" => ["resource".into()].into(),
                _ => ["resource".into(), "resource.layout".into()].into(),
            },
            platforms: [(
                format!("{}-{}", env::consts::OS, env::consts::ARCH),
                Artifact {
                    file,
                    sha512: ket_lang::sha512_hex(&bytes),
                },
            )]
            .into(),
        };
        index.push(Release {
            signature: key.sign_bytes(&package.payload().unwrap()).unwrap(),
            package,
        });
    }
    fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    if !upgrade {
        source(root, key, &dir);
    }
}

fn source(root: &Path, key: &ActorKeyPair, dir: &Path) {
    ket(
        root,
        &[
            "plugin",
            "source",
            "add",
            "local",
            dir.to_str().unwrap(),
            "--public-key",
            &key.public_key_b64,
        ],
        true,
    );
}

#[test]
#[ignore = "requires release resource workers"]
fn selective_offline_bundle_and_history() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("repo");
    let cache = tmp.path().join("home/plugins");
    fs::create_dir(root).unwrap();
    let key = ActorKeyPair::generate("test").unwrap();
    catalog(root, &key, false);
    fs::write(root.join("guide.md"), "# One\n\nOld\n").unwrap();
    ket(root, &["init", "--auto-install-plugins"], true);
    assert!(cache.join("markdown").is_dir());
    assert!(!cache.join("structured").exists());
    assert!(!cache.join("media").exists() && !cache.join("vector").exists());
    fs::write(root.join("items.json"), "{\"price\":1}\n").unwrap();
    assert!(ket(
        root,
        &["plugin", "sync", "--discover", "--path", "items.json"],
        true
    )
    .contains("install structured"));
    ket(root, &["plugin", "install", "structured"], true);
    fs::rename(tmp.path().join("catalog"), tmp.path().join("gone")).unwrap();
    let plan = migrate(root, &[]);
    assert_eq!(plan["pinOnly"], true);
    migrate(root, &["--apply", plan["plan"].as_str().unwrap()]);
    ket(root, &["land", "-m", "Add data"], true);
    assert_eq!(fs::read_dir(cache.join("structured")).unwrap().count(), 1);
    let resolved = ket(
        root,
        &[
            "plugin",
            "--offline",
            "resolve",
            "edit",
            "--path",
            "items.json",
        ],
        true,
    );
    assert!(
        resolved.contains("structured") && !resolved.contains("markdown"),
        "{resolved}"
    );
    let resolved = ket(
        root,
        &[
            "plugin",
            "--offline",
            "resolve",
            "verify",
            "--frontier",
            "F0",
        ],
        true,
    );
    assert!(
        resolved.contains("markdown") && !resolved.contains("structured"),
        "{resolved}"
    );
    fs::write(root.join("items.json"), "{\"price\":2}\n").unwrap();
    fs::write(root.join("guide.md"), "# One\n\nNew\n").unwrap();
    ket(root, &["land", "-m", "Offline edits"], true);
    ket(root, &["plugin", "--offline", "bundle", "../bundle"], true);
    ket(
        root,
        &["checkout", "F0", "--offline", "--out", "../old"],
        true,
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("old/guide.md")).unwrap(),
        "# One\n\nOld\n"
    );
    assert!(!tmp.path().join("old/items.json").exists());
    fs::rename(tmp.path().join("home/plugins"), tmp.path().join("backup")).unwrap();
    ket(
        root,
        &["checkout", "F0", "--offline", "--out", "../replay"],
        true,
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("replay/guide.md")).unwrap(),
        "# One\n\nOld\n"
    );
    fs::write(root.join("guide.md"), "# One\n\nMissing\n").unwrap();
    ket(root, &["land", "-m", "Missing worker"], false);
    source(root, &key, &tmp.path().join("bundle/local"));
    ket(root, &["plugin", "--root", "../bundle", "sync"], true);
    ket(root, &["plugin", "--offline", "verify"], true);
    ket(root, &["land", "-m", "Restored"], true);
}

#[test]
#[ignore = "requires release resource workers"]
fn adoption_pin_update_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("repo");
    fs::create_dir(root).unwrap();
    let key = ActorKeyPair::generate("test").unwrap();
    fs::write(root.join("legacy.txt"), "First\n\nSecond\n").unwrap();
    fs::write(root.join("data.yaml"), "price: 1\n").unwrap();
    fs::write(root.join("NOTICE"), "unclaimed\n").unwrap();
    ket(root, &["init"], true);
    ket(root, &["track", "create", "frozen"], true);
    catalog(root, &key, false);
    for id in ["markdown", "structured"] {
        ket(root, &["plugin", "install", id], true);
    }
    let preview = migrate(root, &[]);
    let files = preview["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{preview}");
    for file in files {
        assert!(file["after"]
            .as_array()
            .unwrap()
            .contains(&file["before"][0]));
    }
    let landed = migrate(root, &["--apply", preview["plan"].as_str().unwrap()]);
    let patch = landed["patch"].as_str().unwrap();
    let rollback = migrate(root, &["--rollback", patch]);
    migrate(
        root,
        &[
            "--rollback",
            patch,
            "--apply",
            rollback["plan"].as_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read_to_string(root.join("legacy.txt")).unwrap(),
        "First\n\nSecond\n"
    );
    assert!(ket(root, &["plugin", "show", "--track", "frozen"], true).contains("null"));
    for id in ["markdown", "structured"] {
        ket(root, &["plugin", "install", id], true);
    }
    let preview = migrate(root, &[]);
    migrate(root, &["--apply", preview["plan"].as_str().unwrap()]);
    catalog(root, &key, true);
    ket(root, &["plugin", "install", "markdown@1.1.0"], true);
    let preview = migrate(root, &[]);
    assert_eq!(preview["pinOnly"], true, "{preview}");
    ket(root, &["land", "-m", "Pin only"], true);
    fs::write(root.join("legacy.txt"), "First\n\nUpdated\n").unwrap();
    ket(root, &["land", "-m", "Edit promoted prose"], true);
}

#[test]
fn generic_extensionless_without_catalog() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("repo");
    fs::create_dir(root).unwrap();
    let original = b"# Title\nfirst\nlast\n";
    let first = b"# Title\nchanged\nlast\n";
    fs::write(root.join("NOTICE"), original).unwrap();
    ket(root, &["init"], true);
    fs::write(root.join("NOTICE"), first).unwrap();
    assert!(ket(root, &["diff"], true).contains("+changed"));
    ket(root, &["land", "-m", "Line edit"], true);
    assert!(!root.join("ket.plugins").exists());
    assert_eq!(
        ket_lang::text_merge::merge(original, first, b"# Other\nfirst\nlast\n")
            .unwrap()
            .resolve(&[])
            .unwrap(),
        "# Other\nchanged\nlast\n"
    );
}

#[test]
#[ignore = "requires release resource workers"]
fn structured_schema_change_and_compensation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("repo");
    fs::create_dir(root).unwrap();
    let key = ActorKeyPair::generate("test").unwrap();
    catalog(root, &key, false);
    let bytes = b"price=42\n";
    fs::write(root.join("data.toml"), bytes).unwrap();
    ket(root, &["init", "--auto-install-plugins"], true);
    let dir = tmp.path().join("catalog");
    let script = include_str!("../../../../plugins/resources/records.py")
        .replace("id=\"records\"", "id=\"structured\"")
        .replace(".records", ".toml")
        .replace("semanticSchema=1", "semanticSchema=2");
    fs::write(dir.join("v2.py"), &script).unwrap();
    let mut next = super::release(
        &key,
        "structured",
        "2.0.0",
        ".toml",
        "v2.py",
        script.as_bytes(),
    );
    next.package.semantic_schema = 2;
    next.package.capabilities.remove("codec");
    next.signature = key.sign_bytes(&next.package.payload().unwrap()).unwrap();
    fs::write(dir.join("index.json"), serde_json::to_vec(&[next]).unwrap()).unwrap();
    ket(root, &["plugin", "remove", "structured"], true);
    ket(root, &["plugin", "install", "structured@2.0.0"], true);
    ket(root, &["land", "-m", "Skip migration"], false);
    let preview = migrate(root, &[]);
    assert_eq!(preview["files"][0]["from"], "resource:structured");
    assert_eq!(preview["files"][0]["to"], "resource:plugin/structured/2");
    let applied = migrate(root, &["--apply", preview["plan"].as_str().unwrap()]);
    let patch = applied["patch"].as_str().unwrap();
    let rollback = migrate(root, &["--rollback", patch]);
    migrate(
        root,
        &[
            "--rollback",
            patch,
            "--apply",
            rollback["plan"].as_str().unwrap(),
        ],
    );
    assert_eq!(fs::read(root.join("data.toml")).unwrap(), bytes);
    assert!(ket(root, &["plugin", "show"], true).contains("1.0.0"));
}

#[test]
#[ignore = "requires native media and vector workers"]
fn signed_media() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("repo");
    fs::create_dir(root).unwrap();
    catalog(root, &ActorKeyPair::generate("fixture").unwrap(), false);
    let png = include_bytes!("../../../../plugins/resources/media/fixtures/atlas.png");
    fs::write(root.join("atlas.png"), png).unwrap();
    fs::write(
        root.join("style.css"),
        "body{background:url('./atlas.png')}",
    )
    .unwrap();
    let wav = include_bytes!("../../../../plugins/resources/media/fixture.wav");
    let svg = br#"<svg><symbol id="home"/></svg>"#;
    fs::write(root.join("audio.wav"), wav).unwrap();
    fs::write(root.join("icons.svg"), svg).unwrap();
    fs::write(root.join("ui.html"), br#"<use href="./icons.svg#home"/>"#).unwrap();
    ket(root, &["init", "--auto-install-plugins"], true);
    let cache = tmp.path().join("home/plugins");
    assert!(cache.join("media").is_dir() && cache.join("vector").is_dir());
    assert!(!cache.join("markdown").exists() && !cache.join("structured").exists());
    fs::write(root.join("icons.svg"), "<svg/>").unwrap();
    let report = ket(root, &["check", "--json"], false);
    assert!(report.contains("home"), "{report}");
    ket(root, &["land", "-m", "break symbol"], false);
    fs::write(root.join("icons.svg"), svg).unwrap();
    fs::write(
        root.join("ket.assets"),
        r#"[{"path":"*.wav","max_bytes":42}]"#,
    )
    .unwrap();
    let report = ket(root, &["check", "--json"], false);
    assert!(report.contains("audio.wav"), "{report}");
    ket(root, &["land", "-m", "over budget"], false);
    fs::remove_file(root.join("ket.assets")).unwrap();
    fs::rename(root.join("atlas.png"), root.join("logo.png")).unwrap();
    ket(root, &["land", "-m", "Move atlas"], true);
    ket(
        root,
        &["checkout", "F1", "--offline", "--out", "../moved"],
        true,
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("moved/style.css")).unwrap(),
        "body{background:url('./logo.png')}"
    );
    assert_eq!(fs::read(tmp.path().join("moved/logo.png")).unwrap(), png);
    fs::rename(cache, tmp.path().join("removed")).unwrap();
    fs::rename(tmp.path().join("catalog"), tmp.path().join("gone")).unwrap();
    ket(
        root,
        &["checkout", "F0", "--offline", "--out", "../restored"],
        true,
    );
    assert_eq!(
        fs::read(tmp.path().join("restored/atlas.png")).unwrap(),
        png
    );
    assert_eq!(
        fs::read(tmp.path().join("restored/audio.wav")).unwrap(),
        wav
    );
    assert_eq!(
        fs::read(tmp.path().join("restored/icons.svg")).unwrap(),
        svg
    );
}
