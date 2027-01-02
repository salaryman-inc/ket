//! Exercise native packages with a fresh test publisher. No production credentials or trust.
use ket_crypto::ActorKeyPair;
use ket_workspace::plugins::{Artifact, Contract, Package, Release};
use ket_lang::official::LANGUAGES;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn ket(repo: &Path, args: &[&str]) -> String {
    let standalone = repo
        .parent()
        .unwrap()
        .join(format!("minimal{}", env::consts::EXE_SUFFIX));
    let exe = if standalone.exists() {
        standalone.as_path()
    } else {
        Path::new(env!("CARGO_BIN_EXE_ket"))
    };
    let out = Command::new(exe)
        .current_dir(repo)
        .env("KET_HOME", repo.parent().unwrap().join("home"))
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_AUTO_INSTALL_PLUGINS")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?} {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn catalog(dir: &Path) -> String {
    let publisher = ActorKeyPair::generate("publisher").unwrap();
    let host = format!("{}-{}", env::consts::OS, env::consts::ARCH);
    let native = Path::new(env!("CARGO_BIN_EXE_ket")).parent().unwrap();
    let platforms: Vec<_> = env::var_os("KET_LANGUAGE_ARTIFACTS").map_or_else(
        || vec![(host, native.to_owned())],
        |base| {
            fs::read_dir(base)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (path.file_name().unwrap().to_str().unwrap().to_owned(), path)
                })
                .collect()
        },
    );
    let mut releases = vec![];
    for &(id, name, extensions) in LANGUAGES {
        let mut package = Package {
            id: id.into(),
            version: "1.0.0".parse().unwrap(),
            protocol: "ket.plugin/v2".into(),
            semantic_schema: 1,
            storage_version: 1,
            capabilities: ["language".into()].into(),
            extensions: extensions.iter().map(|e| (*e).into()).collect(),
            media_types: vec![],
            signatures: vec![],
            platforms: std::collections::BTreeMap::new(),
        };
        for (platform, path) in &platforms {
            let suffix = if platform.starts_with("windows-") {
                ".exe"
            } else {
                ""
            };
            let file = format!("ket-lang-{name}-{platform}{suffix}");
            let bytes = fs::read(path.join(format!("ket-lang-{name}{suffix}"))).unwrap();
            fs::write(dir.join(&file), &bytes).unwrap();
            package.platforms.insert(
                platform.clone(),
                Artifact {
                    file,
                    sha512: ket_lang::sha512_hex(&bytes),
                },
            );
        }
        releases.push(Release {
            signature: publisher.sign_bytes(&package.payload().unwrap()).unwrap(),
            package,
        });
    }
    fs::write(
        dir.join("index.json"),
        serde_json::to_vec(&releases).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("TEST-PUBLISHER"), &publisher.public_key_b64).unwrap();
    publisher.public_key_b64
}

fn fixture(root: &Path) {
    fs::create_dir_all(root).unwrap();
    let component = concat!(
        "<script lang=\"ts\">\n",
        "export function count(): number { return 1; }\n",
        "</script>\n\n<p>{count()}</p>\n",
    );
    for (path, code) in [
        (
            "price.ts",
            "export function price(): number { return 42; }\n",
        ),
        ("lib.rs", "pub fn tax() -> i32 { 2 }\n"),
        ("cost.py", "def cost():\n    return 3\n"),
        ("Page.svelte", component),
    ] {
        fs::write(root.join(path), code).unwrap();
    }
}

fn trust(root: &Path, dir: &Path, key: &str) {
    ket(
        root,
        &[
            "plugin",
            "source",
            "add",
            "languages",
            dir.to_str().unwrap(),
            "--public-key",
            key,
        ],
    );
}

#[test]
fn signed_language_bundle_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    let root = base.join("repo");
    fixture(&root);
    fs::write(
        root.join("answer.blood"),
        "namespace demo\nfn answer() -> u64 { 42 }\n",
    )
    .unwrap();
    // The bundle job runs this test on another runner without a Cargo build tree.
    let cli = env::var_os("KET_LANGUAGE_ARTIFACTS").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_ket")),
        |dir| {
            PathBuf::from(dir)
                .join(format!("{}-{}", env::consts::OS, env::consts::ARCH))
                .join(format!("ket{}", env::consts::EXE_SUFFIX))
        },
    );
    fs::copy(
        cli,
        base.join(format!("minimal{}", env::consts::EXE_SUFFIX)),
    )
    .unwrap();
    let dir = base.join("registry");
    fs::create_dir(&dir).unwrap();
    let key = catalog(&dir);
    trust(&root, &dir, &key);
    ket(&root, &["init", "--auto-install-plugins"]);
    let bytes = fs::read(root.join("ket.plugins")).unwrap();
    let contract = Contract::decode(&bytes).unwrap();
    assert_eq!(contract.manifest.len(), LANGUAGES.len());
    assert!(!String::from_utf8_lossy(&bytes).contains(base.to_str().unwrap()));
    ket(&root, &["plugin", "verify"]);
    for req in contract.lock.packages.values() {
        let host = format!("{}-{}", env::consts::OS, env::consts::ARCH);
        let artifact = req.release.package.artifact_for(&host).unwrap();
        ket(
            &root,
            &["plugin", "test", dir.join(&artifact.file).to_str().unwrap()],
        );
    }
    ket(&root, &["plugin", "bundle", "../mirror"]);
    fs::rename(&dir, base.join("disconnected")).unwrap();
    ket(&root, &["plugin", "sync", "--offline"]);
    ket(
        &root,
        &["checkout", "F0", "--out", "../restored", "--offline"],
    );
    let restored = base.join("restored");
    let before = ket_lang::create_default_language_registry()
        .ingest_polyglot_repo(&root)
        .unwrap();
    let after = ket_lang::create_default_language_registry()
        .ingest_polyglot_repo(&restored)
        .unwrap();
    for n in before
        .graph
        .nodes
        .values()
        .filter(|n| contract.manifest.contains_key(n.language.as_str()))
    {
        assert_eq!(after.graph.get_node(&n.id).unwrap().body, n.body);
    }
    if let Some(out) = env::var_os("KET_LANGUAGE_BUNDLE") {
        let out = PathBuf::from(out);
        fs::create_dir_all(&out).unwrap();
        for file in fs::read_dir(base.join("disconnected")).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), out.join(file.file_name())).unwrap();
        }
        fs::write(out.join("ket.plugins"), bytes).unwrap();
    }
}

fn migration(root: &Path, args: &[&str]) -> serde_json::Value {
    let mut cmd = vec!["plugin", "migrate"];
    cmd.extend_from_slice(args);
    serde_json::from_str(&ket(root, &cmd)).unwrap()
}

#[test]
fn existing_workspace_preserves_source_and_history() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    let root = base.join("repo");
    fixture(&root);
    let legacy = ket_lang::create_default_language_registry()
        .ingest_polyglot_repo(&root)
        .unwrap();
    assert_eq!(
        legacy.graph.merkle_root_hex(),
        "fc9f0103b44d1b34eadc33f39543c8b523f79ac309e5dba57738f309a1ffbb40a165660341049fc4d474aa43ab1319f0cd8cb8b2b2184a62a35af00c360a8ae8",
        "the 5e00e07 in-process fixture must retain its exact graph"
    );
    ket(&root, &["init"]);
    ket(&root, &["track", "create", "frozen"]);
    let dir = base.join("registry");
    fs::create_dir(&dir).unwrap();
    let key = catalog(&dir);
    trust(&root, &dir, &key);
    for &(id, _, _) in LANGUAGES {
        ket(&root, &["plugin", "install", id]);
    }
    let plan = migration(&root, &[]);
    let files = plan["files"].as_array().unwrap();
    assert_eq!(files.len(), 4);
    for file in files {
        assert_eq!(file["before"], file["after"]);
        assert_eq!(file["byteDifferences"], 0);
    }
    let landed = migration(&root, &["--apply", plan["plan"].as_str().unwrap()]);
    assert!(ket(&root, &["plugin", "show", "--track", "frozen"]).contains("null"));
    let patch = landed["patch"].as_str().unwrap();
    let undo = migration(&root, &["--rollback", patch]);
    migration(
        &root,
        &[
            "--rollback",
            patch,
            "--apply",
            undo["plan"].as_str().unwrap(),
        ],
    );
    let original = base.join("original");
    fixture(&original);
    for file in fs::read_dir(original).unwrap() {
        let file = file.unwrap();
        assert_eq!(
            fs::read(root.join(file.file_name())).unwrap(),
            fs::read(file.path()).unwrap()
        );
    }
}
