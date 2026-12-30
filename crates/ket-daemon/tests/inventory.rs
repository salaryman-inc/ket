use ket_core::{SemanticGraph, SemanticNode, TrackManager};
use ket_crypto::{CapabilityPolicy, LogEntry};
use ket_daemon::range::{
    inventory::{Access, Page, Query, UNAVAILABLE},
    History,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn node(id: &str) -> SemanticNode {
    serde_json::from_value(json!({
        "id": id, "name": id, "module": id, "filePath": format!("{id}.ts"),
        "kind": "function", "body": "DO_NOT_EXPORT"
    }))
    .unwrap()
}

fn entry(id: &str, index: usize, parents: &[&str], ops: &Value) -> LogEntry {
    LogEntry {
        index,
        prev_hash: String::new(),
        entry_hash: String::new(),
        patch: serde_json::from_value(json!({
            "id": id, "author": "dev", "intent": "hidden intent",
            "baseFrontier": "F0", "parents": parents, "mutates": ops
        }))
        .unwrap(),
    }
}

fn read(
    tracks: &TrackManager,
    entries: &[LogEntry],
    policy: &CapabilityPolicy,
    q: &Query,
) -> Result<Page, String> {
    let tips = BTreeMap::from([
        ("F1".into(), vec!["left".into(), "right".into()]),
        ("F2".into(), vec!["merge".into()]),
    ]);
    History {
        registry: &ket_lang::create_default_language_registry(),
        tracks,
        genesis: &tracks.base_graph,
        entries,
        tips: &tips,
        latest: 2,
        excised: &BTreeSet::new(),
    }
    .inventory(
        q,
        &BTreeMap::new(),
        &Access {
            key: b"test",
            namespace: "org/repo",
            actor: "alice",
            policy,
            current: &tracks.base_graph,
            opaque: &|_| false,
        },
    )
}

fn apply(index: &mut BTreeMap<String, Value>, page: &Page) {
    for c in &page.changes {
        let key = c["id"].as_str().unwrap().to_owned();
        if c["op"] == "remove" {
            assert!(index.remove(&key).is_some());
        } else {
            index.insert(key, c["value"].clone());
        }
    }
}

#[test]
fn apply_paged_merge_delta() {
    let mut caller = node("caller");
    caller
        .edges
        .push(serde_json::from_value(json!({"to":"dep","kind":"calls"})).unwrap());
    let tracks = TrackManager::new(SemanticGraph::new([caller, node("dep")]));
    let entries = [
        entry(
            "left",
            0,
            &[],
            &json!([{"kind":"RenameSymbol","nodeId":"dep","newName":"renamed"}]),
        ),
        entry(
            "right",
            1,
            &[],
            &json!([{"kind":"MutateBody","nodeId":"caller","newBody":"private body","newEdges":[]} ]),
        ),
        entry(
            "merge",
            2,
            &["left", "right"],
            &json!([{
                "kind": "SetProjection", "nodeId": "caller",
                "projection": {
                    "filePath": "caller.ts", "directive": null, "orderRank": null,
                    "leadingTrivia": null, "exported": true, "isDefaultExport": false,
                    "externalImports": [
                        {"specifier": "@org/new", "clause": "credentials"},
                        {"specifier": "https://user:password@example.com", "clause": ""}
                    ]
                }
            }]),
        ),
    ];
    let policy = CapabilityPolicy::operator_full();
    let get = |q: &Query| read(&tracks, &entries, &policy, q).unwrap();
    let old = get(&Query {
        at: "F0".into(),
        ..Default::default()
    });
    let new = get(&Query {
        at: "F2".into(),
        ..Default::default()
    });
    let mut before = BTreeMap::new();
    let mut after = BTreeMap::new();
    apply(&mut before, &old);
    apply(&mut after, &new);
    let renamed = before.iter().find(|(_, v)| v["name"] == "dep").unwrap().0;
    assert_eq!(after[renamed]["name"], "renamed");
    assert!(before.values().any(|v| v["kind"] == "calls"));
    assert!(!after.values().any(|v| v["kind"] == "calls"));
    assert!(after.values().any(|v| v["specifier"] == "@org/new"));
    let mut q = Query {
        at: "F2".into(),
        from: Some("F0".into()),
        base_pin: Some(old.pin),
        limit: Some(1),
        cursor: None,
    };
    loop {
        let page = get(&q);
        assert_eq!(page.pin, new.pin);
        let wire = serde_json::to_string(&page).unwrap();
        for secret in [
            "credentials",
            "password",
            "private body",
            "hidden intent",
            "DO_NOT_EXPORT",
        ] {
            assert!(!wire.contains(secret));
        }
        apply(&mut before, &page);
        q.cursor = page.next_cursor;
        if q.cursor.is_none() {
            break;
        }
    }
    assert_eq!(before, after);
}

#[test]
fn track_prefix_and_revocation() {
    let mut tracks = TrackManager::new(SemanticGraph::new([node("alpha"), node("beta")]));
    let policy = CapabilityPolicy::operator_full();
    let mut q = Query {
        at: "track:dev".into(),
        limit: Some(1),
        ..Default::default()
    };
    let first = read(&tracks, &[], &policy, &q).unwrap();
    q.cursor = Some(first.next_cursor.unwrap());
    let append = entry(
        "later",
        0,
        &[],
        &json!([{"kind":"AddNode","node":node("gamma")}]),
    );
    tracks
        .tracks
        .get_mut("dev")
        .unwrap()
        .patch_ids
        .push("later".into());
    tracks.patch_catalog.insert("later".into(), append.patch);
    let second = read(&tracks, &[], &policy, &q).unwrap();
    assert_eq!(first.pin, second.pin);
    assert!(second.next_cursor.is_none());
    let mut revoked = policy.clone();
    revoked.allowed_read_modules = vec!["alpha".into()];
    assert_eq!(read(&tracks, &[], &revoked, &q).unwrap_err(), UNAVAILABLE);
    q.cursor.as_mut().unwrap().push('0');
    assert!(read(&tracks, &[], &policy, &q).is_err());
    q.cursor = None;
    q.limit = None;
    let now = read(&tracks, &[], &policy, &q).unwrap();
    assert_eq!(now.changes.len(), 3);
    q.from = Some(q.at.clone());
    q.base_pin = Some(first.pin);
    assert!(read(&tracks, &[], &revoked, &q).is_err());
    let delta = read(&tracks, &[], &policy, &q).unwrap();
    assert_eq!(delta.changes.len(), 1);
    assert_eq!(delta.changes[0]["value"]["name"], "gamma");
}

#[test]
fn restricted_edges_missing_handler_and_missing_history() {
    let mut public = node("public");
    public.language = "uninstalled".into();
    public
        .edges
        .push(serde_json::from_value(json!({"to":"classified","kind":"calls"})).unwrap());
    public.external_imports = vec![serde_json::from_value(
        json!({"specifier":"classified","clause":"body"}),
    )
    .unwrap()]
    .into();
    let tracks = TrackManager::new(SemanticGraph::new([public, node("classified")]));
    let mut policy = CapabilityPolicy::operator_full();
    policy.allowed_read_modules = vec!["public".into()];
    let mut q = Query {
        at: "F0".into(),
        ..Default::default()
    };
    let page = read(&tracks, &[], &policy, &q).unwrap();
    assert_eq!(page.changes.len(), 1);
    assert!(page.gaps.contains("restricted") && page.gaps.contains("unknown_handler"));
    let wire = serde_json::to_string(&page).unwrap();
    assert!(!wire.contains("classified") && !wire.contains("calls"));
    q.at = "F1".into();
    assert_eq!(read(&tracks, &[], &policy, &q).unwrap_err(), UNAVAILABLE);
    q.at = "F0".into();
    q.limit = Some(501);
    assert!(read(&tracks, &[], &policy, &q).is_err());
}

fn importer(path: &str, spec: &str) -> SemanticNode {
    let mut n = node("consumer");
    n.file_path = Some(path.into());
    n.external_imports = vec![ket_core::ExternalImport {
        specifier: spec.into(),
        clause: "do not expose".into(),
        is_type_only: false,
    }]
    .into();
    n
}

fn snapshot(files: &[(&str, &str)], consumer: SemanticNode) -> Page {
    let nodes = files
        .iter()
        .map(|(path, body)| ket_lang::asset_node(path, body.as_bytes()))
        .chain([consumer]);
    let tracks = TrackManager::new(SemanticGraph::new(nodes));
    read(
        &tracks,
        &[],
        &CapabilityPolicy::operator_full(),
        &Query {
            at: "F0".into(),
            ..Query::default()
        },
    )
    .unwrap()
}

fn rows<'a>(page: &'a Page, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    page.changes
        .iter()
        .map(|c| &c["value"])
        .filter(move |v| v["type"] == kind)
}

#[test]
fn npm_workspace_lock_delta_and_restrictions() {
    use ket_lang::{ResourceAdapter, ResourceIngestInput, StructuredDataResourceAdapter};
    let manifest=StructuredDataResourceAdapter::default().ingest(&ResourceIngestInput{
        relative_path:"apps/client/package.json",media_type:"application/json",chunk_store:None,
        codec_registry:&ket_lang::StorageCodecRegistry::default(),
        bytes:br#"{"name":"client","dependencies":{"alias":"npm:real@^2"},"devDependencies":{"unused":"1"}}"#,
    }).unwrap();
    let body = r#"{"lockfileVersion":3,"packages":{"node_modules/alias":{"name":"real","version":"1.0.0"},"apps/client/node_modules/alias":{"name":"real","version":"2.0.0","resolved":"https://user:password@host.test/real?token=private","dependencies":{"child":"*"}}}}"#;
    let lock = ket_lang::asset_node("package-lock.json", body.as_bytes());
    let id = lock.id.clone();
    let mut tracks = TrackManager::new(SemanticGraph::new(manifest.nodes.into_iter().chain([
        lock,
        ket_lang::asset_node(
            "package.json",
            br#"{"workspaces":["apps/client"],"dependencies":{"alias":"npm:real@1"}}"#,
        ),
        importer("apps/client/src/main.ts", "alias/subpath"),
    ])));
    let q = Query {
        at: "F0".into(),
        ..Query::default()
    };
    let policy = CapabilityPolicy::operator_full();
    let first = read(&tracks, &[], &policy, &q).unwrap();
    assert_eq!(
        first.changes,
        read(&tracks, &[], &policy, &q).unwrap().changes
    );
    let mut index = BTreeMap::new();
    apply(&mut index, &first);
    let usage = rows(&first, "packageImport").next().unwrap();
    let decl = usage["declarations"][0].as_str().unwrap();
    assert_eq!(index[decl]["file"], "apps/client/package.json");
    assert_eq!(index[decl]["name"], "real");
    let resolved = &index[index[decl]["resolutions"][0].as_str().unwrap()];
    assert_eq!(resolved["resolved"], "2.0.0");
    assert_eq!(resolved["dependencies"], json!(["child"]));
    assert_eq!(resolved["source"], "https://host.test/real");
    assert_eq!(rows(&first, "resolution").count(), 2);
    assert!(rows(&first, "declaration").any(|v| v["name"] == "unused"
        && v["scope"] == "development"
        && v["status"] == "unresolved"));
    assert!(first.gaps.contains("package_unresolved"));
    let wire = serde_json::to_string(&first).unwrap();
    for secret in ["user:", "password", "token=", "private", "do not expose"] {
        assert!(!wire.contains(secret));
    }
    let mut limited = policy.clone();
    limited.allowed_read_modules = vec!["consumer".into(), "__assets__".into()];
    let redacted = read(&tracks, &[], &limited, &q).unwrap();
    assert!(redacted.gaps.contains("restricted"));
    assert!(redacted
        .changes
        .iter()
        .all(|c| !c["id"].as_str().unwrap().starts_with("p-")));
    let patch=entry("lock",0,&[],&json!([{"kind":"MutateBody","nodeId":id,"newBody":body.replace("2.0.0","2.1.0"),"newEdges":[]}])).patch;
    tracks
        .tracks
        .get_mut("dev")
        .unwrap()
        .patch_ids
        .push("lock".into());
    tracks.patch_catalog.insert("lock".into(), patch);
    let delta = read(
        &tracks,
        &[],
        &policy,
        &Query {
            at: "track:dev".into(),
            from: Some("F0".into()),
            base_pin: Some(first.pin.clone()),
            ..Query::default()
        },
    )
    .unwrap();
    assert_eq!(delta.changes.len(), 3);
    assert!(delta.changes.iter().any(|c| c["id"] == decl));
    apply(&mut index, &delta);
    assert_eq!(
        index[index[decl]["resolutions"][0].as_str().unwrap()]["resolved"],
        "2.1.0"
    );
}

#[test]
fn pnpm_and_yarn_selectors() {
    for (path,body) in [
        ("pnpm-lock.yaml","lockfileVersion: '9.0'\nimporters:\n  app:\n    dependencies:\n      foo: {specifier: '*', version: 2.1.0}\npackages:\n  foo@1.0.0: {}\n  foo@2.1.0: {}"),
        ("yarn.lock","# yarn lockfile v1\n\nfoo@^1:\n  version \"1.0.0\"\n\n\"foo@*\":\n  version \"2.1.0\""),
    ]{
        let page=snapshot(&[("app/package.json",r#"{"dependencies":{"foo":"*"}}"#),(path,body)],importer("app/a.ts","foo"));
        let selected=&rows(&page,"declaration").next().unwrap()["resolutions"];
        let target=page.changes.iter().find(|c|c["id"]==selected[0]).unwrap();
        assert_eq!(target["value"]["resolved"],"2.1.0");
        assert_eq!(selected.as_array().unwrap().len(),1);
    }
}

#[test]
fn cargo_git_alias_and_path() {
    let page = snapshot(
        &[
            (
                "Cargo.toml",
                r#"[package]
name="demo"
version="1.0.0"
[build-dependencies]
rename={package="real",git="https://alice:secret@example.org/lib",rev="deadbeef",optional=true}
[dependencies]
local={path="../local"}
"#,
            ),
            (
                "Cargo.lock",
                r#"version=4
[[package]]
name="real"
version="1.0.0"
source="git+https://example.org/lib?rev=deadbeef#deadbeef12345678"
[[package]]
name="real"
version="1.0.0"
source="registry+https://registry.org/index"
"#,
            ),
        ],
        importer("src/lib.rs", "rename"),
    );
    assert_eq!(rows(&page, "resolution").count(), 2);
    let dep = rows(&page, "declaration")
        .find(|d| d["alias"] == "rename")
        .unwrap();
    assert_eq!(dep["scope"], "build");
    assert_eq!(dep["optional"], true);
    assert_eq!(dep["revision"], "deadbeef");
    assert_eq!(dep["status"], "unique");
    assert!(rows(&page, "declaration").any(|d| d["source"] == "../local"));
    assert!(!serde_json::to_string(&page).unwrap().contains("alice"));
}

#[test]
fn python_distribution_candidates_and_missing_evidence() {
    let files = [
        (
            "pyproject.toml",
            r#"[project]
name="client"
dependencies=["Pillow>=9", "opencv-python", "opencv-python-headless"]
"#,
        ),
        (
            "uv.lock",
            r#"version=1
[[package]]
name="pillow"
version="10.1.0"
source={registry="https://pypi.org/simple"}
"#,
        ),
    ];
    let page = snapshot(&files, importer("main.py", "PIL.Image"));
    assert_eq!(
        rows(&page, "packageImport").next().unwrap()["status"],
        "unique"
    );
    assert!(rows(&page, "declaration").any(|d| d["name"] == "Pillow" && d["status"] == "unique"));
    let page = snapshot(&files, importer("main.py", "cv2"));
    assert!(page.gaps.contains("package_ambiguous"));
    assert_eq!(
        rows(&page, "packageImport").next().unwrap()["declarations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let page = snapshot(
        &[("requirements.txt", "PyYAML==6.0")],
        importer("main.py", "yaml"),
    );
    assert!(page.gaps.contains("package_unresolved"));
    assert_eq!(rows(&page, "resolution").count(), 0);
    let page = snapshot(
        &[("package-lock.json", r#"{"lockfileVersion":99}"#)],
        node("x"),
    );
    assert!(page.gaps.contains("package_unsupported"));
}

#[test]
fn workspace_products_and_inherited_declarations() {
    let page = snapshot(
        &[
            (
                "Cargo.toml",
                "[workspace.dependencies]\nshared = { package='utility', path='lib', version='1' }",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname='app'\n[dependencies]\nshared.workspace=true",
            ),
            (
                "lib/Cargo.toml",
                "[package]\nname='utility'\nversion='1.1.0'",
            ),
            (
                "package.json",
                r#"{"name":"site","dependencies":{"helper":"workspace:*"}}"#,
            ),
            (
                "helper/package.json",
                r#"{"name":"helper","version":"1.0.0"}"#,
            ),
        ],
        importer("app/src/main.rs", "shared"),
    );
    assert_eq!(rows(&page, "declaration").count(), 2);
    for d in rows(&page, "declaration") {
        let target = page
            .changes
            .iter()
            .find(|c| c["id"] == d["products"][0])
            .unwrap();
        assert_eq!(target["value"]["name"], d["name"]);
        if d["alias"] == "shared" {
            assert_eq!(d["requested"], "1");
            assert_eq!(d["inheritedFrom"], "Cargo.toml");
            assert_eq!(d["file"], "app/Cargo.toml");
        }
    }
}

#[path = "inventory/hcl.rs"]
mod hcl;

#[path = "inventory/deployment.rs"]
mod deployment;
