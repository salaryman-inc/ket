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
    public
        .external_imports
        .push(serde_json::from_value(json!({"specifier":"classified","clause":"body"})).unwrap());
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
