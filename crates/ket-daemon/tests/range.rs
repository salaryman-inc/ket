use ket_core::{diff::DiffQuery, SemanticGraph, TrackManager};
use ket_crypto::LogEntry;
use ket_daemon::range::History;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn entry(id: &str, index: usize) -> LogEntry {
    LogEntry {
        index,
        prev_hash: String::new(),
        entry_hash: String::new(),
        patch: serde_json::from_value(json!({
            "id":id, "author":"dev", "intent":"add", "baseFrontier":"F0",
            "mutates":[{"kind":"AddNode","node":ket_lang::asset_node(id,b"data")}]
        }))
        .unwrap(),
    }
}

#[test]
fn exact_batch_boundaries_and_repository_release_lookup() {
    let registry = ket_lang::create_default_language_registry();
    let genesis = SemanticGraph::default();
    let mut tracks = TrackManager::new(genesis.clone());
    let entries = [entry("first", 0), entry("second", 1)];
    let tips = BTreeMap::from([("F1".into(), vec!["first".into(), "second".into()])]);
    tracks
        .tracks
        .get_mut("dev")
        .unwrap()
        .patch_ids
        .push("missing".into());
    let mut history = History {
        registry: &registry,
        genesis: &genesis,
        tracks: &tracks,
        entries: &entries,
        tips: &tips,
        latest: 1,
        excised: &BTreeSet::new(),
    };
    let compare = |history: &History<'_>, to: &str| {
        history.compare(
            &DiffQuery {
                from: "F0".into(),
                to: to.into(),
                ..Default::default()
            },
            |label| (label == "v1").then(|| "F1".into()),
            |_| true,
            &|_| unreachable!(),
        )
    };
    let full = compare(&history, "release:v1").unwrap();
    assert_eq!(full.to, "F1");
    assert_eq!(full.diff.changes.len(), 2);
    assert_eq!(full.diff.patch_ids.len(), 2);
    assert!(compare(&history, "F2").is_err());
    assert!(compare(&history, "dev").is_err());
    let wrong = BTreeMap::from([("F1".into(), vec!["second".into(), "first".into()])]);
    history.tips = &wrong;
    assert!(compare(&history, "F1").is_err());
    let missing = BTreeMap::new();
    history.tips = &missing;
    assert!(compare(&history, "F1").is_err());
}
