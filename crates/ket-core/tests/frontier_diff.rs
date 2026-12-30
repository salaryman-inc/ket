use ket_core::{
    diff::{diff_filtered, DiffQuery},
    diff_frontiers, CausalPatch, Edge, EdgeKind, NodeKind, SemanticGraph, SemanticNode,
};
use serde_json::json;
use std::collections::BTreeSet;

fn node(id: &str) -> SemanticNode {
    serde_json::from_value(json!({
        "id": id, "module":"client", "name":id, "kind":"function", "body":"v1",
        "filePath":"a.ts", "contract":{"signature":"(): number"}
    }))
    .unwrap()
}

fn patch(id: &str, goal: &str) -> CausalPatch {
    serde_json::from_value(json!({
        "id":id,"author":"developer","intent":"change route","goalId":goal,"baseFrontier":"F0",
        "mutates":[{"kind":"RenameSymbol","nodeId":"route","newName":"fetch"}]
    }))
    .unwrap()
}

#[test]
fn stable_identity_contract_callers_effects_and_attribution() {
    let mut route = node("route");
    route.kind = NodeKind::HttpRoute;
    route.language = "rust".into();
    let mut before = SemanticGraph::new([route.clone()]);
    let mut caller = node("caller");
    caller.edges.push(Edge {
        kind: EdgeKind::Calls,
        to: route.id.as_str().into(),
    });
    caller
        .assumptions
        .push(before.assume_contract("route").unwrap());
    let mut updated = caller.clone();
    updated.id = "updated".into();
    before.upsert_node(caller);
    before.upsert_node(updated.clone());
    route.name = "fetch".into();
    route.module = "api".into();
    route.file_path = Some("api.rs".into());
    route.contract.signature = "(): string".into();
    let mut after = before.clone();
    after.upsert_node(route);
    updated.assumptions = vec![after.assume_contract("route").unwrap()];
    updated.edges.push(Edge {
        kind: EdgeKind::EffectNet,
        to: "route".into(),
    });
    updated.edges.push(Edge {
        kind: EdgeKind::EffectDb,
        to: "table".into(),
    });
    let mut table = node("table");
    table.kind = NodeKind::DbTable;
    after.upsert_node(table);
    after.upsert_node(updated);
    let mut patches = [patch("p2", "g2"), patch("p1", "g1")];
    let diff = diff_frontiers(&before, &after, &patches);
    patches.reverse();
    assert_eq!(diff, diff_frontiers(&before, &after, &patches));
    let d = &diff.changes[0];
    assert_eq!(d.node_id, "route");
    assert_eq!(d.changes, ["renamed", "moved", "modified"]);
    assert_eq!(d.old_contract.as_ref().unwrap().signature, "(): number");
    assert_eq!(d.new_contract.as_ref().unwrap().signature, "(): string");
    assert!(d.broken_callers.contains("caller"));
    assert!(d.updated_callers.contains("updated"));
    assert_eq!(diff.changes[1].changes, ["added"]);
    let edges = &diff.changes[2].added_edges;
    assert_eq!(edges[0].target_kind, Some(NodeKind::HttpRoute));
    assert_eq!(edges[1].target_kind, Some(NodeKind::DbTable));
    assert_eq!(edges[0].kind, EdgeKind::EffectNet);
    assert_eq!(edges[1].kind, EdgeKind::EffectDb);
    let reverse = diff_frontiers(&after, &before, &[]);
    assert_eq!(reverse.changes[1].changes, ["removed"]);
    assert_eq!(&reverse.changes[2].removed_edges, edges);
    let query = DiffQuery {
        goal_id: Some("g2".into()),
        file: Some("a.ts".into()),
        ..Default::default()
    };
    let filtered = diff_filtered(
        &before,
        &after,
        &patches,
        &query,
        BTreeSet::new(),
        &|_| unreachable!(),
    );
    assert_eq!(filtered.changes.len(), 1);
    assert_eq!(filtered.patch_ids, BTreeSet::from(["p2".into()]));
    assert_eq!(filtered.goal_ids, BTreeSet::from(["g2".into()]));
    assert!(filtered.authors.contains("developer"));
    assert!(filtered.intents.contains("change route"));
}

#[test]
fn unavailable_restricted_binary_and_exhausted_inputs_never_become_empty_files() {
    let mut file = node("data");
    file.kind = NodeKind::Asset;
    file.language = "asset".into();
    file.file_path = Some("Buildfile".into());
    file.body.clear();
    let before = SemanticGraph::new([file.clone()]);
    let compare = |n: &SemanticNode| diff_frontiers(&before, &SemanticGraph::new([n.clone()]), &[]);
    file.body = "line".into();
    assert!(compare(&file).changes[0].hunks[0].contains("+line"));
    file.body = "secret\0".into();
    assert_eq!(compare(&file).changes[0].omitted, Some("binary"));
    file.body = "x".repeat(262_145);
    assert_eq!(compare(&file).changes[0].omitted, Some("lineLimit"));
    file.body = "x\n".repeat(3000);
    assert_eq!(compare(&file).changes[0].omitted, Some("workLimit"));
    file.body = "secret".into();
    file.file_path = Some(".env".into());
    let diff = compare(&file);
    assert_eq!(diff.changes[0].omitted, Some("restricted"));
    assert!(!serde_json::to_string(&diff).unwrap().contains("secret"));
    file.file_path = Some("Buildfile".into());
    file.body.clear();
    file.blob_ref = Some(Box::new(ket_core::BlobRef {
        sha512: "a".repeat(128),
        byte_len: 24,
        media_type: "text/plain".into(),
        tree_root: "b".repeat(128),
        codec_id: "raw".into(),
        chunk_manifest: None,
    }));
    let diff = compare(&file);
    assert_eq!(diff.changes[0].omitted, Some("unavailable"));
    assert!(diff.changes[0].hunks.is_empty());
    assert_eq!(diff.changes[0].byte_delta, Some(24));
    file.kind = NodeKind::Secret;
    let diff = compare(&file);
    assert!(diff.restricted_content_omitted && diff.changes.is_empty());
}
