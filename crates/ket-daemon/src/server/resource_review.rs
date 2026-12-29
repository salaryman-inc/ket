use ket_core::{GraphOp, NodeKind, SemanticGraph, SemanticNode};
use std::collections::BTreeMap;
type Fields = BTreeMap<String, (String, String)>;
fn field(n: &SemanticNode) -> Option<(String, String)> {
    (n.kind == NodeKind::ResourceEntry
        && !n.is_confidential()
        && n.language.starts_with(ket_lang::plugin::resource::PREFIX)
        && (n.blob_ref.is_some()
            || n.contract
                .signature
                .ends_with(&format!(":{}:{}", n.name, n.body))))
    .then(|| {
        (
            format!("{}#{}", n.file_path.as_deref().unwrap_or_default(), n.name),
            n.blob_ref
                .as_ref()
                .map_or_else(|| n.body.clone(), |b| format!("{} bytes", b.byte_len)),
        )
    })
}
pub(super) fn initial(graph: &SemanticGraph) -> Fields {
    graph
        .nodes
        .values()
        .filter_map(|n| Some((n.id.clone(), field(n)?)))
        .collect()
}
pub(super) fn changes(fields: &mut Fields, ops: &[GraphOp], excised: bool) -> Vec<String> {
    let mut result = vec![];
    if excised {
        return result;
    }
    for op in ops {
        match op {
            GraphOp::AddNode { node } => {
                if let Some((label, ty)) = field(node) {
                    result.push(format!("+ {label} {ty}"));
                    fields.insert(node.id.clone(), (label, ty));
                }
            }
            GraphOp::ChangeContract {
                node_id, new_body, ..
            } => {
                if let Some((label, ty)) = fields.get_mut(node_id) {
                    result.push(format!("{label} {ty} → {new_body}"));
                    ty.clone_from(new_body);
                }
            }
            GraphOp::MutateBody {
                node_id,
                new_blob_ref: Some(blob),
                ..
            } => {
                if let Some((label, summary)) = fields.get_mut(node_id) {
                    *summary = format!("{} bytes", blob.byte_len);
                    result.push(format!("Updated {label} ({summary})"));
                }
            }
            GraphOp::RemoveNode { node_id } => {
                if let Some((label, ty)) = fields.remove(node_id) {
                    result.push(format!("− {label} {ty}"));
                }
            }
            _ => (),
        }
    }
    result
}

#[test]
fn schema_review_uses_stored_history() {
    let mut node = ket_lang::asset_node("model.onnx", b"F32 [2]");
    node.kind = NodeKind::ResourceEntry;
    node.language = "resource:plugin/model/1".into();
    node.name = "input:x".into();
    node.contract.signature = "plugin/model/1:input:x:F32 [2]".into();
    let mut fields = initial(&SemanticGraph::new([node.clone()]));
    let ops = [GraphOp::ChangeContract {
        node_id: node.id,
        new_body: "F32 [3]".into(),
        new_contract: node.contract,
        new_edges: vec![],
        new_blob_ref: None,
        new_symbol_spans: None,
    }];
    assert!(changes(&mut fields, &ops, true).is_empty());
    assert_eq!(
        changes(&mut fields, &ops, false),
        ["model.onnx#input:x F32 [2] → F32 [3]"]
    );
}
