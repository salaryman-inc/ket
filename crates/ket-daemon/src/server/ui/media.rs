//! Lazy, bounded review of active variants. No arbitrary path or digest reads.
use super::{resolve_ui_read_policy, Shared, B64};
use crate::workspace::{classify_node_read_access, NodeReadAccess};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use serde_json::json;

pub(super) async fn preview(
    State(state): State<Shared>,
    Path((id, index)): Path<(String, usize)>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Ok(view) = state.ensure_snapshot().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let policy = match resolve_ui_read_policy(&view, &uri, &headers) {
        Ok(p) => p,
        Err(e) => return *e,
    };
    let Some(sup) = view.active_superpositions.iter().find(|s| s.node_id == id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(v) = sup.variants.get(index) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(path) = sup.base.file_path.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let visible = |n: &ket_core::SemanticNode| {
        !n.is_confidential()
            && classify_node_read_access(n, policy.as_ref()) == NodeReadAccess::Full
    };
    if !visible(&sup.base)
        || !matches!(
            sup.base.language.as_str(),
            "resource:plugin/media/1" | "resource:plugin/vector/1"
        )
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let store = ket_lang::ChunkStore::open_readonly(&view.store_root);
    if sup.base.name.starts_with("tile:") {
        let Some(doc) = view.graph.find_by_name(path).into_iter().find(|n| {
            n.kind == ket_core::NodeKind::ResourceDocument
                && n.module == sup.base.module
                && visible(n)
        }) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(blob) = v.blob_ref.as_ref().filter(|b| b.byte_len <= 65536) else {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        };
        let Ok(tile) = store
            .reconstruct_blob_with_registry(blob, &ket_lang::StorageCodecRegistry::default())
            .and_then(|bytes| ket_lang::plugin::resource::tile_preview(doc, &sup.base.name, bytes))
        else {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        };
        return (
            [("cache-control", "no-store")],
            Json(json!({"patchId":v.patch_id,"data":B64.encode(tile),"tile":sup.base.name})),
        )
            .into_response();
    }
    let mut size = 0u64;
    let mut nodes = vec![];
    for n in view
        .graph
        .nodes
        .values()
        .filter(|n| n.file_path.as_deref() == Some(path))
    {
        if !visible(n) || n.module != sup.base.module {
            return StatusCode::FORBIDDEN.into_response();
        }
        let mut node = n.clone();
        if node.id == id {
            node.body.clone_from(&v.body);
            node.blob_ref = v.blob_ref.clone().map(Box::new);
        }
        size = size.saturating_add(
            node.blob_ref
                .as_ref()
                .map_or(node.body.len() as u64, |b| b.byte_len),
        );
        if size > 32 << 20 {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        nodes.push(node);
    }

    let graph = ket_core::SemanticGraph::new(nodes);
    let Ok(Some(file)) = ket_lang::create_default_resource_registry().project_file(
        &graph,
        path,
        Some(&store),
        &ket_lang::StorageCodecRegistry::default(),
    ) else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    if file.bytes.len() > 16 << 20 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    (
        [("cache-control", "no-store")],
        Json(json!({"patchId":v.patch_id,"data":B64.encode(file.bytes)})),
    )
        .into_response()
}
