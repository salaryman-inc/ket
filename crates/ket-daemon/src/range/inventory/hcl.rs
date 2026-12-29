//! Optional distribution worker over unrestricted, replayed assets.
use super::{safe, BTreeMap, Index, SemanticGraph, Value};
use ket_lang::{asset_bytes_with_store, official, ChunkStore, StorageCodecRegistry};

pub(super) fn supported(path: &str) -> bool {
    matches!(path.rsplit_once('.'), Some((_, "tf" | "tofu" | "hcl")))
        && !path.ends_with(".terraform.lock.hcl")
}

pub(super) fn extend(graph: &SemanticGraph, index: &mut Index) {
    let store = graph.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();
    let mut files = BTreeMap::new();
    let mut remaining = 8 * 1024 * 1024;
    for n in graph.nodes.values() {
        let Some(path) = n.file_path.as_deref().filter(|p| supported(p)) else {
            continue;
        };
        if n.kind != ket_core::NodeKind::Asset
            || !safe(path)
            || n.body.len() > remaining
            || n.blob_ref
                .as_ref()
                .is_some_and(|b| b.byte_len > remaining as u64)
        {
            index.gaps.insert("hcl_unavailable");
            continue;
        }
        let Some(source) = asset_bytes_with_store(n, store.as_ref(), &codecs)
            .ok()
            .filter(|v| v.len() <= remaining)
            .and_then(|v| String::from_utf8(v).ok())
        else {
            index.gaps.insert("hcl_unavailable");
            continue;
        };
        remaining -= source.len();
        files.insert(path.to_owned(), source);
    }
    if files.is_empty() {
        return;
    }
    let result = official::hcl_evidence(&files).unwrap_or_default();
    let Some(rows) = result["rows"].as_object() else {
        index.gaps.insert("hcl_unavailable");
        return;
    };
    if result["incomplete"] != false {
        index.gaps.insert("hcl_unresolved");
    }
    if rows
        .values()
        .filter_map(|row| row["address"].as_str())
        .any(|s| !safe(s))
    {
        index.gaps.insert("hcl_unavailable");
        return;
    }
    index
        .rows
        .extend(rows.iter().map(|(k, v)| (k.clone(), Value::clone(v))));
}
