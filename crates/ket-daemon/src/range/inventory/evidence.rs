//! Optional distribution worker over unrestricted, replayed assets.
use super::{safe, BTreeMap, Index, SemanticGraph, Value};
use ket_lang::{asset_bytes_with_store, official, ChunkStore, StorageCodecRegistry};

pub(super) fn handler(path: &str, text: &str) -> Option<&'static str> {
    let leaf = path.rsplit('/').next()?;
    if matches!(leaf.rsplit_once('.'), Some((_, "tf" | "tofu" | "hcl")))
        && !leaf.ends_with(".terraform.lock.hcl")
    {
        return Some("hcl");
    }
    if leaf == "Dockerfile"
        || leaf.starts_with("Dockerfile.")
        || matches!(leaf.rsplit_once('.'), Some((_, "dockerfile")))
    {
        return Some("container");
    }
    if !matches!(leaf.rsplit_once('.'), Some((_, "yaml" | "yml"))) {
        return None;
    }
    if leaf.starts_with("compose.") || leaf.starts_with("docker-compose.") {
        return Some("container");
    }
    if matches!(
        leaf,
        "Chart.yaml" | "values.yaml" | "Chart.yml" | "values.yml"
    ) || path.split('/').any(|p| p == "templates")
        || text
            .lines()
            .any(|l| l.starts_with("apiVersion:") || l.starts_with("kind:"))
    {
        return Some("kubernetes");
    }
    None
}

pub(super) fn extend(graph: &SemanticGraph, index: &mut Index) {
    for id in ["hcl", "container", "kubernetes"] {
        analyze(graph, index, id);
    }
}

fn analyze(graph: &SemanticGraph, index: &mut Index, id: &str) {
    let (unavailable, unresolved) = match id {
        "container" => ("container_unavailable", "container_unresolved"),
        "kubernetes" => ("kubernetes_unavailable", "kubernetes_unresolved"),
        _ => ("hcl_unavailable", "hcl_unresolved"),
    };
    let store = graph.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();
    let mut files = BTreeMap::new();
    let mut remaining = 8 * 1024 * 1024;
    for n in graph.nodes.values() {
        let Some(path) = n.file_path.as_deref().filter(|p| {
            handler(p, &n.body) == Some(id)
                || (id == "kubernetes"
                    && n.blob_ref.is_some()
                    && handler(p, "").is_none()
                    && matches!(p.rsplit_once('.'), Some((_, "yaml" | "yml"))))
        }) else {
            continue;
        };
        if n.kind != ket_core::NodeKind::Asset
            || !safe(path)
            || n.body.len() > remaining
            || n.blob_ref
                .as_ref()
                .is_some_and(|b| b.byte_len > remaining as u64)
        {
            index.gaps.insert(unavailable);
            continue;
        }
        let Some(source) = asset_bytes_with_store(n, store.as_ref(), &codecs)
            .ok()
            .filter(|v| v.len() <= remaining)
            .and_then(|v| String::from_utf8(v).ok())
        else {
            index.gaps.insert(unavailable);
            continue;
        };
        if handler(path, &source) != Some(id) {
            continue;
        }
        remaining -= source.len();
        files.insert(path.to_owned(), source);
    }
    if files.is_empty() {
        return;
    }
    let result = official::evidence(id, &files).unwrap_or_default();
    let Some(rows) = result["rows"].as_object() else {
        index.gaps.insert(unavailable);
        return;
    };
    if result["incomplete"] != false {
        index.gaps.insert(unresolved);
    }
    if rows
        .values()
        .filter_map(|row| row["address"].as_str())
        .any(|s| !safe(s))
        || rows.values().any(sensitive)
    {
        index.gaps.insert(unavailable);
        return;
    }
    index
        .rows
        .extend(rows.iter().map(|(k, v)| (k.clone(), Value::clone(v))));
}

fn sensitive(value: &Value) -> bool {
    match value {
        Value::String(s) => super::redact_secret_patterns(s) != *s,
        Value::Array(a) => a.iter().any(sensitive),
        Value::Object(o) => o.values().any(sensitive),
        _ => false,
    }
}
