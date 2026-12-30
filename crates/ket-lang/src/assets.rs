use crate::chunk_store::ChunkStore;
use crate::storage_codec::{
    infer_media_type, sha512_hex, StorageCodecRegistry,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ket_core::{BlobRef, Contract, NodeKind, SemanticGraph, SemanticNode};
use sha2::{Digest, Sha384, Sha512};
use std::fs;
use std::path::Path;

/// Legacy inline base64 prefix preserved strictly for backward-compatible reading of
/// pre-#160 `.ket/log.jsonl` entries and checkpoints.
pub const LEGACY_BLOB_PREFIX: &str = "\0ket-blob:sha384:";

/// Maximum size in bytes for inline UTF-8 text assets; payloads at or above this size,
/// non-UTF-8 payloads, or payloads containing NUL bytes are stored out-of-band via [`BlobRef`].
pub const BINARY_INLINE_THRESHOLD: usize = 1024 * 1024;

/// Returns `true` if `bytes` must be stored out-of-band as a pointer-only [`BlobRef`].
pub fn is_binary_or_large_asset(bytes: &[u8]) -> bool {
    bytes.len() >= BINARY_INLINE_THRESHOLD
        || bytes.contains(&0)
        || bytes.starts_with(LEGACY_BLOB_PREFIX.as_bytes())
        || std::str::from_utf8(bytes).is_err()
}

/// Derive a deterministic creation-based stable asset `NodeId` from initial `(relative, seed)`.
///
/// Once assigned at creation, the `NodeId` remains immutable across `MoveNode` / `SetProjection`
/// path updates so concurrent asset moves and content edits commute algebraically.
pub fn stable_creation_asset_id(relative: &str, creation_seed: &str) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-asset-id-v2:");
    h.update((relative.len() as u64).to_be_bytes());
    h.update(relative.as_bytes());
    h.update(b":");
    h.update(creation_seed.as_bytes());
    format!("asset_{}", &hex::encode(h.finalize())[..12])
}

/// Construct a pointer-only binary asset [`SemanticNode`] carrying `blob_ref` with empty `body`.
pub fn asset_node_from_blob_ref(
    id: Option<String>,
    relative: &str,
    blob_ref: BlobRef,
) -> SemanticNode {
    let node_id = id.unwrap_or_else(|| stable_creation_asset_id(relative, &blob_ref.sha512));
    SemanticNode {
        id: node_id,
        module: "__assets__".into(),
        kind: NodeKind::Asset,
        name: relative.into(),
        language: "asset".into(),
        file_path: Some(relative.into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: "asset".into(),
            behavior_tags: vec!["opaque_asset".into()],
            signature_spans: vec![],
        },
        body: String::new(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::empty(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: Some(Box::new(blob_ref)),
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn text_asset_node(id: Option<String>, relative: &str, text: String) -> SemanticNode {
    let node_id = id.unwrap_or_else(|| {
        let seed = sha512_hex(text.as_bytes());
        stable_creation_asset_id(relative, &seed)
    });
    SemanticNode {
        id: node_id,
        module: "__assets__".into(),
        kind: NodeKind::Asset,
        name: relative.into(),
        language: "asset".into(),
        file_path: Some(relative.into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: "asset".into(),
            behavior_tags: vec!["opaque_asset".into()],
            signature_spans: vec![],
        },
        body: text,
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::empty(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

/// Validate `relative` and construct an asset node without embedding raw or base64 binary bytes.
pub fn try_asset_node(relative: &str, bytes: &[u8]) -> Result<SemanticNode, String> {
    ket_core::validate_relative_path(relative)
        .map_err(|e| format!("Unsafe asset path {relative}: {e}"))?;
    Ok(asset_node(relative, bytes))
}

/// Validate `relative` and ingest any binary or large payload into `store` via `registry`.
///
/// Optionally computes a causal-parent Zstd delta against `parent_blob_ref` and constructs
/// a pointer-only asset node with zero inline raw/base64 binary bytes.
pub fn try_asset_node_with_store(
    relative: &str,
    bytes: &[u8],
    store: &ChunkStore,
    parent_blob_ref: Option<&BlobRef>,
    registry: &StorageCodecRegistry,
) -> Result<SemanticNode, String> {
    ket_core::validate_relative_path(relative)
        .map_err(|e| format!("Unsafe asset path {relative}: {e}"))?;
    if !is_binary_or_large_asset(bytes) && !registry.requires_blob(relative, bytes) {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| format!("Invalid UTF-8 asset {relative}: {e}"))?
            .to_string();
        return Ok(text_asset_node(None, relative, text));
    }
    let media_type = infer_media_type(relative, bytes);
    let blob_ref = store.ingest_bytes(bytes, &media_type, Some(relative), parent_blob_ref, registry)?;
    Ok(asset_node_from_blob_ref(None, relative, blob_ref))
}

/// Stream-ingest an asset file from `path` on disk.
///
/// Files at or above [`BINARY_INLINE_THRESHOLD`] stream directly into `store` without
/// buffering the entire binary in RAM.
pub fn try_asset_node_from_file(
    path: &Path,
    relative: &str,
    store: Option<&ChunkStore>,
    parent_blob_ref: Option<&BlobRef>,
    registry: &StorageCodecRegistry,
) -> Result<SemanticNode, String> {
    try_asset_node_from_file_checked(path, relative, store, parent_blob_ref, registry, true)
}

pub(crate) fn try_asset_node_from_file_checked(
    path: &Path,
    relative: &str,
    store: Option<&ChunkStore>,
    parent_blob_ref: Option<&BlobRef>,
    registry: &StorageCodecRegistry,
    check_derived_sidecar: bool,
) -> Result<SemanticNode, String> {
    use std::io::Read as _;
    ket_core::validate_relative_path(relative)
        .map_err(|e| format!("Unsafe asset path {relative}: {e}"))?;
    if let Some(chunk_store) = store {
        if check_derived_sidecar && crate::derived::has_sidecar(path) {
            let blob_ref =
                chunk_store.ingest_file_streaming(path, relative, parent_blob_ref, registry)?;
            return Ok(asset_node_from_blob_ref(None, relative, blob_ref));
        }
        let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if len >= BINARY_INLINE_THRESHOLD as u64 {
            drop(file);
            let blob_ref =
                chunk_store.ingest_file_streaming(path, relative, parent_blob_ref, registry)?;
            return Ok(asset_node_from_blob_ref(None, relative, blob_ref));
        }
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() < BINARY_INLINE_THRESHOLD
            && !bytes.contains(&0)
            && !bytes.starts_with(LEGACY_BLOB_PREFIX.as_bytes())
        {
            match String::from_utf8(bytes) {
                Ok(text) => return Ok(text_asset_node(None, relative, text)),
                Err(err) => {
                    let raw = err.into_bytes();
                    return try_asset_node_with_store(
                        relative,
                        &raw,
                        chunk_store,
                        parent_blob_ref,
                        registry,
                    );
                }
            }
        }
        return try_asset_node_with_store(relative, &bytes, chunk_store, parent_blob_ref, registry);
    }
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(asset_node_from_owned_bytes(relative, bytes, registry))
}

fn asset_node_from_owned_bytes(
    relative: &str,
    bytes: Vec<u8>,
    registry: &StorageCodecRegistry,
) -> SemanticNode {
    if bytes.len() < BINARY_INLINE_THRESHOLD
        && !bytes.contains(&0)
        && !bytes.starts_with(LEGACY_BLOB_PREFIX.as_bytes())
    {
        match String::from_utf8(bytes) {
            Ok(text) => return text_asset_node(None, relative, text),
            Err(err) => {
                let raw = err.into_bytes();
                return binary_asset_node_with_registry(relative, &raw, registry);
            }
        }
    }
    binary_asset_node_with_registry(relative, &bytes, registry)
}

fn binary_asset_node_with_registry(
    relative: &str,
    bytes: &[u8],
    registry: &StorageCodecRegistry,
) -> SemanticNode {
    let media_type = infer_media_type(relative, bytes);
    let blob_ref = registry
        .encode_blob(bytes, &media_type, Some(relative), None, None)
        .map_or_else(
            |_| {
                let hash = sha512_hex(bytes);
                BlobRef {
                    sha512: hash.clone(),
                    byte_len: bytes.len() as u64,
                    media_type,
                    tree_root: hash,
                    codec_id: crate::storage_codec::CODEC_ID_RAW.to_string(),
                    chunk_manifest: None,
                }
            },
            |(br, _, _)| br,
        );
    asset_node_from_blob_ref(None, relative, blob_ref)
}

/// Construct a lossless asset node. Small valid UTF-8 text is stored inline; binary or large
/// payloads produce a pointer-only [`BlobRef`] with empty `body` (never inline base64).
pub fn asset_node(relative: &str, bytes: &[u8]) -> SemanticNode {
    if !is_binary_or_large_asset(bytes) {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text_asset_node(None, relative, text.to_string());
        }
    }
    let registry = StorageCodecRegistry::default();
    binary_asset_node_with_registry(relative, bytes, &registry)
}

/// Return the legacy `SHA-384` hex digest ONLY for pre-#160 `\0ket-blob:sha384:` asset nodes.
pub fn legacy_binary_asset_digest(node: &SemanticNode) -> Option<&str> {
    if node.kind != NodeKind::Asset {
        return None;
    }
    let body = node.body.strip_prefix(LEGACY_BLOB_PREFIX)?;
    Some(body.split_once(':').map_or(body, |(hash, _)| hash))
}

/// Construct a legacy `\0ket-blob:sha384:` inline body string strictly for backward-compatibility
/// hydration of pre-#160 checkpoints and compatibility tests.
pub fn encode_legacy_binary_asset_body(bytes: &[u8]) -> String {
    format!(
        "{LEGACY_BLOB_PREFIX}{}:{}",
        hex::encode(Sha384::digest(bytes)),
        STANDARD.encode(bytes)
    )
}

/// Return the binary content digest of `node`: `BlobRef.sha512` for pointer-only assets,
/// or the legacy `SHA-384` digest for pre-#160 `\0ket-blob:sha384:` nodes.
pub fn binary_asset_digest(node: &SemanticNode) -> Option<&str> {
    if let Some(ref blob_ref) = node.blob_ref {
        return Some(blob_ref.sha512.as_str());
    }
    legacy_binary_asset_digest(node)
}

/// Read inline text or legacy `\0ket-blob:sha384:` asset bytes directly from `node`.
///
/// Pointer-only [`BlobRef`] assets do not carry raw bytes in memory and must be read via
/// [`asset_bytes_with_store`] or [`ChunkStore`].
pub fn asset_bytes(node: &SemanticNode) -> Result<Vec<u8>, String> {
    if node.kind != NodeKind::Asset {
        return Err(format!("{} is not an asset", node.id));
    }
    if let Some(ref blob_ref) = node.blob_ref {
        return Err(format!(
            "Binary asset '{}' is pointer-only (BlobRef {}); hydrate bytes via ChunkStore",
            node.file_path.as_deref().unwrap_or(&node.name),
            blob_ref.sha512
        ));
    }
    if let Some(hash) = legacy_binary_asset_digest(node) {
        let (_, content) = node.body.rsplit_once(':').ok_or("Missing asset payload")?;
        let bytes = STANDARD.decode(content).map_err(|e| e.to_string())?;
        if hex::encode(Sha384::digest(&bytes)) != hash {
            return Err(format!("Asset digest mismatch for {}", node.name));
        }
        return Ok(bytes);
    }
    if node.is_span_indexed() {
        Ok(node.body.as_bytes().to_vec())
    } else {
        Ok(node.body.replace("@@{", "@{").into_bytes())
    }
}

/// Read asset bytes for both inline text/legacy assets and pointer-only [`BlobRef`] assets
/// backed by `store`.
pub fn asset_bytes_with_store(
    node: &SemanticNode,
    store: Option<&ChunkStore>,
    registry: &StorageCodecRegistry,
) -> Result<Vec<u8>, String> {
    if node.kind != NodeKind::Asset {
        return Err(format!("{} is not an asset", node.id));
    }
    if let Some(ref blob_ref) = node.blob_ref {
        let chunk_store = store.ok_or_else(|| {
            format!(
                "Binary asset '{}' requires a ChunkStore to hydrate BlobRef {}",
                node.file_path.as_deref().unwrap_or(&node.name),
                blob_ref.sha512
            )
        })?;
        return chunk_store.reconstruct_blob_with_registry(blob_ref, registry);
    }
    asset_bytes(node)
}

/// Write `asset` to `out_dir`, streaming [`BlobRef`] payloads directly from `store` without
/// buffering multi-MB binaries in RAM.
pub fn write_asset_with_store(
    out_dir: &Path,
    asset: &SemanticNode,
    store: Option<&ChunkStore>,
    registry: &StorageCodecRegistry,
) -> Result<String, String> {
    let rel = asset.file_path.as_deref().unwrap_or(&asset.name);
    if let Some(ref blob_ref) = asset.blob_ref {
        let dest = crate::files::output_path(out_dir, rel)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::files::verify_canonical_parent_within_root(out_dir, &dest)?;
        let chunk_store = store.ok_or_else(|| {
            format!(
                "Cannot materialize pointer-only binary asset '{rel}' (BlobRef {}) without a ChunkStore",
                blob_ref.sha512
            )
        })?;
        chunk_store.write_blob_to_file(blob_ref, &dest, registry)?;
        return Ok(dest.to_string_lossy().into_owned());
    }
    let dest = crate::files::write_output_file(out_dir, rel, asset_bytes(asset)?)?;
    Ok(dest.to_string_lossy().into_owned())
}

pub(crate) fn write_asset_for_graph(
    out_dir: &Path,
    graph: &SemanticGraph,
    asset: &SemanticNode,
    allow_skip_unbacked_blob: bool,
) -> Result<Option<String>, String> {
    let registry = StorageCodecRegistry::default();
    if let Some(ref blob_ref) = asset.blob_ref {
        let store = graph.store_root().map(ChunkStore::open_readonly);
        if let Some(ref chunk_store) = store {
            if blob_ref
                .chunk_manifest
                .as_deref()
                .is_some_and(|mf| chunk_store.has_manifest_file(mf))
            {
                return write_asset_with_store(out_dir, asset, Some(chunk_store), &registry)
                    .map(Some);
            }
        }
        if allow_skip_unbacked_blob {
            return Ok(None);
        }
        return write_asset_with_store(out_dir, asset, store.as_ref(), &registry).map(Some);
    }
    write_asset_with_store(out_dir, asset, None, &registry).map(Some)
}
