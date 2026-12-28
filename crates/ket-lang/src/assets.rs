use base64::{engine::general_purpose::STANDARD, Engine};
use ket_core::{Contract, NodeKind, SemanticNode};
use sha2::{Digest, Sha384};
use std::path::Path;

const BLOB: &str = "\0ket-blob:sha384:";

/// Validate `relative` and construct a lossless asset node with stable path ID.
pub fn try_asset_node(relative: &str, bytes: &[u8]) -> Result<SemanticNode, String> {
    ket_core::validate_relative_path(relative)
        .map_err(|e| format!("Unsafe asset path {relative}: {e}"))?;
    Ok(asset_node(relative, bytes))
}

/// Keep stable path IDs and store lossless text without escaping. Binary and large payloads
/// travel inline in patches, but checkpoints store only the content address.
pub fn asset_node(relative: &str, bytes: &[u8]) -> SemanticNode {
    let body = match std::str::from_utf8(bytes) {
        Ok(text) if bytes.len() < 1024 * 1024 && !bytes.contains(&0) => text.to_string(),
        _ => format!(
            "{BLOB}{}:{}",
            hex::encode(Sha384::digest(bytes)),
            STANDARD.encode(bytes)
        ),
    };
    SemanticNode {
        id: format!("asset_{}", &hex::encode(Sha384::digest(relative))[..10]),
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
        body,
        edges: vec![],
        external_imports: vec![],
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        secret_metadata: None,
        confidentiality: None,
    }
}

pub fn binary_asset_digest(node: &SemanticNode) -> Option<&str> {
    if node.kind != NodeKind::Asset {
        return None;
    }
    let body = node.body.strip_prefix(BLOB)?;
    Some(body.split_once(':').map_or(body, |(hash, _)| hash))
}

pub fn asset_bytes(node: &SemanticNode) -> Result<Vec<u8>, String> {
    if node.kind != NodeKind::Asset {
        return Err(format!("{} is not an asset", node.id));
    }
    if let Some(hash) = binary_asset_digest(node) {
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

pub(crate) fn write_asset(out_dir: &Path, asset: &SemanticNode) -> Result<String, String> {
    let rel = asset.file_path.as_deref().unwrap_or(&asset.name);
    let dest = crate::files::write_output_file(out_dir, rel, asset_bytes(asset)?)?;
    Ok(dest.to_string_lossy().into_owned())
}
