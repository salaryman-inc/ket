//! Normalize format-aware cuts to the built-in ordered chunk decoder.
use super::{Handler, MAX_PARTS};
use crate::storage_codec::{
    build_chunk_tree, sha512_hex, ChunkLeaf, ChunkResolver, DecomposedBlob, FastCdcCodec,
    StorageCodec, StorageRecipe, CODEC_ID_FASTCDC, FASTCDC_MAX_SIZE,
};
use ket_core::BlobRef;
use serde::Deserialize;

#[derive(Debug)]
pub(super) struct Encoder(pub Handler);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    version: u32,
    ends: Vec<usize>,
    raster: Option<String>,
    #[serde(default)]
    deflated: Vec<usize>,
    sha512: String,
    length: usize,
}

impl StorageCodec for Encoder {
    fn codec_id(&self) -> &str {
        self.0.id.as_str()
    }
    fn requires_blob(&self) -> bool {
        !self.0.supports("ingest")
    }
    fn matches(&self, _: &str, path: Option<&str>) -> bool {
        path.is_some_and(|p| {
            self.0
                .worker
                .pin()
                .extensions
                .iter()
                .any(|e| p.to_ascii_lowercase().ends_with(e))
        })
    }
    fn decompose(
        &self,
        bytes: &[u8],
        _: &str,
        _: Option<&BlobRef>,
        _: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        let recipe: Recipe = serde_json::from_value(self.0.call("decompose", "", &[bytes])?)
            .map_err(|e| e.to_string())?;
        if recipe.version != 1
            || recipe.length != bytes.len()
            || recipe.sha512 != sha512_hex(bytes)
            || recipe.ends.len() > MAX_PARTS
        {
            return Err("Invalid recipe version, length or SHA-512".into());
        }
        if let Some(format) = recipe.raster {
            if !recipe.ends.is_empty() || !recipe.deflated.is_empty() {
                return Err("Ambiguous raster recipe".into());
            }
            return super::raster::decompose(bytes, format);
        }
        if !recipe.deflated.is_empty() {
            return super::deflate::encode(bytes, &recipe.ends, &recipe.deflated);
        }
        ordered(bytes, recipe.ends)
    }
    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        if matches!(recipe,StorageRecipe::Custom{codec_id,..} if codec_id==super::raster::ID) {
            return super::raster::reconstruct(recipe, resolver);
        }
        if let StorageRecipe::Custom {
            codec_id,
            chunks,
            metadata,
        } = recipe
        {
            if codec_id == super::deflate::ID {
                return super::deflate::decode(chunks, metadata, resolver);
            }
        }
        FastCdcCodec::default().reconstruct(recipe, resolver)
    }
}

pub(super) fn ordered(
    bytes: &[u8],
    ends: impl IntoIterator<Item = usize>,
) -> Result<DecomposedBlob, String> {
    let mut leaves = vec![];
    let mut chunks = vec![];
    let mut start = 0;
    for end in ends {
        let slice = bytes
            .get(start..end)
            .filter(|b| !b.is_empty() && b.len() <= FASTCDC_MAX_SIZE)
            .ok_or("Invalid recipe range")?;
        let hash = sha512_hex(slice);
        leaves.push(ChunkLeaf {
            sha512: hash.clone(),
            byte_len: slice.len() as u64,
        });
        chunks.push((hash, slice.to_vec()));
        start = end;
    }
    if start != bytes.len() {
        return Err("Incomplete recipe".into());
    }
    Ok(DecomposedBlob {
        codec_id: CODEC_ID_FASTCDC.into(),
        tree: build_chunk_tree(leaves.clone()),
        recipe: StorageRecipe::FastCdc {
            chunks: leaves,
            min_size: 1,
            avg_size: bytes.len() / chunks.len().max(1),
            max_size: FASTCDC_MAX_SIZE,
        },
        chunks,
    })
}
