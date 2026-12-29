//! Portable ordered spans with a pinned raw DEFLATE encoder and optional exact residuals.
use crate::storage_codec::{
    build_chunk_tree, sha512_hex, zstd_compress_delta, zstd_decompress_delta, ChunkLeaf,
    ChunkResolver, DecomposedBlob, StorageRecipe,
};
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec_with_limit};
use serde::{Deserialize, Serialize};

pub(crate) const ID: &str = "ket.deflate-spans/v1";
const LIMIT: usize = 1 << 20;
const EXPANDED: usize = 8 * LIMIT;

#[derive(Serialize, Deserialize)]
enum Span {
    Copy,
    Deflate { length: usize, patch: bool },
}

pub(super) fn encode(
    bytes: &[u8],
    ends: &[usize],
    deflated: &[usize],
) -> Result<DecomposedBlob, String> {
    if bytes.len() > LIMIT {
        return Err("Oversized recipe".into());
    }
    let mut start = 0;
    let mut chunks = Vec::new();
    let push = |chunks: &mut Vec<_>, b: Vec<u8>| chunks.push((sha512_hex(&b), b));
    let mut spans = Vec::new();
    let mut selected = deflated.iter().peekable();
    let mut budget = EXPANDED;
    for &end in ends {
        let data = bytes
            .get(start..end)
            .filter(|s| !s.is_empty())
            .ok_or("Bad span")?;
        start = end;
        if selected.next_if_eq(&&end).is_none() {
            push(&mut chunks, data.to_vec());
            spans.push(Span::Copy);
            continue;
        }
        let raw = decompress_to_vec_with_limit(data, budget.min(LIMIT).min(data.len() * 100))
            .map_err(|_| "Invalid DEFLATE span")?;
        budget -= raw.len();
        let canonical = compress_to_vec(&raw, 6);
        if raw.is_empty() {
            return Err("Empty DEFLATE span".into());
        }
        let patch = canonical != data;
        push(&mut chunks, raw);
        if patch {
            let delta = zstd_compress_delta(&canonical, data, 3)?;
            if delta.len() >= data.len() {
                chunks.pop();
                chunks.push((sha512_hex(data), data.to_vec()));
                spans.push(Span::Copy);
                continue;
            }
            push(&mut chunks, delta);
        }
        spans.push(Span::Deflate {
            length: data.len(),
            patch,
        });
    }
    if start != bytes.len() || selected.next().is_some() {
        return Err("Incomplete span recipe".into());
    }
    let leaves: Vec<_> = chunks
        .iter()
        .map(|(hash, data)| ChunkLeaf {
            sha512: hash.clone(),
            byte_len: data.len() as u64,
        })
        .collect();
    Ok(DecomposedBlob {
        codec_id: ID.into(),
        tree: build_chunk_tree(leaves.clone()),
        recipe: StorageRecipe::Custom {
            codec_id: ID.into(),
            chunks: leaves,
            metadata: serde_json::to_value(spans).map_err(|e| e.to_string())?,
        },
        chunks,
    })
}

pub(crate) fn decode(
    chunks: &[ChunkLeaf],
    metadata: &serde_json::Value,
    resolver: &dyn ChunkResolver,
) -> Result<Vec<u8>, String> {
    let spans = metadata
        .as_array()
        .filter(|a| a.len() <= super::MAX_PARTS)
        .ok_or("Bad spans")?;
    let mut chunks = chunks.iter();
    let mut budget = EXPANDED + LIMIT;
    let mut next = || -> Result<Vec<u8>, String> {
        let c = chunks.next().ok_or("Missing span")?;
        if c.byte_len == 0 || c.byte_len > LIMIT.min(budget) as u64 {
            return Err("Invalid span length".into());
        }
        let data = resolver.get_chunk(&c.sha512)?;
        if data.len() as u64 != c.byte_len || sha512_hex(&data) != c.sha512 {
            return Err("Corrupt span".into());
        }
        budget -= data.len();
        Ok(data)
    };
    let mut out = Vec::new();
    for span in spans {
        let data = next()?;
        let bytes = match serde_json::from_value(span.clone()).map_err(|e| e.to_string())? {
            Span::Copy => data,
            Span::Deflate { length, patch } => {
                if length == 0 || length > LIMIT - out.len() {
                    return Err("Invalid DEFLATE length".into());
                }
                let compressed = compress_to_vec(&data, 6);
                if patch {
                    zstd_decompress_delta(&compressed, &next()?, length as u64)?
                } else if compressed.len() == length {
                    compressed
                } else {
                    return Err("DEFLATE length mismatch".into());
                }
            }
        };
        if bytes.len() > LIMIT - out.len() {
            return Err("Oversized output".into());
        }
        out.extend(bytes);
    }
    if chunks.next().is_some() {
        return Err("Unused spans".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChunkStore, StorageCodecRegistry};

    #[test]
    fn residual_restores_noncanonical_padding_without_encoder_plugin() {
        let raw: Vec<u8> = (0..256)
            .flat_map(|i: u32| sha512_hex(&i.to_le_bytes()).into_bytes())
            .collect();
        let mut data = compress_to_vec(&raw, 6);
        let last = data.len() - 1;
        let mut bit = 128;
        while bit != 0 {
            data[last] ^= bit;
            if decompress_to_vec_with_limit(&data, LIMIT).ok().as_ref() == Some(&raw) {
                break;
            }
            data[last] ^= bit;
            bit >>= 1;
        }
        assert_ne!(bit, 0);
        let encoded = encode(&data, &[data.len()], &[data.len()]).unwrap();
        assert_eq!(encoded.chunks.len(), 2);
        assert_eq!(encoded.chunks[0].1, raw);
        assert!(encoded.chunks[1].1.len() < data.len() / 10);
        let dir = tempfile::tempdir().unwrap();
        let store = ChunkStore::open(dir.path()).unwrap();
        for (hash, bytes) in &encoded.chunks {
            store.put_chunk(hash, bytes).unwrap();
        }
        let registry = StorageCodecRegistry::default();
        let restore = |recipe: &StorageRecipe| registry.reconstruct_recipe(ID, recipe, &store);
        assert_eq!(restore(&encoded.recipe).unwrap(), data);
        let mut broken = encoded.recipe;
        let StorageRecipe::Custom {
            ref mut metadata, ..
        } = broken
        else {
            panic!()
        };
        metadata[0]["Deflate"]["length"] = serde_json::json!(LIMIT + 1);
        assert!(restore(&broken).is_err());
        assert!(encode(&data, &[data.len()], [1].as_slice()).is_err());
    }
}
