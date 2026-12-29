use super::codec::ordered;
use crate::storage_codec::{
    ChunkResolver, DecomposedBlob, StorageCodec, StorageRecipe, ZstdCausalDeltaCodec,
    FASTCDC_MAX_SIZE,
};
use ket_core::BlobRef;

#[derive(Debug)]
pub(super) struct Hints {
    pub stride: usize,
    pub width: usize,
}
impl StorageCodec for Hints {
    fn codec_id(&self) -> &'static str {
        "ket.partition.v1"
    }
    fn matches(&self, _: &str, _: Option<&str>) -> bool {
        true
    }
    fn decompose(
        &self,
        bytes: &[u8],
        _: &str,
        parent: Option<&BlobRef>,
        resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        if self.width != 0
            && self.width <= 8
            && self.width.is_power_of_two()
            && bytes.len().is_multiple_of(self.width)
        {
            if let (Some(p), Some(r)) = (parent, resolver) {
                if p.byte_len == bytes.len() as u64 {
                    if let Ok(d) = ZstdCausalDeltaCodec::default().shuffled(bytes, p, r, self.width)
                    {
                        if d.chunks[0].1.len() < bytes.len() {
                            return Ok(d);
                        }
                    }
                }
            }
        }
        let stride = if self.stride == 0 {
            FASTCDC_MAX_SIZE
        } else {
            self.stride
        };
        if !(512..=FASTCDC_MAX_SIZE).contains(&stride) || bytes.len().div_ceil(stride) > 1_048_576 {
            return Err("invalid stride".into());
        }
        ordered(
            bytes,
            (stride..bytes.len()).step_by(stride).chain([bytes.len()]),
        )
    }
    fn reconstruct(&self, _: &StorageRecipe, _: &dyn ChunkResolver) -> Result<Vec<u8>, String> {
        Err("use standard decoder".into())
    }
}

pub(super) fn stream(
    reader: &mut impl std::io::Read,
    store: &crate::ChunkStore,
    media: &str,
    len: usize,
    stride: usize,
) -> Result<BlobRef, String> {
    use sha2::{Digest, Sha512};
    let stride = if stride == 0 {
        FASTCDC_MAX_SIZE
    } else {
        stride
    };
    if !(512..=FASTCDC_MAX_SIZE).contains(&stride) || len.div_ceil(stride) > 1_048_576 {
        return Err("Invalid partition geometry".into());
    }
    let mut bytes = vec![0; stride.min(len)];
    let mut hash = Sha512::new();
    let mut verified = Sha512::new();
    let mut leaves = vec![];
    for offset in (0..len).step_by(stride) {
        let slice = &mut bytes[..stride.min(len - offset)];
        reader.read_exact(slice).map_err(|e| e.to_string())?;
        hash.update(&*slice);
        let sha512 = crate::sha512_hex(slice);
        store.put_chunk(&sha512, slice)?;
        verified.update(store.get_chunk_verified(&sha512)?);
        leaves.push(crate::ChunkLeaf {
            sha512,
            byte_len: slice.len() as u64,
        });
    }
    let digest = hash.finalize();
    if digest != verified.finalize() {
        return Err("Partition reconstruction mismatch".into());
    }
    let manifest = crate::ChunkManifest {
        version: crate::CHUNK_MANIFEST_VERSION,
        sha512: hex::encode(digest),
        byte_len: len as u64,
        media_type: media.into(),
        codec_id: crate::CODEC_ID_FASTCDC.into(),
        tree: crate::build_chunk_tree(leaves.clone()),
        recipe: StorageRecipe::FastCdc {
            min_size: 1,
            avg_size: len / leaves.len(),
            max_size: FASTCDC_MAX_SIZE,
            chunks: leaves,
        },
    };
    manifest.validate_structure()?;
    Ok(manifest.to_blob_ref(store.put_manifest(&manifest)?.0))
}
