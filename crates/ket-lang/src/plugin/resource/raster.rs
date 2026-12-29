//! Version one Morton-order RGBA leaves. Only the host produces and consumes this layout.
use super::{assign, Deserialize, NodeKind, ResourceIngestInput, SemanticNode, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Raster {
    format: String,
    width: u32,
    height: u32,
    residual: bool,
    rgb: bool,
}

fn visit(x: u32, y: u32, side: u32, w: u32, h: u32, out: &mut Vec<(u32, u32)>) {
    if x >= w || y >= h {
        return;
    }
    if side == 128 {
        out.push((x, y));
        return;
    }
    let half = side / 2;
    for (dx, dy) in [(0, 0), (half, 0), (0, half), (half, half)] {
        visit(x + dx, y + dy, half, w, h, out);
    }
}

impl Raster {
    pub(super) fn tags(&self) -> Vec<String> {
        vec![
            format!("format:{}", self.format),
            format!("width:{}", self.width),
            format!("height:{}", self.height),
        ]
    }

    fn coords(&self) -> Result<Vec<(u32, u32)>, String> {
        let (w, h) = (self.width, self.height);
        if !(1..=16384).contains(&w) || !(1..=16384).contains(&h) || w * h > 32 * 1024 * 1024 {
            return Err("Raster exceeds v1 bounds".into());
        }
        let mut out = vec![];
        visit(0, 0, w.max(h).max(128).next_power_of_two(), w, h, &mut out);
        if out.len() >= super::MAX_PARTS {
            return Err("Too many raster leaves".into());
        }
        Ok(out)
    }
    fn encode(&self, img: &image::RgbaImage) -> Result<Vec<u8>, String> {
        let mut buf = std::io::Cursor::new(vec![]);
        if self.rgb {
            if img.pixels().any(|p| p[3] != 255) {
                return Err("Non-opaque RGB tile".into());
            }
            image::DynamicImage::ImageRgba8(img.clone())
                .to_rgb8()
                .write_to(&mut buf, format(&self.format)?)
        } else {
            img.write_to(&mut buf, format(&self.format)?)
        }
        .map_err(|e| e.to_string())?;
        Ok(buf.into_inner())
    }
    pub(super) fn restore(
        &self,
        keys: &[String],
        mut read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        let coords = self.coords()?;
        if keys.len() != coords.len() + usize::from(self.residual) {
            return Err("Invalid tile count".into());
        }
        let mut img = image::RgbaImage::new(self.width, self.height);
        for ((x, y), key) in coords.into_iter().zip(keys) {
            if *key != format!("tile:{x}:{y}") {
                return Err("Invalid quadtree ordering".into());
            }
            let tile = read(key)?;
            let (w, h) = ((self.width - x).min(128), (self.height - y).min(128));
            if tile.len() != (w * h * 4) as usize {
                return Err("Invalid tile size".into());
            }
            let leaf = image::RgbaImage::from_raw(w, h, tile).ok_or("Invalid tile")?;
            image::imageops::replace(&mut img, &leaf, x.into(), y.into());
        }
        let bytes = self.encode(&img)?;
        if !self.residual {
            return Ok(bytes);
        }
        if keys.last().is_none_or(|k| k != "framing") {
            return Err("Missing raster framing".into());
        }
        let residual = read("framing")?;
        let len = u64::from_le_bytes(
            residual
                .get(..8)
                .ok_or("Truncated residual")?
                .try_into()
                .unwrap(),
        );
        if len > 128 << 20 {
            return Err("Oversized residual".into());
        }
        if residual.get(8..136) != Some(crate::sha512_hex(&bytes).as_bytes()) {
            return Err("Raster framing does not match pixels".into());
        }
        let original = crate::storage_codec::zstd_decompress_delta(&bytes, &residual[136..], len)?;
        if decode(&original, &self.format)? != img {
            return Err("Raster residual changed pixels".into());
        }
        Ok(original)
    }
}

fn format(name: &str) -> Result<image::ImageFormat, String> {
    match name {
        "png" => Ok(image::ImageFormat::Png),
        "webp" => Ok(image::ImageFormat::WebP),
        _ => Err("Unknown raster v1 format".into()),
    }
}

fn decode(data: &[u8], name: &str) -> Result<image::RgbaImage, String> {
    let kind = format(name)?;
    let reader = || image::ImageReader::with_format(std::io::Cursor::new(data), kind);
    let (width, height) = reader().into_dimensions().map_err(|e| e.to_string())?;
    Raster {
        format: name.into(),
        width,
        height,
        residual: false,
        rgb: false,
    }
    .coords()?;
    Ok(reader().decode().map_err(|e| e.to_string())?.to_rgba8())
}

pub(super) fn split(
    id: &str,
    input: &ResourceIngestInput<'_>,
    name: String,
) -> Result<(Raster, Vec<SemanticNode>), String> {
    let path = input.relative_path;
    let store = input.chunk_store.ok_or("Missing raster store")?;
    let mut nodes = vec![];
    let raster = encode(
        input.bytes,
        name,
        |key: String, data: &[u8], hash: Option<u64>| -> Result<(), String> {
            let blob = store.ingest_bytes(
                data,
                "application/octet-stream",
                None,
                None,
                input.codec_registry,
            )?;
            let mut node = crate::asset_node_from_blob_ref(None, path, blob);
            assign(&mut node, id, path, &key, NodeKind::ResourceEntry);
            if let Some(hash) = hash {
                node.contract
                    .behavior_tags
                    .push(format!("dhash:{hash:016x}"));
            }
            nodes.push(node);
            Ok(())
        },
    )?;
    let keys = nodes.iter().map(|n| n.name.clone()).collect::<Vec<_>>();
    let mut leaves = nodes.iter();
    let recovered = raster.restore(&keys, |_| {
        store.reconstruct_blob_with_registry(
            leaves
                .next()
                .ok_or("Missing leaf")?
                .blob_ref
                .as_ref()
                .ok_or("Missing blob")?,
            input.codec_registry,
        )
    })?;
    if recovered != input.bytes || crate::sha512_hex(&recovered) != crate::sha512_hex(input.bytes) {
        return Err("Raster recovery mismatch".into());
    }
    Ok((raster, nodes))
}

/// Render exactly one conflict leaf without decoding its siblings or original framing.
pub fn tile_preview(document: &SemanticNode, key: &str, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let layout = super::layout(document)?;
    let raster = layout.rgba_v1.ok_or("Not a raster")?;
    let index = layout
        .keys
        .iter()
        .position(|name| name == key)
        .ok_or("Unknown tile")?;
    let (x, y) = *raster.coords()?.get(index).ok_or("Invalid tile index")?;
    if key != format!("tile:{x}:{y}") {
        return Err("Bad tile coordinates".into());
    }
    let tile = image::RgbaImage::from_raw(
        (raster.width - x).min(128),
        (raster.height - y).min(128),
        bytes,
    )
    .ok_or("Invalid tile data")?;
    let mut buffer = std::io::Cursor::new(vec![]);
    tile.write_to(&mut buffer, image::ImageFormat::Png)
        .map_err(|e| e.to_string())?;
    Ok(buffer.into_inner())
}

fn encode(
    bytes: &[u8],
    name: String,
    mut push: impl FnMut(String, &[u8], Option<u64>) -> Result<(), String>,
) -> Result<Raster, String> {
    let img = decode(bytes, &name)?;
    let mut raster = Raster {
        format: name,
        width: img.width(),
        height: img.height(),
        residual: false,
        rgb: false,
    };
    let mut canonical = raster.encode(&img)?;
    if canonical != bytes && img.pixels().all(|p| p[3] == 255) {
        raster.rgb = true;
        let rgb = raster.encode(&img)?;
        if rgb == bytes {
            canonical = rgb;
        } else {
            raster.rgb = false;
        }
    }
    for (x, y) in raster.coords()? {
        let leaf = image::imageops::crop_imm(
            &img,
            x,
            y,
            (img.width() - x).min(128),
            (img.height() - y).min(128),
        )
        .to_image();
        let mut hash = 0u64;
        for row in 0..8 {
            let luminance = |col: u32| {
                let pixel =
                    leaf.get_pixel(col * (leaf.width() - 1) / 8, row * (leaf.height() - 1) / 7);
                u32::from(pixel[0]) * 299 + u32::from(pixel[1]) * 587 + u32::from(pixel[2]) * 114
            };
            for col in 0..8 {
                hash = (hash << 1) | u64::from(luminance(col) > luminance(col + 1));
            }
        }
        push(format!("tile:{x}:{y}"), leaf.as_raw(), Some(hash))?;
    }
    if canonical != bytes {
        if bytes.len() > 128 << 20 {
            return Err("Oversized raster".into());
        }
        raster.residual = true;
        let mut residual = (bytes.len() as u64).to_le_bytes().to_vec();
        residual.extend(crate::sha512_hex(&canonical).as_bytes());
        residual.extend(crate::storage_codec::zstd_compress_delta(
            &canonical, bytes, 3,
        )?);
        push("framing".into(), &residual, None)?;
    }

    Ok(raster)
}

pub(crate) const ID: &str = "ket.rgba.v1";

pub(super) fn decompose(bytes: &[u8], name: String) -> Result<crate::DecomposedBlob, String> {
    let mut chunks = vec![];
    let mut leaves = vec![];
    let raster = encode(bytes, name, |_, data, _| {
        let hash = crate::sha512_hex(data);
        leaves.push(crate::ChunkLeaf {
            sha512: hash.clone(),
            byte_len: data.len() as u64,
        });
        chunks.push((hash, data.to_vec()));
        Ok(())
    })?;
    Ok(crate::DecomposedBlob {
        codec_id: ID.into(),
        tree: crate::build_chunk_tree(leaves.clone()),
        recipe: crate::StorageRecipe::Custom {
            codec_id: ID.into(),
            chunks: leaves,
            metadata: serde_json::to_value(raster).map_err(|e| e.to_string())?,
        },
        chunks,
    })
}

pub(crate) fn reconstruct(
    recipe: &crate::StorageRecipe,
    resolver: &dyn crate::ChunkResolver,
) -> Result<Vec<u8>, String> {
    let crate::StorageRecipe::Custom {
        codec_id,
        chunks,
        metadata,
    } = recipe
    else {
        return Err("Expected RGBA recipe".into());
    };
    if codec_id != ID {
        return Err("Invalid raster version".into());
    }
    let raster: Raster = serde_json::from_value(metadata.clone()).map_err(|e| e.to_string())?;
    let mut keys = raster
        .coords()?
        .into_iter()
        .map(|(x, y)| format!("tile:{x}:{y}"))
        .collect::<Vec<_>>();
    if raster.residual {
        keys.push("framing".into());
    }
    if keys.len() != chunks.len() {
        return Err("Invalid leaf count".into());
    }
    let mut leaves = chunks.iter();
    raster.restore(&keys, |key| {
        let leaf = leaves.next().ok_or("Missing raster leaf")?;
        if leaf.byte_len > if key == "framing" { 129 << 20 } else { 65536 } {
            return Err("Oversized raster leaf".into());
        }
        let bytes = resolver.get_chunk(&leaf.sha512)?;
        if bytes.len() as u64 != leaf.byte_len || crate::sha512_hex(&bytes) != leaf.sha512 {
            return Err("Corrupt raster leaf".into());
        }
        Ok(bytes)
    })
}
