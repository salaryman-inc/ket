include!("../../partition.rs");
use sha2::{Digest, Sha512};
mod streams;

const EXTENSIONS: &[&str] = &[
    ".png", ".webp", ".jpg", ".jpeg", ".wav", ".flac", ".mp4", ".woff2", ".mkv", ".tga", ".exr",
];
const OPERATIONS: &[&str] = &["ingest", "bind", "inspect", "verify", "decompose"];
const FIXTURE: &str = "";
fn sparse_read(method: &str, p: &Value, data: &[u8], size: usize) -> Result<Option<Value>, String> {
    if method != "resource/decompose" || size <= 1 << 20 || data.get(4..8) != Some(b"ftyp") {
        return Ok(None);
    }
    let mut offset = 0;
    let mut consumed = 0;
    let mut end = 0;
    for range in p["ranges"].as_array().ok_or("No ranges")? {
        let n = range["read"]["length"].as_u64().ok_or("No read length")? as usize;
        let start = range["read"]["offset"].as_u64().ok_or("No read offset")? as usize;
        if start != end {
            offset = start;
        }
        end = start + n;
        consumed += n;
        while offset + 8 <= end {
            let pos = consumed - (end - offset);
            let length = streams::be(data, pos).ok_or("Invalid MP4 length")? as usize;
            if length < 8 || offset + length > size {
                return Err("Invalid MP4 box".into());
            }
            if data.get(pos + 4..pos + 8) == Some(b"moov") {
                if offset + length > end {
                    break;
                }
                let ends = streams::index_cuts(&data[pos..pos + length], size)
                    .ok_or("Invalid sync table")?;
                return Ok(Some(
                    json!({"version":1,"length":size,"sha512":p["sha512"],"ends":ends}),
                ));
            }
            offset += length;
        }
    }
    let next = end.max(offset);
    if next >= size {
        return Err("Missing movie index".into());
    }
    Ok(Some(
        json!({"read":{"input":0,"offset":next,"length":65536.min(size-next)}}),
    ))
}

fn png_srgb(data: &[u8]) -> bool {
    let mut i = 8;
    while let Some(length) = streams::be(data, i) {
        let Some(kind) = data.get(i + 4..i + 8) else {
            return false;
        };
        if kind == b"IDAT" {
            return false;
        }
        if kind == b"sRGB" {
            return length == 1 && data.get(i + 8).is_some_and(|intent| *intent < 4);
        }
        i += length as usize + 12;
    }
    false
}

fn read_limit(method: &str, size: usize) -> usize {
    if method == "resource/decompose" {
        size.min(1 << 20)
    } else {
        size.min(65536)
    }
}

fn dimensions(b: &[u8], ext: &str) -> Option<(u32, u32, bool)> {
    let le = |i: usize| {
        Some(u32::from(u16::from_le_bytes(
            b.get(i..i + 2)?.try_into().ok()?,
        )))
    };
    let be = |i: usize| {
        Some(u32::from(u16::from_be_bytes(
            b.get(i..i + 2)?.try_into().ok()?,
        )))
    };
    match ext {
        "png" if b.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") => Some((
            streams::be(b, 16)?,
            streams::be(b, 20)?,
            matches!(b.get(25)?, 4 | 6),
        )),
        "webp" if b.starts_with(b"RIFF") && b.get(8..12)? == b"WEBP" => match b.get(12..16)? {
            b"VP8L" if b.get(20) == Some(&47) => {
                let v = streams::le(b, 21)?;
                Some(((v & 16383) + 1, ((v >> 14) & 16383) + 1, v & (1 << 28) != 0))
            }
            b"VP8X" => Some((
                (streams::le(b, 24)? & 0x00ff_ffff) + 1,
                (streams::le(b, 26)? >> 8) + 1,
                b[20] & 16 != 0,
            )),
            b"VP8 " => Some((le(26)? & 16383, le(28)? & 16383, false)),
            _ => None,
        },
        "jpg" | "jpeg" if b.starts_with(&[255, 216]) => {
            let mut i = 2;
            while *b.get(i)? == 255 {
                if matches!(b.get(i + 1)?, 192..=195) {
                    return Some((be(i + 7)?, be(i + 5)?, false));
                }
                i += 2 + be(i + 2)? as usize;
            }
            None
        }
        "tga" if matches!(b.get(2)?, 2 | 3 | 10 | 11) => {
            Some((le(12)?, le(14)?, *b.get(16)? == 32))
        }
        "exr" if b.starts_with(&[118, 47, 49, 1]) => {
            let i = b.windows(16).position(|w| w == b"dataWindow\0box2i")? + 21;
            Some((
                streams::le(b, i + 8)?
                    .wrapping_sub(streams::le(b, i)?)
                    .checked_add(1)?,
                streams::le(b, i + 12)?
                    .wrapping_sub(streams::le(b, i + 4)?)
                    .checked_add(1)?,
                b.windows(3).any(|w| w == b"\0A\0"),
            ))
        }
        _ => None,
    }
}

fn inspect(b: &[u8], ext: &str, size: usize) -> Option<Value> {
    let mut m = json!({"format":ext,"byte_len":size});
    match ext {
        "wav" => {
            let (start, len, frame, rate, channels) = streams::wav(b, size)?;
            m["sample_rate"] = json!(rate);
            m["channels"] = json!(channels);
            m["duration_ms"] = json!(len as u64 * 1000 / frame as u64 / u64::from(rate));
            m["data_offset"] = json!(start);
        }
        "flac" if b.starts_with(b"fLaC\0\0\0\x22") => {
            let v = u64::from_be_bytes(b.get(18..26)?.try_into().ok()?);
            let rate = v >> 44;
            m["sample_rate"] = json!(rate);
            m["channels"] = json!(((v >> 41) & 7) + 1);
            m["duration_ms"] = json!(((v & 0xf_ffff_ffff) * 1000).checked_div(rate)?);
        }
        "mp4" if b.get(4..8)? == b"ftyp" && (8..=size).contains(&(streams::be(b, 0)? as usize)) => {
        }
        "mkv" if b.starts_with(&[26, 69, 223, 163]) => (),
        "woff2"
            if b.starts_with(b"wOF2") && b.len() >= 48 && streams::be(b, 8)? as usize == size => {}
        _ => {
            let (w, h, alpha) = dimensions(b, ext)?;
            if w == 0 || h == 0 {
                return None;
            }
            m["width"] = json!(w);
            m["height"] = json!(h);
            m["has_alpha"] = json!(alpha);
            m["color_space"] = json!(if ext == "png" && png_srgb(b) {
                "sRGB"
            } else {
                "unknown"
            });
        }
    }
    Some(m)
}

fn respond(method: &str, p: &Value, b: &[u8], size: usize) -> Result<Value, String> {
    if method == "resource/decompose" {
        let digest = if size == b.len() {
            json!(hex::encode(Sha512::digest(b)))
        } else {
            p["sha512"].clone()
        };
        for name in ["png", "webp"] {
            if dimensions(b, name).is_some() {
                return Ok(
                    json!({"version":1,"length":size,"sha512":digest,"ends":[],"raster":name}),
                );
            }
        }
        let ends = streams::cuts(b, size).ok_or("No usable codec boundaries")?;
        return Ok(json!({"version":1,"length":size,"sha512":digest,"ends":ends}));
    }
    let ext = p["path"]
        .as_str()
        .and_then(|s| s.rsplit('.').next())
        .ok_or("Missing format")?;
    let m = inspect(b, ext, size).ok_or("Invalid media header")?;
    Ok(match method {
        "resource/inspect" => m,
        "resource/verify" => json!({"passed":true}),
        _ if ext == "png" || ext == "webp" => {
            json!({"parts":[],"raster":ext,"metadata":{"has_alpha":m["has_alpha"],"color_space":m["color_space"]}})
        }
        _ => json!({"parts":[{"key":"stream","end":size,"blob":true}],"metadata":m}),
    })
}
