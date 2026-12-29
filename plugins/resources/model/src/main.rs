include!("../../binary.rs");
mod onnx;
const EXTENSIONS: &[&str] = &[".onnx", ".safetensors", ".npy", ".gguf"];
fn parse(input: &Input, path: &str, diff: bool) -> Parse<File> {
    match path.rsplit('.').next() {
        Some("onnx") => onnx::parse(input),
        Some("npy") => npy(input),
        Some("gguf") => gguf(input),
        _ => safe(input, diff),
    }
}
fn safe(input: &Input, diff: bool) -> Parse<File> {
    let n = u64::from_le_bytes(input.read(0, 8)?.try_into().unwrap()) as usize;
    let header: Value =
        serde_json::from_slice(&input.read(8, n)?).map_err(|_| "safetensors header")?;
    let mut file = File::default();
    let mut spans = vec![];
    let start = 8 + n;
    for (name, t) in header.as_object().ok_or("manifest")? {
        if name == "__metadata__" {
            continue;
        }
        let dtype = t["dtype"].as_str().ok_or("dtype")?;
        let width = match dtype {
            "F64" | "I64" | "U64" => 8,
            "F32" | "I32" | "U32" => 4,
            "BF16" | "F16" | "I16" | "U16" => 2,
            "BOOL" | "I8" | "U8" | "F8_E4M3" | "F8_E5M2" => 1,
            _ => return Err("unsupported dtype".into()),
        };
        let bytes = t["shape"]
            .as_array()
            .ok_or("shape")?
            .iter()
            .try_fold(width as usize, |len, d| {
                len.checked_mul(d.as_u64()? as usize)
            })
            .ok_or("shape overflow")?;
        let offset = |i: usize| {
            t["data_offsets"][i]
                .as_u64()
                .and_then(|v| start.checked_add(v as usize))
                .ok_or("offset")
        };
        let (a, b) = (offset(0)?, offset(1)?);
        if b.checked_sub(a) != Some(bytes) || b > input.size {
            return Err("tensor length".into());
        }
        file.field(name.clone(), format!("{dtype} {}", t["shape"]))?;
        if bytes > 0 {
            spans.push((a, b, name, width));
        }
    }
    spans.sort_unstable();
    file.parts.push(json!({"key":"@header","end":start}));
    let mut pos = start;
    let small = diff && input.size <= 65536;
    let payload = if small {
        input.read(start, input.size - start)?
    } else {
        vec![]
    };
    for (a, b, name, width) in spans {
        if pos != a {
            return Err("tensor ranges".into());
        }
        file.parts
            .push(json!({"key":format!("@tensor:{name}"),"end":b,"width":width}));
        if small {
            let data = &payload[a - start..b - start];
            let values = match file.schema[name].split_whitespace().next() {
                Some("F32") => data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|d| f64::from(f32::from_le_bytes(*d)))
                    .collect(),
                Some("BF16") => data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|d| f64::from(f32::from_le_bytes([0, 0, d[0], d[1]])))
                    .collect(),
                Some("F16") => data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|d| half(u16::from_le_bytes([d[0], d[1]])))
                    .collect(),
                _ => vec![],
            };
            file.samples.insert(name.clone(), values);
        }
        pos = b;
    }
    if pos != input.size {
        return Err("unclaimed payload".into());
    }
    Ok(file)
}
fn npy(input: &Input) -> Parse<File> {
    let h = input.read(0, 10)?;
    if &h[..6] != b"\x93NUMPY" {
        return Err("numpy magic".into());
    }
    let (start, n) = match h[6] {
        1 => (10, u16::from_le_bytes(h[8..].try_into().unwrap()) as usize),
        2 | 3 => (
            12,
            u32::from_le_bytes(input.read(8, 4)?.try_into().unwrap()) as usize,
        ),
        _ => return Err("numpy version".into()),
    };
    let header = String::from_utf8(input.read(start, n)?).map_err(|_| "numpy header")?;
    let ty = header
        .split_once("'descr'")
        .and_then(|(_, s)| s.split('\'').nth(1))
        .ok_or("dtype")?;
    let width = ty
        .get(2..)
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|w| matches!(w, 1 | 2 | 4 | 8))
        .ok_or("item size")?;
    let mut f = File::default();
    f.field("array".into(), header.trim().into())?;
    f.parts.push(json!({"key":"@header","end":start+n}));
    if start + n < input.size {
        f.parts
            .push(json!({"key":"@array","end":input.size,"width":width}));
    }
    Ok(f)
}
fn gguf(input: &Input) -> Parse<File> {
    let mut data = Vec::new();
    for pos in (0..input.size.min(524_288)).step_by(65536) {
        data.extend(input.read(pos, 65536.min(input.size - pos))?);
        if let Some(f) = gguf_header(&data, input.size) {
            return Ok(f);
        }
    }
    Err("unsupported GGUF header".into())
}
fn number(b: &mut &[u8], n: usize) -> Option<usize> {
    let (a, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(a.iter().rev().fold(0, |v, x| (v << 8) | usize::from(*x)))
}
fn string(b: &mut &[u8]) -> Option<String> {
    let len = number(b, 8)?;
    let (a, rest) = b.split_at_checked(len)?;
    *b = rest;
    std::str::from_utf8(a).ok().map(str::to_owned)
}
fn skip(b: &mut &[u8], ty: usize, depth: u8) -> Option<usize> {
    match ty {
        0 | 1 | 7 => number(b, 1),
        2 | 3 => number(b, 2),
        4..=6 => number(b, 4),
        10..=12 => number(b, 8),
        8 => string(b).map(|_| 0),
        9 if depth < 4 => {
            let item = number(b, 4)?;
            for _ in 0..number(b, 8)? {
                skip(b, item, depth + 1)?;
            }
            Some(0)
        }
        _ => None,
    }
}
fn gguf_header(data: &[u8], size: usize) -> Option<File> {
    let mut b = data.strip_prefix(b"GGUF")?;
    if !matches!(number(&mut b, 4)?, 2 | 3) {
        return None;
    }
    let count = number(&mut b, 8)?;
    let mut align = 32;
    for _ in 0..number(&mut b, 8)? {
        let k = string(&mut b)?;
        let t = number(&mut b, 4)?;
        let v = skip(&mut b, t, 0)?;
        if k == "general.alignment" {
            align = v;
        }
    }
    if !align.is_power_of_two() || align > 65536 {
        return None;
    }
    let mut file = File::default();
    let mut spans = vec![];
    for _ in 0..count {
        let name = string(&mut b)?;
        let mut dims = vec![];
        for _ in 0..number(&mut b, 4)? {
            dims.push(number(&mut b, 8)?);
        }
        let ty = number(&mut b, 4)?;
        file.field(name.clone(), format!("GGML {ty} {dims:?}"))
            .ok()?;
        spans.push((
            number(&mut b, 8)?,
            name,
            match ty {
                0 => 4,
                1 | 30 => 2,
                _ => 1,
            },
        ));
    }
    let start = (data.len() - b.len()).next_multiple_of(align);
    spans.sort_unstable();
    file.parts.push(json!({"key":"@header","end":start}));
    for (i, (_, name, width)) in spans.iter().enumerate() {
        let end = if let Some(next) = spans.get(i + 1) {
            start.checked_add(next.0)?
        } else {
            size
        };
        file.parts
            .push(json!({"key":format!("@tensor:{name}"),"end":end,"width":width}));
    }
    Some(file)
}

fn half(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let frac = f64::from(bits & 1023) / 1024.0;
    match (bits >> 10) & 31 {
        0 => sign * frac * 2_f64.powi(-14),
        31 => f64::NAN,
        e => sign * (1.0 + frac) * 2_f64.powi(i32::from(e) - 15),
    }
}
