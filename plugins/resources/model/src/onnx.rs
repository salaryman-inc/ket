use super::{json, File, Input, Parse};
use std::ops::Range;
struct Field {
    tag: usize,
    value: usize,
    span: Range<usize>,
}
fn var(input: &Input, pos: &mut usize, end: usize) -> Parse<usize> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        if *pos >= end {
            return Err("truncated protobuf".into());
        }
        let byte = if let Some((s, b)) = input
            .ranges
            .iter()
            .find(|(s, b)| *pos >= *s && *pos - *s < b.len())
        {
            b[*pos - s]
        } else {
            input.read(*pos, (input.size - *pos).min(4096))?[0]
        };
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err("protobuf overflow".into());
        }
        n |= usize::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(n);
        }
    }
    Err("varint".into())
}
fn fields(input: &Input, span: Range<usize>) -> Parse<Vec<Field>> {
    let mut pos = span.start;
    let mut out = vec![];
    while pos < span.end {
        let k = var(input, &mut pos, span.end)?;
        let mut value = 0;
        let len = match k & 7 {
            0 => {
                value = var(input, &mut pos, span.end)?;
                0
            }
            1 => 8,
            2 => var(input, &mut pos, span.end)?,
            5 => 4,
            _ => return Err("wire type".into()),
        };
        let end = pos
            .checked_add(len)
            .filter(|e| *e <= span.end)
            .ok_or("invalid field")?;
        if out.len() >= 32768 {
            return Err("field limit".into());
        }
        out.push(Field {
            tag: k >> 3,
            value,
            span: pos..end,
        });
        pos = end;
    }
    Ok(out)
}
fn get(fs: &[Field], tag: usize) -> Parse<&Field> {
    fs.iter()
        .find(|f| f.tag == tag)
        .ok_or_else(|| "missing field".into())
}
fn text(input: &Input, f: &Field) -> Parse<String> {
    String::from_utf8(input.read(f.span.start, f.span.len())?).map_err(|_| "UTF-8".into())
}
pub(super) fn parse(input: &Input) -> Parse<File> {
    let root = fields(input, 0..input.size)?;
    let graph = fields(input, get(&root, 7)?.span.clone())?;
    let mut file = File::default();
    let mut last = 0;
    for f in graph {
        match f.tag {
            11 | 12 => {
                let info = fields(input, f.span)?;
                let name = text(input, get(&info, 1)?)?;
                let ty = fields(input, get(&info, 2)?.span.clone())?;
                let tensor = fields(input, get(&ty, 1)?.span.clone())?;
                let mut dims = vec![];
                if let Ok(shape) = get(&tensor, 2) {
                    for dim in fields(input, shape.span.clone())? {
                        let d = fields(input, dim.span)?;
                        dims.push(if let Ok(v) = get(&d, 1) {
                            v.value.to_string()
                        } else if let Ok(v) = get(&d, 2) {
                            text(input, v)?
                        } else {
                            "?".into()
                        });
                    }
                }
                let kind = if f.tag == 11 { "input" } else { "output" };
                file.field(
                    format!("{kind}:{name}"),
                    format!("ONNX {} {dims:?}", get(&tensor, 1)?.value),
                )?;
            }
            5 => {
                let init = fields(input, f.span.clone())?;
                let name = text(input, get(&init, 8)?)?;
                let ty = get(&init, 2)?.value;
                let mut dims = vec![];
                for d in init.iter().filter(|d| d.tag == 1) {
                    if d.span.is_empty() {
                        dims.push(d.value);
                    } else {
                        let mut p = d.span.start;
                        while p < d.span.end {
                            dims.push(var(input, &mut p, d.span.end)?);
                        }
                    }
                }
                file.field(format!("weight:{name}"), format!("ONNX {ty} {dims:?}"))?;
                if f.span.start > last {
                    file.parts
                        .push(json!({"key":format!("@before:{name}"),"end":f.span.start}));
                }
                let width = match ty {
                    1 | 6 | 12 => 4,
                    10 | 16 | 4 | 5 => 2,
                    7 | 11 | 13 => 8,
                    _ => 1,
                };
                if let Some(raw) = get(&init, 9).ok().filter(|r| !r.span.is_empty()) {
                    file.parts
                        .push(json!({"key":format!("@metadata:{name}"),"end":raw.span.start}));
                    file.parts.push(
                        json!({"key":format!("@tensor:{name}"),"end":raw.span.end,"width":width}),
                    );
                    last = raw.span.end;
                } else {
                    file.parts
                        .push(json!({"key":format!("@tensor:{name}"),"end":f.span.end}));
                    last = f.span.end;
                }
            }
            _ => (),
        }
    }
    if last < input.size {
        file.parts.push(json!({"key":"@graph","end":input.size}));
    }
    Ok(file)
}
