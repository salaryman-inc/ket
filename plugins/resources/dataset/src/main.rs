include!("../../binary.rs");
use parquet_format_safe::{thrift::protocol::TCompactInputProtocol, FileMetaData};
const EXTENSIONS: &[&str] = &[".parquet"];
fn parse(input: &Input, _: &str, _: bool) -> Parse<File> {
    let tail = input.size.checked_sub(8).ok_or("short parquet")?;
    let bytes = input.read(tail, 8)?;
    if &bytes[4..] != b"PAR1" || input.read(0, 4)? != b"PAR1" {
        return Err("bad parquet magic".into());
    }
    let n = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let start = tail.checked_sub(n).ok_or("footer")?;
    let footer = input.read(start, n)?;
    let meta =
        FileMetaData::read_from_in_protocol(&mut TCompactInputProtocol::new(&footer[..], 8 << 20))
            .map_err(|_| "bad footer")?;
    let mut file = File::default();
    let mut stack: Vec<(String, i32)> = vec![];
    for s in meta.schema.into_iter().skip(1) {
        while stack.last().is_some_and(|x| x.1 == 0) {
            stack.pop();
        }
        let mut path = if let Some((parent, left)) = stack.last_mut() {
            *left -= 1;
            format!("{parent}.")
        } else {
            String::new()
        };
        path.push_str(&s.name);
        if let Some(count) = s.num_children.filter(|c| *c > 0) {
            stack.push((path.clone(), count));
        }
        let types = [
            "BOOLEAN",
            "INT32",
            "INT64",
            "INT96",
            "FLOAT",
            "DOUBLE",
            "BYTE_ARRAY",
            "FIXED_LEN_BYTE_ARRAY",
        ];
        let mut ty = if let Some(t) = s.type_ {
            types
                .get(t.0 as usize)
                .ok_or("unknown physical type")?
                .to_string()
        } else {
            "GROUP".into()
        };
        if let Some(r) = s.repetition_type {
            ty.push_str(match r.0 {
                0 => " required",
                1 => " optional",
                2 => " repeated",
                _ => return Err("invalid repetition".into()),
            });
        }
        for attr in [
            s.logical_type.map(|v| format!("{v:?}")),
            s.converted_type.map(|v| format!("{v:?}")),
            s.type_length.map(|v| format!("len={v}")),
            s.scale.map(|v| format!("scale={v}")),
            s.precision.map(|v| format!("precision={v}")),
        ]
        .into_iter()
        .flatten()
        {
            ty.push(' ');
            ty.push_str(&attr);
        }
        file.field(path, ty)?;
    }
    let mut last = 0;
    for (i, g) in meta.row_groups.iter().enumerate() {
        let offset = g
            .columns
            .iter()
            .filter_map(|c| c.meta_data.as_ref())
            .map(|m| {
                m.dictionary_page_offset
                    .map_or(m.data_page_offset, |d| d.min(m.data_page_offset))
            })
            .min()
            .ok_or("missing column metadata")? as usize;
        if offset <= last || offset >= start {
            return Err("bad row group".into());
        }
        let key = if i == 0 {
            "@header".into()
        } else {
            format!("@group:{i}")
        };
        file.parts.push(json!({"key":key,"end":offset}));
        last = offset;
    }
    file.parts
        .push(json!({"key":format!("@group:{}",meta.row_groups.len()),"end":start}));
    file.parts.push(json!({"key":"@footer","end":input.size}));
    Ok(file)
}
