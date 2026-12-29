include!("../../binary.rs");
use sqlparser::{ast::Statement, dialect::SQLiteDialect, parser::Parser};
const EXTENSIONS: &[&str] = &[".db", ".sqlite", ".sqlite3"];
fn take<'a>(b: &mut &'a [u8], n: usize) -> Parse<&'a [u8]> {
    let (a, rest) = b.split_at_checked(n).ok_or("truncated record")?;
    *b = rest;
    Ok(a)
}
fn integer(b: &mut &[u8], n: usize) -> Parse<usize> {
    Ok(take(b, n)?.iter().fold(0, |v, x| v * 256 + usize::from(*x)))
}
fn var(b: &mut &[u8]) -> Parse<usize> {
    let mut v = 0;
    for i in 0..9 {
        let x = integer(b, 1)?;
        if i == 8 {
            return Ok((v << 8) | x);
        }
        v = (v << 7) | (x & 127);
        if x < 128 {
            return Ok(v);
        }
    }
    Err("varint".into())
}
fn record(mut b: &[u8], file: &mut File) -> Parse<()> {
    let len = var(&mut b)?;
    var(&mut b)?;
    let mut header = take(&mut b, len)?;
    let body = header;
    let mut data = body.get(var(&mut header)?..).ok_or("record header")?;
    let mut fields = vec![];
    for _ in 0..5 {
        let n = match var(&mut header)? {
            0 | 8 | 9 => 0,
            v @ 1..=4 => v,
            5 => 6,
            6 | 7 => 8,
            v if v >= 12 => (v - 12) / 2,
            _ => return Err("serial type".into()),
        };
        fields.push(take(&mut data, n)?);
    }
    if fields[0] != b"table" {
        return Ok(());
    }
    let ddl = std::str::from_utf8(fields[4]).map_err(|_| "UTF-8 schema required")?;
    let statements =
        Parser::parse_sql(&SQLiteDialect {}, ddl).map_err(|_| "unsupported table definition")?;
    let [Statement::CreateTable(t)] = statements.as_slice() else {
        return Err("expected table".into());
    };
    let name = std::str::from_utf8(fields[1]).map_err(|_| "table")?;
    file.field(name.into(), ddl.into())?;
    for col in &t.columns {
        file.field(format!("{name}.{}", col.name.value), col.to_string())?;
    }
    Ok(())
}
fn parse(input: &Input, _: &str, _: bool) -> Parse<File> {
    let h = input.read(0, 100)?;
    if &h[..16] != b"SQLite format 3\0" {
        return Err("SQLite magic".into());
    }
    let mut stride = integer(&mut &h[16..], 2)?;
    if stride == 1 {
        stride = 65536;
    }
    if !(512..=65536).contains(&stride)
        || !stride.is_power_of_two()
        || !input.size.is_multiple_of(stride)
    {
        return Err("page size".into());
    }
    let mut file = File::default();
    file.parts
        .push(json!({"key":"@pages","end":input.size,"stride":stride}));
    let mut todo = vec![1];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(page) = todo.pop() {
        if page == 0 || page > input.size / stride || !seen.insert(page) {
            return Err("invalid schema tree".into());
        }
        let bytes = input.read((page - 1) * stride, stride)?;
        let mut b = &bytes[if page == 1 { 100 } else { 0 }..];
        let kind = integer(&mut b, 1)?;
        take(&mut b, 2)?;
        let count = integer(&mut b, 2)?;
        take(&mut b, 3)?;
        match kind {
            5 => todo.push(integer(&mut b, 4)?),
            13 => (),
            _ => return Err("schema page".into()),
        }
        for _ in 0..count {
            let offset = integer(&mut b, 2)?;
            let mut cell = bytes.get(offset..).ok_or("cell")?;
            if kind == 5 {
                todo.push(integer(&mut cell, 4)?);
            } else {
                record(cell, &mut file)?;
            }
        }
    }
    Ok(file)
}
