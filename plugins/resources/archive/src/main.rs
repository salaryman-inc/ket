include!("../../container.rs");
use miniz_oxide::{
    inflate::stream::{inflate, InflateState},
    DataFormat, MZFlush, MZStatus,
};

const EXTENSIONS: &[&str] = &[
    ".zip", ".docx", ".xlsx", ".pptx", ".epub", ".jar", ".apk", ".odt", ".sketch", ".usdz", ".kmz",
];

fn word(b: &[u8], offset: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(offset..offset + 2)?.try_into().ok()?,
    )))
}
fn long(b: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(offset..offset + 4)?.try_into().ok()?) as usize)
}
fn summary(name: &str, raw: &[u8]) -> Option<String> {
    let ext = name.rsplit_once('.')?.1;
    if !matches!(
        ext,
        "xml" | "html" | "xhtml" | "txt" | "rels" | "opf" | "json"
    ) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let mut tag = false;
    let mut out = String::new();
    for c in text.chars() {
        if c == '<' && !matches!(ext, "txt" | "json") {
            tag = true;
        }
        if !tag {
            out.push(if c.is_control() { ' ' } else { c });
        }
        if c == '>' {
            tag = false;
        }
    }
    Some(out)
}
fn parse(b: &[u8]) -> Option<Document> {
    let end = b.windows(4).rposition(|s| s == b"PK\x05\x06")?;
    let e = &b[end..];
    let count = word(e, 10)?;
    let directory = long(e, 16)?;
    if long(e, 4)? != 0
        || word(e, 8)? != count
        || !(1..=1024).contains(&count)
        || e.len() != 22 + word(e, 20)?
        || directory + long(e, 12)? != end
    {
        return None;
    }
    let mut doc = Document::default();
    let mut cursor = directory;
    let mut entries = BTreeMap::new();
    let mut budget = 8 << 20;
    for _ in 0..count {
        let c = b.get(cursor..)?;
        let n = word(c, 28)?;
        let flags = word(c, 8)?;
        let method = word(c, 10)?;
        let size = long(c, 20)?;
        let expanded = long(c, 24)?;
        let offset = long(c, 42)?;
        if !c.starts_with(b"PK\x01\x02")
            || word(c, 34)? != 0
            || flags & !0x80e != 0
            || !matches!(method, 0 | 8)
            || expanded > budget.min(1 << 20)
            || expanded > 100 * size
            || !(1..=1024).contains(&n)
        {
            return None;
        }
        budget -= expanded;
        let name = std::str::from_utf8(c.get(46..46 + n)?).ok()?;
        if name.chars().any(char::is_control) || doc.items.contains_key(name) {
            return None;
        }
        let local = b.get(offset..)?;
        if !local.starts_with(b"PK\x03\x04")
            || local.get(4..14)? != c.get(6..16)?
            || word(local, 26)? != n
            || local.get(30..30 + n)? != name.as_bytes()
        {
            return None;
        }
        let start = offset + 30 + n + word(local, 28)?;
        let stop = start + size;
        let payload = b.get(start..stop)?;
        let mut next = stop;
        if flags & 8 == 0 {
            if local.get(14..26)? != c.get(16..28)? {
                return None;
            }
        } else {
            if b[stop..].starts_with(b"PK\x07\x08") {
                next += 4;
            }
            if b.get(next..next + 12)? != c.get(16..28)? {
                return None;
            }
            next += 12;
        }
        let raw = if method == 8 {
            let mut out = vec![0; expanded + 1];
            let result = inflate(
                &mut InflateState::new_boxed(DataFormat::Raw),
                payload,
                &mut out,
                MZFlush::Finish,
            );
            if result.status != Ok(MZStatus::StreamEnd)
                || result.bytes_consumed != size
                || result.bytes_written != expanded
            {
                return None;
            }
            out.truncate(expanded);
            out
        } else {
            if expanded != size {
                return None;
            }
            payload.to_vec()
        };
        if crc32fast::hash(&raw) as usize != long(c, 16)?
            || entries
                .insert(offset, (start, stop, next, method == 8 && expanded != 0))
                .is_some()
        {
            return None;
        }
        doc.items.insert(
            name.into(),
            (ket_lang::sha512_hex(&raw), summary(name, &raw)),
        );
        cursor += 46 + n + word(c, 30)? + word(c, 32)?;
    }
    if cursor != end {
        return None;
    }
    let mut previous = 0;
    for (offset, (start, stop, next, deflate)) in entries {
        if offset != previous {
            return None;
        }
        doc.cut(start);
        doc.cut(stop);
        if deflate {
            doc.deflated.push(stop);
        }
        previous = next;
    }
    if previous != directory {
        let block = b.get(previous..directory)?;
        if block.len() < 32 || !block.ends_with(b"APK Sig Block 42") {
            return None;
        }
        let length = (block.len() as u64 - 8).to_le_bytes();
        if block[..8] != length || block[block.len() - 24..block.len() - 16] != length {
            return None;
        }
    }
    if doc.items.len() == 1 || doc.ends.len() * 64 > b.len() {
        doc.ends.clear();
        doc.deflated.clear();
    }
    doc.cut(b.len());
    doc.metadata = json!({"entries":doc.items.keys().collect::<Vec<_>>()});
    Some(doc)
}
