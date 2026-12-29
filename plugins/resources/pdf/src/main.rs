include!("../../container.rs");
use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;
use std::collections::BTreeSet;

const EXTENSIONS: &[&str] = &[".pdf"];
const LIMIT: usize = 2048;

struct Tokens<'a>(&'a [u8]);

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Option<&'a str> {
        loop {
            self.0 = self.0.trim_ascii_start();
            if !self.0.starts_with(b"%") {
                break;
            }
            self.0 = &self.0[self.0.iter().position(|b| matches!(b, b'\n' | b'\r'))?..];
        }
        let b = self.0;
        let n = match *b.first()? {
            b'<' if b.starts_with(b"<<") => 2,
            b'>' if b.starts_with(b">>") => 2,
            b'[' | b']' => 1,
            b'<' => b.iter().position(|x| *x == b'>')? + 1,
            b'(' => {
                let mut depth = 1;
                let mut i = 1;
                while depth != 0 {
                    match b.get(i)? {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        b'\\' => i += 1,
                        _ => {}
                    }
                    i += 1;
                }
                i
            }
            _ => {
                1 + b[1..]
                    .iter()
                    .take_while(|c| !c.is_ascii_whitespace() && !b"()<>[]{}/%".contains(c))
                    .count()
            }
        };
        self.0 = &b[n..];
        if b[0] == b'(' || b[0] == b'<' && n != 2 {
            return Some("string");
        }
        let token = std::str::from_utf8(&b[..n]).ok()?;
        if token.contains('#') {
            return None;
        }
        Some(token)
    }
    fn expect(&mut self, s: &str) -> Option<()> {
        (self.next()? == s).then_some(())
    }
    fn number(&mut self) -> Option<usize> {
        self.next()?.parse().ok()
    }
    fn dictionary(&mut self) -> Option<Vec<&'a str>> {
        self.expect("<<")?;
        let mut stack = vec![">>"];
        let mut tokens = vec![];
        while !stack.is_empty() {
            let t = self.next()?;
            match t {
                "<<" => stack.push(">>"),
                "[" => stack.push("]"),
                "]" | ">>" => {
                    if stack.pop()? != t {
                        return None;
                    }
                }
                "/Encrypt" | "/Prev" | "/XRefStm" | "/ObjStm" => return None,
                _ => {}
            }
            if stack.len() > 32 || tokens.len() > 16384 {
                return None;
            }
            tokens.push(t);
        }
        Some(tokens)
    }
}

fn field<'a>(d: &[&'a str], key: &str) -> Option<&'a str> {
    d.get(d.iter().position(|&x| x == key)? + 1).copied()
}
fn number(d: &[&str], key: &str) -> Option<usize> {
    field(d, key)?.parse().ok()
}
fn references(d: &[&str], key: &str) -> Option<Vec<usize>> {
    let mut tail = &d[d.iter().position(|&x| x == key)? + 1..];
    let array = tail.first() == Some(&"[");
    if array {
        tail = &tail[1..];
    }
    let mut ids = vec![];
    while !array || tail.first() != Some(&"]") {
        if tail.get(1..3)? != ["0", "R"] {
            return None;
        }
        ids.push(tail[0].parse().ok()?);
        if !array {
            break;
        }
        tail = &tail[3..];
    }
    Some(ids)
}

struct Object<'a> {
    dict: Vec<&'a str>,
    stream: Option<&'a [u8]>,
    digest: String,
}
fn object(bytes: &[u8]) -> Option<(usize, Object<'_>)> {
    let mut t = Tokens(bytes);
    let id = t.number()?;
    t.expect("0")?;
    t.expect("obj")?;
    let dict = t.dictionary()?;
    let mut stream = None;
    if field(&dict, "/Length").is_some() {
        t.expect("stream")?;
        let data =
            t.0.strip_prefix(b"\r\n")
                .or_else(|| t.0.strip_prefix(b"\n"))?;
        let length = number(&dict, "/Length")?;
        stream = Some(data.get(..length)?);
        t.0 = &data[length..];
        t.expect("endstream")?;
    }
    t.expect("endobj")?;
    if !t.0.trim_ascii().is_empty() {
        return None;
    }
    Some((
        id,
        Object {
            dict,
            stream,
            digest: ket_lang::sha512_hex(bytes),
        },
    ))
}

fn index(b: &[u8], offset: usize, footer: usize) -> Option<(BTreeMap<usize, usize>, usize)> {
    let bytes = b.get(offset..footer)?;
    let mut rows = BTreeMap::new();
    let dict = if bytes.starts_with(b"xref") {
        let mut t = Tokens(bytes);
        t.expect("xref")?;
        t.expect("0")?;
        let count = t.number()?;
        if count > LIMIT {
            return None;
        }
        for id in 0..count {
            let start = t.number()?;
            let generation = t.number()?;
            match t.next()? {
                "n" if generation == 0 && id != 0 && start < offset => {
                    rows.insert(id, start);
                }
                "f" => {}
                _ => return None,
            }
        }
        t.expect("trailer")?;
        let d = t.dictionary()?;
        if number(&d, "/Size")? != count || !t.0.trim_ascii().is_empty() {
            return None;
        }
        d
    } else {
        let (xref, obj) = object(bytes)?;
        let d = obj.dict;
        let count = number(&d, "/Size")?;
        if count > LIMIT
            || field(&d, "/Type")? != "/XRef"
            || field(&d, "/Index").is_some()
            || field(&d, "/DecodeParms").is_some()
        {
            return None;
        }
        let w = d.iter().position(|&s| s == "/W")?;
        if d.get(w + 1)? != &"[" || d.get(w + 5)? != &"]" {
            return None;
        }
        let mut widths = [0; 3];
        for (i, v) in widths.iter_mut().enumerate() {
            *v = d[w + 2 + i].parse::<usize>().ok()?;
            if *v > 4 {
                return None;
            }
        }
        let size = widths.iter().sum::<usize>();
        let stream = obj.stream?;
        let data = match field(&d, "/Filter") {
            None => stream.to_vec(),
            Some("/FlateDecode") => {
                decompress_to_vec_zlib_with_limit(stream, (size * count).min(stream.len() * 100))
                    .ok()?
            }
            _ => return None,
        };
        if size == 0 || data.len() != size * count {
            return None;
        }
        for (id, row) in data.chunks_exact(size).enumerate() {
            let mut pos = 0;
            let [kind, start, generation] = widths.map(|n| {
                let v = row[pos..pos + n]
                    .iter()
                    .fold(0usize, |a, &b| a * 256 + usize::from(b));
                pos += n;
                v
            });
            if kind == 0 && widths[0] != 0 {
                continue;
            }
            if kind > 1 || generation != 0 || id == 0 || start > offset {
                return None;
            }
            rows.insert(id, start);
        }
        if rows.remove(&xref)? != offset {
            return None;
        }
        d
    };
    Some((rows, *references(&dict, "/Root")?.first()?))
}

fn pages(
    id: usize,
    objects: &BTreeMap<usize, Object<'_>>,
    seen: &mut BTreeSet<usize>,
    doc: &mut Document,
    depth: usize,
) -> Option<()> {
    if depth > 32 || !seen.insert(id) {
        return None;
    }
    let obj = objects.get(&id)?;
    match field(&obj.dict, "/Type")? {
        "/Pages" => {
            let before = doc.items.len();
            for kid in references(&obj.dict, "/Kids")? {
                if references(&objects.get(&kid)?.dict, "/Parent")? != [id] {
                    return None;
                }
                pages(kid, objects, seen, doc, depth + 1)?;
            }
            if doc.items.len() - before != number(&obj.dict, "/Count")? {
                return None;
            }
        }
        "/Page" => {
            let mut digest = obj.digest.clone();
            if field(&obj.dict, "/Contents").is_some() {
                for content in references(&obj.dict, "/Contents")? {
                    let o = objects.get(&content)?;
                    o.stream?;
                    digest.push_str(&o.digest);
                }
            }
            doc.items.insert(
                format!("page {}", doc.items.len() + 1),
                (ket_lang::sha512_hex(digest.as_bytes()), None),
            );
        }
        _ => return None,
    }
    Some(())
}

fn parse(b: &[u8]) -> Option<Document> {
    let version = std::str::from_utf8(b.strip_prefix(b"%PDF-")?.get(..3)?).ok()?;
    if !matches!(
        version,
        "1.0" | "1.1" | "1.2" | "1.3" | "1.4" | "1.5" | "1.6" | "1.7" | "2.0"
    ) {
        return None;
    }
    let tail = b.trim_ascii_end().strip_suffix(b"%%EOF")?;
    let footer = tail.windows(9).rposition(|w| w == b"startxref")?;
    let offset: usize = std::str::from_utf8(tail[footer + 9..].trim_ascii())
        .ok()?
        .parse()
        .ok()?;
    if !b.get(8)?.is_ascii_whitespace() || b.get(offset)?.is_ascii_whitespace() {
        return None;
    }
    let (rows, root) = index(b, offset, footer)?;
    let mut sorted: Vec<_> = rows.into_iter().map(|(id, pos)| (pos, id)).collect();
    sorted.sort_unstable();
    sorted.push((offset, 0));
    let mut doc = Document::default();
    let mut objects = BTreeMap::new();
    let mut fonts = vec![];
    let mut images = vec![];
    let mut embedded_fonts = BTreeSet::new();
    for pair in sorted.windows(2) {
        let (start, id) = pair[0];
        if !b.get(start)?.is_ascii_digit() {
            return None;
        }
        let (actual, obj) = object(b.get(start..pair[1].0)?)?;
        if actual != id {
            return None;
        }
        if field(&obj.dict, "/Type") == Some("/Font") {
            fonts.push(id);
        }
        if field(&obj.dict, "/Subtype") == Some("/Image") {
            images.push(id);
        }
        for key in ["/FontFile", "/FontFile2", "/FontFile3"] {
            if field(&obj.dict, key).is_some() {
                embedded_fonts.extend(references(&obj.dict, key)?);
            }
        }
        objects.insert(id, obj);
        doc.cut(start);
    }
    doc.cut(offset);
    doc.cut(b.len());
    let catalog = &objects.get(&root)?.dict;
    if field(catalog, "/Type")? != "/Catalog" {
        return None;
    }
    pages(
        *references(catalog, "/Pages")?.first()?,
        &objects,
        &mut BTreeSet::new(),
        &mut doc,
        0,
    )?;
    let count = doc.items.len();
    for (kind, ids) in [("image", &images), ("font", &fonts)] {
        for &id in ids {
            doc.items.insert(
                format!("{kind} {id}"),
                (objects.get(&id)?.digest.clone(), None),
            );
        }
    }
    for id in &embedded_fonts {
        let font = objects.get(id)?;
        font.stream?;
        doc.items
            .insert(format!("font stream {id}"), (font.digest.clone(), None));
    }
    doc.metadata = json!({
        "version": version, "pages": count, "images": images,
        "fonts": fonts, "embeddedFonts": embedded_fonts
    });
    Some(doc)
}
