//! Blood 0.0.26 declaration boundaries and UTF-8 source coordinates.
use super::{
    BTreeMap, Contract, Edge, EdgeKind, NodeKind, SemanticNode, SpanBindingMode, SymbolRefTarget,
    SymbolSpanKind, SymbolSpanRef,
};

#[derive(Clone, Copy)]
pub(super) struct Token<'a> {
    pub text: &'a str,
    pub start: usize,
    pub end: usize,
    pub depth: usize,
}

pub(super) fn ident(s: &str) -> bool {
    let s = s.strip_prefix("r#").unwrap_or(s);
    s.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

pub(super) fn lex(source: &str) -> Result<Vec<Token<'_>>, String> {
    let mut out = Vec::new();
    let mut stack = Vec::new();
    let mut pos = 0;
    while pos < source.len() {
        let rest = &source[pos..];
        let c = rest.chars().next().unwrap();
        if c.is_whitespace() {
            pos += c.len_utf8();
            continue;
        }
        if rest.starts_with("//") {
            pos += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        let start = pos;
        let hashes = rest
            .strip_prefix('r')
            .map_or(0, |r| r.bytes().take_while(|b| *b == b'#').count());
        if hashes > 0 && rest[1 + hashes..].starts_with('"') {
            let close = format!("\"{}", "#".repeat(hashes));
            pos += hashes + 2;
            pos += source[pos..]
                .find(&close)
                .ok_or("unterminated Blood raw string")?
                + close.len();
        } else if matches!(c, '"' | '\'') {
            pos += 1;
            loop {
                let b = *source
                    .as_bytes()
                    .get(pos)
                    .ok_or("unterminated Blood literal")?;
                pos += 1;
                if b == b'\\' {
                    pos += 1;
                } else if b == c as u8 {
                    break;
                }
            }
        } else if c.is_alphanumeric() || c == '_' {
            if rest.starts_with("r#") {
                pos += 2;
            }
            pos += source[pos..]
                .find(|x: char| !x.is_alphanumeric() && x != '_')
                .unwrap_or(source.len() - pos);
        } else {
            pos += if ["->", "=>", "<=", ">=", "!=", "==", ".."]
                .iter()
                .any(|s| rest.starts_with(s))
            {
                2
            } else {
                c.len_utf8()
            };
        }
        if matches!(c, ')' | ']' | '}') && stack.pop() != Some(c) {
            return Err("unbalanced Blood group".into());
        }
        out.push(Token {
            text: &source[start..pos],
            start,
            end: pos,
            depth: stack.len(),
        });
        match c {
            '(' => stack.push(')'),
            '[' => stack.push(']'),
            '{' => stack.push('}'),
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err("unfinished Blood group".into());
    }
    Ok(out)
}

pub(super) fn word<'a>(t: &[Token<'a>], i: usize) -> &'a str {
    t.get(i).map_or("", |x| x.text)
}

pub(super) fn path_end(t: &[Token<'_>], mut i: usize) -> usize {
    while word(t, i + 1) == "." && ident(word(t, i + 2)) {
        i += 2;
    }
    i
}

fn boundaries(t: &[Token<'_>]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut prefix = None;
    for (i, x) in t.iter().enumerate() {
        if x.depth != 0 || word(t, i.wrapping_sub(1)) == "." {
            continue;
        }
        match x.text {
            "@" | "pub" | "priv" | "linear" => {
                prefix.get_or_insert(i);
            }
            "fn" if word(t, i + 1) == "(" => {}
            "namespace" | "fn" | "struct" | "type" | "enum" | "trait" | "impl" | "service"
            | "const" | "test" | "prop" => {
                out.push((prefix.take().unwrap_or(i), i));
            }
            _ => {}
        }
    }
    out
}

fn effects(t: &[Token<'_>]) -> Vec<Edge> {
    let mut edges = Vec::new();
    for (i, x) in t.iter().enumerate() {
        if x.text != "needs" || word(t, i + 1) != "{" {
            continue;
        }
        let mut j = i + 2;
        while j < t.len() && t[j].depth > x.depth {
            if !ident(t[j].text) {
                j += 1;
                continue;
            }
            let end = path_end(t, j);
            let path = t[j..=end]
                .iter()
                .map(|v| v.text.trim_start_matches("r#"))
                .collect::<String>();
            let (kind, key) = match path.as_str() {
                "std.sys.Net" | "http.Client" => (EdgeKind::EffectNet, "net"),
                "std.sys.Db" | "sql.Db" => (EdgeKind::EffectDb, "db"),
                "std.sys.Fs" => (EdgeKind::EffectFs, "fs"),
                "std.sys.Env" => (EdgeKind::EffectEnv, "env"),
                p if p.starts_with("std.net.") => (EdgeKind::EffectNet, "net"),
                p if p.starts_with("std.sql.") || p.starts_with("std.db.") => {
                    (EdgeKind::EffectDb, "db")
                }
                _ => {
                    j = end + 1;
                    continue;
                }
            };
            let edge = Edge {
                kind,
                to: format!("effect:{key}:{path}"),
            };
            if !edges.contains(&edge) {
                edges.push(edge);
            }
            j = end + 1;
        }
    }
    edges
}

pub(super) fn parse(module: &str, file: &str, source: &str) -> Result<Vec<SemanticNode>, String> {
    let t = lex(source)?;
    let mut starts = boundaries(&t);
    if starts.is_empty() {
        starts.push((0, t.len()));
    }
    let mut scope = None;
    let mut names = BTreeMap::new();
    let mut start = 0;
    let mut nodes = Vec::new();
    for (rank, &(first, k)) in starts.iter().enumerate() {
        let last = starts.get(rank + 1).map_or(t.len(), |p| p.0);
        let end = t.get(last).map_or(source.len(), |x| x.start);
        let role = word(&t, k);
        let kind = match role {
            "fn" => NodeKind::Function,
            "enum" | "struct" | "type" | "trait" | "service" => NodeKind::Type,
            "const" => NodeKind::Const,
            _ => NodeKind::Statement,
        };
        let mut spans = Vec::new();
        let mut hi = k;
        let name = match role {
            "" | "impl" => format!("$source{rank}"),
            "test" | "prop" => format!("{role} {}", word(&t, k + 1)),
            _ => {
                if k + 1 >= last || !ident(t[k + 1].text) {
                    return Err(format!("Missing Blood {role} identifier in {file}"));
                }
                hi = path_end(&t, k + 1);
                spans.push(SymbolSpanRef {
                    start: t[k + 1].start - start,
                    end: t[hi].end - start,
                    target: SymbolRefTarget::SelfDecl,
                    kind: SymbolSpanKind::Declaration,
                    binding_mode: SpanBindingMode::Direct,
                });
                t[k + 1..=hi].iter().map(|x| x.text).collect()
            }
        };
        let count = names.entry(name.clone()).or_insert(0);
        let mut id = format!("blood:{module}:{name}");
        if *count > 0 {
            id.push(':');
            id.push_str(&count.to_string());
        }
        *count += 1;
        let limit = if matches!(role, "fn" | "test" | "prop") {
            let body = (k..last)
                .rfind(|&i| t[i].depth == 0 && t[i].text == "{")
                .ok_or_else(|| format!("Missing body for {name}"))?;
            if matches!(
                word(&t, body.wrapping_sub(1)),
                "needs" | "fails" | "ensures"
            ) || word(&t, last - 1) != "}"
            {
                return Err(format!("Incomplete Blood body for {name}"));
            }
            body
        } else {
            last
        };
        let signature = (first..limit)
            .filter(|&i| i <= k + 1 || i > hi)
            .map(|i| {
                if i == k + 1 && hi > k {
                    "$self"
                } else {
                    t[i].text
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        if role == "namespace" {
            scope = Some(id.clone());
        }
        nodes.push(SemanticNode {
            id,
            module: module.into(),
            kind,
            name,
            language: "blood".into(),
            file_path: Some(file.into()),
            directive: scope.clone(),
            order_rank: Some(rank as i64),
            leading_trivia: None,
            previous_names: vec![],
            exported: !t[first..k].iter().any(|x| x.text == "priv"),
            is_default_export: false,
            contract: Contract {
                signature,
                ..Default::default()
            },
            body: source[start..end].into(),
            edges: effects(&t[first..last]),
            external_imports: vec![],
            symbol_spans: spans,
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
        start = end;
    }
    Ok(nodes)
}
