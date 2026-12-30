//! Tokens shared by the host resource linker and the Blood worker.
#[derive(Debug, Clone, Copy)]
pub struct Token<'a> {
    pub text: &'a str,
    pub start: usize,
    pub end: usize,
    pub depth: usize,
}

pub fn ident(s: &str) -> bool {
    let s = s.strip_prefix("r#").unwrap_or(s);
    s.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

pub fn lex(source: &str) -> Result<Vec<Token<'_>>, String> {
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

pub fn word<'a>(t: &[Token<'a>], i: usize) -> &'a str {
    t.get(i).map_or("", |x| x.text)
}
