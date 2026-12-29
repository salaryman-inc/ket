use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, Write},
};

#[derive(Default)]
struct Document {
    ends: Vec<usize>,
    deflated: Vec<usize>,
    items: BTreeMap<String, (String, Option<String>)>,
    metadata: Value,
}

impl Document {
    fn cut(&mut self, end: usize) {
        if end > 0 && self.ends.last() != Some(&end) {
            self.ends.push(end);
        }
    }
    fn diff(&self, after: &Self) -> String {
        let mut changes = Vec::new();
        for (key, (digest, text)) in &after.items {
            match self.items.get(key) {
                None => changes.push(format!("added {key}")),
                Some((old, before)) if old != digest => {
                    let detail = if let (Some(a), Some(b)) = (before, text) {
                        let offset = a
                            .chars()
                            .zip(b.chars())
                            .take_while(|(x, y)| x == y)
                            .count()
                            .saturating_sub(12);
                        let excerpt = |s: &str| s.chars().skip(offset).take(36).collect::<String>();
                        format!(" [{} → {}]", excerpt(a), excerpt(b))
                    } else {
                        String::new()
                    };
                    changes.push(format!("changed {key}{detail}"));
                }
                _ => {}
            }
        }
        for key in self.items.keys().filter(|k| !after.items.contains_key(*k)) {
            changes.push(format!("removed {key}"));
        }
        let mut result = if changes.is_empty() {
            "No content changes".into()
        } else {
            changes.join(", ")
        };
        if result.len() > 256 {
            result.truncate(result.floor_char_boundary(240));
            result.push('…');
        }
        result
    }
}

fn handle(msg: &Value) -> Option<Value> {
    let method = msg["method"].as_str()?;
    if method == "plugin/capabilities" {
        return Some(
            json!({"protocol":"ket.plugin/v2","id":env!("CARGO_BIN_NAME"),"extensions":EXTENSIONS,
        "resource":{"semanticSchema":1,"storageVersion":1,"operations":["batch","inspect","diff","decompose"]}}),
        );
    }
    let p = &msg["params"];
    let mut inputs = [Vec::new(), Vec::new()];
    for r in p["ranges"].as_array()? {
        let data = inputs.get_mut(usize::try_from(r["read"]["input"].as_u64()?).ok()?)?;
        let encoded = r["base64"].as_str()?;
        if encoded.len() > 87384 || data.len() >= 1 << 20 {
            return None;
        }
        STANDARD.decode_vec(encoded, data).ok()?;
        if data.len() > 1 << 20 {
            return None;
        }
    }
    let read = |i: usize| {
        let b = &inputs[i];
        if p["sizes"][i] != b.len() {
            return None;
        }
        if b.is_empty() && method == "resource/diff" {
            Some(Document::default())
        } else {
            parse(b)
        }
    };
    let doc = read(0)?;
    match method {
        "resource/inspect" => Some(doc.metadata),
        "resource/diff" => Some(json!({"summary":doc.diff(&read(1)?)})),
        "resource/decompose" if doc.ends.len() > 1 && doc.ends.len() <= 4096 => Some(
            json!({"version":1,"ends":doc.ends,"deflated":doc.deflated,"length":inputs[0].len(),"sha512":ket_lang::sha512_hex(&inputs[0])}),
        ),
        _ => None,
    }
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        let mut response = json!({"jsonrpc":"2.0","id":msg["id"]});
        if let Some(value) = handle(&msg) {
            response["result"] = value;
        } else {
            response["error"] = json!({"code":-32602,"message":"Invalid or unsupported container"});
        }
        writeln!(out, "{response}")?;
        out.flush()?;
    }
    Ok(())
}
