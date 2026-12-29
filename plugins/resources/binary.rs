use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, Write},
};

type Parse<T> = Result<T, Value>;
struct Input {
    index: usize,
    size: usize,
    ranges: Vec<(usize, Vec<u8>)>,
}
impl Input {
    fn read(&self, offset: usize, len: usize) -> Parse<Vec<u8>> {
        let end = offset
            .checked_add(len)
            .filter(|n| *n <= self.size && len <= 524_288)
            .ok_or("invalid metadata range")?;
        let mut result = Vec::new();
        let mut pos = offset;
        while pos < end {
            if let Some((start, bytes)) = self
                .ranges
                .iter()
                .find(|(s, b)| *s <= pos && pos < *s + b.len())
            {
                let take = (end - pos).min(start + bytes.len() - pos);
                result.extend_from_slice(&bytes[pos - start..pos - start + take]);
                pos += take;
            } else {
                return Err(
                    json!({"read":{"input":self.index,"offset":pos,"length":(end-pos).min(65536)}}),
                );
            }
        }
        Ok(result)
    }
}
#[derive(Default)]
struct File {
    schema: BTreeMap<String, String>,
    parts: Vec<Value>,
    samples: BTreeMap<String, Vec<f64>>,
}
impl File {
    fn field(&mut self, name: String, ty: String) -> Parse<()> {
        if self.schema.len() >= 4096 || name.is_empty() || self.schema.insert(name, ty).is_some() {
            return Err("duplicate or invalid field".into());
        }
        Ok(())
    }
}
fn handle(method: &str, p: &Value) -> Parse<Value> {
    if method == "plugin/capabilities" {
        return Ok(
            json!({"protocol":"ket.plugin/v2","id":env!("CARGO_BIN_NAME"),"extensions":EXTENSIONS,"resource":{"semanticSchema":1,"storageVersion":1,"operations":["ingest","bind","inspect","diff","storageHints"]}}),
        );
    }
    let load = |index: usize| -> Parse<File> {
        let size = p["sizes"][index].as_u64().ok_or("size")? as usize;
        if size == 0 && method == "resource/diff" {
            return Ok(File::default());
        }
        let mut ranges = vec![];
        for r in p["ranges"].as_array().ok_or("ranges")? {
            if r["read"]["input"] == index {
                ranges.push((
                    r["read"]["offset"].as_u64().ok_or("offset")? as usize,
                    STANDARD
                        .decode(r["base64"].as_str().ok_or("base64")?)
                        .map_err(|_| "invalid range")?,
                ));
            }
        }
        parse(
            &Input {
                index,
                size,
                ranges,
            },
            &p["path"].as_str().ok_or("path")?.to_ascii_lowercase(),
            method == "resource/diff",
        )
    };
    let a = load(0)?;
    if method == "resource/diff" {
        let b = load(1)?;
        let mut changes = vec![];
        for (k, t) in &a.schema {
            match b.schema.get(k) {
                None => changes.push(format!("- {k} {t}")),
                Some(u) if t != u => changes.push(format!("{k}: {t} -> {u}")),
                _ => {}
            }
        }
        for (k, t) in &b.schema {
            if !a.schema.contains_key(k) {
                changes.push(format!("+ {k} {t}"));
            }
        }
        for (key, xs) in &a.samples {
            if let Some(ys) = b
                .samples
                .get(key)
                .filter(|_| a.schema.get(key) == b.schema.get(key))
            {
                let (sum, max) = xs
                    .iter()
                    .zip(ys)
                    .fold((0.0, 0.0_f64), |(sum, max), (x, y)| {
                        let delta = (x - y).abs();
                        (delta.mul_add(delta, sum), max.max(delta))
                    });
                if sum > 0.0 && sum.is_finite() {
                    changes.push(format!("{key} L2={:.4e} max={max:.4e}", sum.sqrt()));
                }
            }
        }
        if changes.is_empty() {
            changes.push("Payload changed, schema unchanged".into());
        }
        let mut summary: String = changes
            .join(", ")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        summary.truncate(summary.floor_char_boundary(256));
        return Ok(json!({"summary":summary}));
    }
    Ok(json!({"parts":a.parts,"schema":a.schema}))
}
fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        let mut reply = json!({"jsonrpc":"2.0","id":msg["id"]});
        match handle(msg["method"].as_str().unwrap_or_default(), &msg["params"]) {
            Ok(v) => reply["result"] = v,
            Err(v) if v.get("read").is_some() => reply["result"] = v,
            Err(e) => reply["error"] = json!({"code":-32602,"message":e}),
        }
        writeln!(out, "{reply}")?;
        out.flush()?;
    }
    Ok(())
}
