use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn request(msg: &Value) -> Result<Value, String> {
    let method = msg["method"].as_str().ok_or("Missing method")?;
    if method == "plugin/capabilities" {
        return Ok(
            json!({"protocol":"ket.plugin/v2","id":env!("CARGO_BIN_NAME"),
            "extensions": EXTENSIONS, "fixture": FIXTURE,
            "resource":{"semanticSchema":1,"storageVersion":1,"operations":OPERATIONS}}),
        );
    }
    let p = &msg["params"];
    let size = p["sizes"][0].as_u64().ok_or("Missing size")? as usize;
    let mut data = Vec::new();
    for r in p["ranges"].as_array().ok_or("Missing ranges")? {
        STANDARD
            .decode_vec(r["base64"].as_str().ok_or("Missing data")?, &mut data)
            .map_err(|e| e.to_string())?;
    }
    if let Some(reply) = sparse_read(method, p, &data, size)? {
        return Ok(reply);
    }
    let limit = read_limit(method, size);
    if data.len() < limit {
        return Ok(
            json!({"read":{"input":0,"offset":data.len(),"length":65536.min(limit-data.len())}}),
        );
    }
    respond(method, p, &data, size)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        let mut reply = json!({"jsonrpc":"2.0","id":msg["id"]});
        match request(&msg) {
            Ok(result) => reply["result"] = result,
            Err(message) => reply["error"] = json!({"code":-32602,"message":message}),
        }
        writeln!(out, "{reply}")?;
        out.flush()?;
    }
    Ok(())
}
