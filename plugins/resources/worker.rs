use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn serve(
    extensions: &[&str],
    fixture: &str,
    parse: fn(&str, &str, bool) -> Result<Value, String>,
) -> Result<(), String> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in io::stdin().lock().lines() {
        let msg: Value =
            serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let method = msg["method"].as_str().ok_or("Missing method")?;
        let result = match method {
            "plugin/capabilities" => Ok(json!({
                "protocol":"ket.plugin/v2", "id":env!("CARGO_BIN_NAME"), "extensions":extensions,
                "resource":{"semanticSchema":1,"storageVersion":1,"operations":["layout","ingest","bind"]},
                "fixture":fixture
            })),
            "resource/ingest" | "resource/bind" => {
                let params = &msg["params"];
                let mut bytes = Vec::new();
                for range in params["ranges"].as_array().ok_or("Missing ranges")? {
                    STANDARD
                        .decode_vec(range["base64"].as_str().ok_or("Invalid range")?, &mut bytes)
                        .map_err(|e| e.to_string())?;
                }
                if params["sizes"][0] != bytes.len() {
                    return Err("Incomplete input".into());
                }
                parse(
                    params["path"].as_str().ok_or("Missing path")?,
                    std::str::from_utf8(&bytes).map_err(|e| e.to_string())?,
                    method == "resource/bind",
                )
            }
            _ => Err("Unsupported method".into()),
        };
        let mut response = json!({"jsonrpc":"2.0","id":msg["id"]});
        match result {
            Ok(records) => response["result"] = records,
            Err(message) => response["error"] = json!({"code":-32602,"message":message}),
        }
        writeln!(out, "{response}")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
