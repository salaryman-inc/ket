#![forbid(unsafe_code)]
mod canonical_format;
mod incremental;
mod rust_lang;
mod rust_scope;
mod semantic_key;
include!("../../worker.rs");
use rust_lang::{test_cases, RustLanguageAdapter};
fn analyze(params: &Value) -> Result<Value, String> {
    let source = params["source"].as_str().unwrap_or_default();

    Ok(match params["kind"].as_str().unwrap_or_default() {
        "cases" => json!(test_cases(source)),
        "semantic_key" => json!(semantic_key::analyze_request(params)?),
        "semantic_key_batch" => json!(semantic_key::analyze_batch_request(params)?),
        _ => return Err("Unknown analysis".into()),
    })
}
fn main() {
    serve(&RustLanguageAdapter);
}
