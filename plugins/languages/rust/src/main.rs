#![forbid(unsafe_code)]
mod incremental;
mod rust_lang;
mod rust_scope;
include!("../../worker.rs");
use rust_lang::{test_cases, RustLanguageAdapter};
fn analyze(params: &Value) -> Result<Value, String> {
    let source = params["source"].as_str().unwrap_or_default();

    Ok(match params["kind"].as_str().unwrap_or_default() {
        "cases" => json!(test_cases(source)),
        _ => return Err("Unknown analysis".into()),
    })
}
fn main() {
    serve(&RustLanguageAdapter);
}
