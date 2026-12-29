#![forbid(unsafe_code)]
mod svelte;
include!("../../worker.rs");
use svelte::{split_svelte_sfc, SvelteLanguageAdapter};
fn analyze(params: &Value) -> Result<Value, String> {
    let source = params["source"].as_str().unwrap_or_default();

    Ok(match params["kind"].as_str().unwrap_or_default() {
        "script" => json!(split_svelte_sfc(source).script_content),
        _ => return Err("Unknown analysis".into()),
    })
}
fn main() {
    serve(&SvelteLanguageAdapter);
}
