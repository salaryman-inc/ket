#![forbid(unsafe_code)]
mod canonical_format;
mod cases;
mod incremental;
pub mod semantic_key;
pub mod ts;
pub mod ts_scope;
include!("../../worker.rs");
use ts::{
    check_projected_ts_syntax, parse_ts_imports_batch, parse_ts_imports_with_oxc,
    TypeScriptLanguageAdapter,
};
fn analyze(params: &Value) -> Result<Value, String> {
    let source = params["source"].as_str().unwrap_or_default();
    let path = params["path"].as_str().unwrap_or_default();
    Ok(match params["kind"].as_str().unwrap_or_default() {
        "imports" => json!(parse_ts_imports_with_oxc(path, source)),
        "imports_batch" => {
            let files: Vec<(String, String)> = decode(&params["files"])?;
            json!(parse_ts_imports_batch(&files)?)
        }
        "cases" => json!(cases::extract_js_cases(path, source)),
        "syntax" => json!(check_projected_ts_syntax(&decode::<Vec<ProjectedModule>>(
            &params["files"]
        )?)),
        "semantic_key" => json!(semantic_key::analyze_request(params)?),
        "semantic_key_batch" => json!(semantic_key::analyze_batch_request(params)?),
        _ => return Err("Unknown analysis".into()),
    })
}
pub fn run() {
    serve(&TypeScriptLanguageAdapter);
}
