#![forbid(unsafe_code)]
mod cases;
mod py_scope;
mod python;
include!("../../worker.rs");
use python::{parse_py_imports, PythonLanguageAdapter};
fn analyze(params: &Value) -> Result<Value, String> {
    let source = params["source"].as_str().unwrap_or_default();

    Ok(match params["kind"].as_str().unwrap_or_default() {
        "cases" => json!(cases::extract_python_cases(source)),
        "imports" => json!(parse_py_imports(source).0),
        "imports_batch" => {
            let sources: Vec<String> = decode(&params["files"])?;
            let batch: Vec<_> = sources
                .iter()
                .map(|src| parse_py_imports(src).0)
                .collect();
            json!(batch)
        }
        _ => return Err("Unknown analysis".into()),
    })
}
fn main() {
    serve(&PythonLanguageAdapter);
}
