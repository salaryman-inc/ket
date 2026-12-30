//! Compilation of language-agnostic [`DataWitness`] input/output pairs into executable
//! per-language [`Witness`] harnesses for bilingual migration verification.

use ket_core::{DataWitness, SemanticNode, Witness};
use serde_json::Value;

fn escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut in_str = false;
    let mut quote = '\0';
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = true;
                quote = ch;
            }
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let seg = s[start..idx].trim();
                if !seg.is_empty() {
                    parts.push(seg.to_string());
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn extract_signature_params(signature: &str) -> Vec<(String, String)> {
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    let mut depth = 0usize;
    let mut close = None;
    for (offset, ch) in signature[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close_idx) = close else {
        return Vec::new();
    };
    let inside = &signature[open + 1..close_idx];
    let mut out = Vec::new();
    for seg in split_top_level_commas(inside) {
        let cleaned = seg.trim().trim_start_matches("mut ").trim();
        if cleaned.is_empty() || cleaned == "self" || cleaned == "&self" || cleaned == "&mut self" {
            continue;
        }
        let (raw_name, raw_ty) = match cleaned.split_once(':') {
            Some((n, t)) => (n, t),
            None => (cleaned, ""),
        };
        let name = raw_name
            .split('=')
            .next()
            .unwrap_or(raw_name)
            .trim()
            .trim_end_matches('?')
            .trim_start_matches("mut ")
            .trim();
        let ty = raw_ty.split('=').next().unwrap_or(raw_ty).trim();
        if !name.is_empty() {
            out.push((name.to_string(), ty.to_string()));
        }
    }
    out
}

fn json_to_rust_literal(value: &Value, expected_type_hint: Option<&str>) -> Result<String, String> {
    match value {
        Value::Null => {
            if expected_type_hint.is_some_and(|t| t.contains("Option<")) {
                Ok("None".to_string())
            } else {
                Ok("()".to_string())
            }
        }
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => {
            let raw = n.to_string();
            if expected_type_hint.is_some_and(|t| t.contains("f64") || t.contains("f32"))
                && !raw.contains('.')
                && !raw.contains('e')
                && !raw.contains('E')
            {
                Ok(format!("{raw}.0"))
            } else {
                Ok(raw)
            }
        }
        Value::String(s) => {
            let escaped = format!("{s:?}");
            if expected_type_hint.is_some_and(|t| t.contains("String") && !t.contains("&str")) {
                Ok(format!("String::from({escaped})"))
            } else {
                Ok(escaped)
            }
        }
        Value::Array(items) => {
            let elem_hint = expected_type_hint.and_then(|t| {
                t.strip_prefix("Vec<")
                    .and_then(|rest| rest.strip_suffix('>'))
                    .map(str::trim)
            });
            let mut rendered = Vec::with_capacity(items.len());
            for item in items {
                rendered.push(json_to_rust_literal(item, elem_hint)?);
            }
            Ok(format!("vec![{}]", rendered.join(", ")))
        }
        Value::Object(_) => Err(
            "JSON object values cannot be rendered as Rust literals without a matching parameter list"
                .to_string(),
        ),
    }
}

fn compile_python_data_witness(
    node: &SemanticNode,
    dw: &DataWitness,
    input: &Value,
) -> String {
    let py_mod = node
        .module
        .replace(['/', '\\'], ".")
        .trim_matches('.')
        .to_string();
    let import_line = if py_mod.is_empty() {
        format!("__ket_target = {}", node.name)
    } else {
        format!("from {py_mod} import {} as __ket_target", node.name)
    };
    let in_lit = escape_double_quoted(&dw.input_json);
    let exp_lit = escape_double_quoted(&dw.expected_output_json);
    let call_expr = match input {
        Value::Array(_) => "__ket_target(*__ket_in)",
        Value::Object(_) => "__ket_target(**__ket_in)",
        _ => "__ket_target(__ket_in)",
    };
    let dw_id = escape_double_quoted(&dw.id);
    let nid = escape_double_quoted(&node.id);
    format!(
        "import json as __ket_json\n{import_line}\n__ket_in = __ket_json.loads(\"{in_lit}\")\n__ket_expected = __ket_json.loads(\"{exp_lit}\")\n__ket_actual = {call_expr}\nassert __ket_actual == __ket_expected, f\"DataWitness {dw_id} mismatch on {nid}: expected {{__ket_expected!r}}, got {{__ket_actual!r}}\""
    )
}

fn compile_ts_data_witness(
    node: &SemanticNode,
    dw: &DataWitness,
    input: &Value,
) -> Result<String, String> {
    let import_line = if let Some(ref rel) = node.file_path {
        let cleaned = rel.replace('\\', "/");
        let normalized = cleaned.strip_prefix("./").unwrap_or(&cleaned);
        format!(
            "import {{ {} as __ket_target }} from \"./{}\";",
            node.name,
            escape_double_quoted(normalized)
        )
    } else {
        format!("const __ket_target = {};", node.name)
    };
    let in_lit = escape_double_quoted(&dw.input_json);
    let exp_lit = escape_double_quoted(&dw.expected_output_json);
    let call_expr = match input {
        Value::Array(_) => "await __ket_target(...__ket_in)".to_string(),
        Value::Object(map) => {
            let params = extract_signature_params(&node.contract.signature);
            if !params.is_empty()
                && params.len() == map.len()
                && params.iter().all(|(p, _)| map.contains_key(p))
            {
                let args: Vec<String> = params
                    .iter()
                    .map(|(p, _)| format!("__ket_in[\"{}\"]", escape_double_quoted(p)))
                    .collect();
                format!("await __ket_target({})", args.join(", "))
            } else if params.len() == 1 {
                "await __ket_target(__ket_in)".to_string()
            } else {
                return Err(format!(
                    "DataWitness '{}' object input keys do not match TypeScript parameters of '{}'",
                    dw.id, node.id
                ));
            }
        }
        _ => "await __ket_target(__ket_in)".to_string(),
    };
    let dw_id = escape_double_quoted(&dw.id);
    let nid = escape_double_quoted(&node.id);
    Ok(format!(
        "{import_line}\nconst __ket_in = JSON.parse(\"{in_lit}\");\nconst __ket_expected = JSON.parse(\"{exp_lit}\");\nconst __ket_actual = {call_expr};\nif (JSON.stringify(__ket_actual) !== JSON.stringify(__ket_expected)) {{\n  throw new Error(`DataWitness {dw_id} mismatch on {nid}: expected ${{JSON.stringify(__ket_expected)}}, got ${{JSON.stringify(__ket_actual)}}`);\n}}"
    ))
}

fn compile_rust_data_witness(
    node: &SemanticNode,
    dw: &DataWitness,
    input: &Value,
    expected: &Value,
) -> Result<String, String> {
    let params = extract_signature_params(&node.contract.signature);
    let rendered_args: Vec<String> = match input {
        Value::Array(items) => {
            let mut args = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let ty_hint = params.get(idx).map(|(_, t)| t.as_str());
                args.push(json_to_rust_literal(item, ty_hint)?);
            }
            args
        }
        Value::Object(map) => {
            if params.is_empty()
                || params.len() != map.len()
                || !params.iter().all(|(p, _)| map.contains_key(p))
            {
                return Err(format!(
                    "DataWitness '{}' object input keys do not match Rust parameters of '{}'",
                    dw.id, node.id
                ));
            }
            let mut args = Vec::with_capacity(params.len());
            for (name, ty) in &params {
                let val = &map[name];
                args.push(json_to_rust_literal(val, Some(ty.as_str()))?);
            }
            args
        }
        scalar => {
            let ty_hint = params.first().map(|(_, t)| t.as_str());
            vec![json_to_rust_literal(scalar, ty_hint)?]
        }
    };

    let ret_hint = node
        .contract
        .signature
        .split_once("->")
        .map(|(_, r)| r.trim());
    let expected_lit = json_to_rust_literal(expected, ret_hint)?;
    let fn_path = if node.module.is_empty() || node.module == "lib" || node.module == "main" {
        format!("crate::{}", node.name)
    } else {
        format!("crate::{}::{}", node.module.replace('/', "::"), node.name)
    };
    let dw_id = escape_double_quoted(&dw.id);
    let nid = escape_double_quoted(&node.id);
    Ok(format!(
        "let __ket_actual = {fn_path}({});\nassert_eq!(__ket_actual, {expected_lit}, \"DataWitness {dw_id} mismatch on {nid}\");",
        rendered_args.join(", ")
    ))
}

/// Compile a language-agnostic [`DataWitness`] into an executable [`Witness`] targeting `node`.
///
/// Fails closed if `dw` has an empty ID, invalid JSON input/expected output, incompatible
/// object keys, or targets a language whose adapter cannot execute synthesized data witnesses.
pub fn compile_data_witness_for_node(
    node: &SemanticNode,
    witness_id: String,
    dw: &DataWitness,
) -> Result<Witness, String> {
    if dw.id.trim().is_empty() {
        return Err("DataWitness id must not be empty".to_string());
    }
    let input: Value = serde_json::from_str(dw.input_json.trim()).map_err(|e| {
        format!(
            "Invalid DataWitness '{}' inputJson for '{}': {e}",
            dw.id, node.id
        )
    })?;
    let expected: Value = serde_json::from_str(dw.expected_output_json.trim()).map_err(|e| {
        format!(
            "Invalid DataWitness '{}' expectedOutputJson for '{}': {e}",
            dw.id, node.id
        )
    })?;

    let code = match node.language.as_str() {
        "py" => compile_python_data_witness(node, dw, &input),
        "ts" | "svelte" => compile_ts_data_witness(node, dw, &input)?,
        "rs" => compile_rust_data_witness(node, dw, &input, &expected)?,
        other => {
            return Err(format!(
                "Cannot execute DataWitness '{}' for unsupported language '{other}' (node '{}')",
                dw.id, node.id
            ));
        }
    };

    Ok(Witness {
        id: witness_id,
        description: format!(
            "Migration DataWitness '{}' against {} ({})",
            dw.id, node.id, node.language
        ),
        code,
        target_nodes: vec![node.id.clone()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{Contract, NodeKind};

    fn sample_node(lang: &str, module: &str, name: &str, sig: &str, file_path: Option<&str>) -> SemanticNode {
        SemanticNode {
            id: format!("{lang}_fn_{module}_{name}"),
            module: module.into(),
            kind: NodeKind::Function,
            name: name.to_string(),
            language: lang.into(),
            file_path: file_path.map(ket_core::SharedStr::new),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: sig.to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: String::new(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    #[test]
    fn compiles_data_witness_for_py_ts_and_rs_and_fails_closed_on_invalid() {
        let dw = DataWitness {
            id: "dw_tax_100".to_string(),
            input_json: "[100]".to_string(),
            expected_output_json: "8".to_string(),
        };

        let py_node = sample_node("py", "pricing_py", "compute_tax", "def compute_tax(subtotal: int) -> int", Some("pricing_py.py"));
        let py_w = compile_data_witness_for_node(&py_node, "w_py".to_string(), &dw).unwrap();
        assert!(py_w.code.contains("from pricing_py import compute_tax as __ket_target"));
        assert!(py_w.code.contains("assert __ket_actual == __ket_expected"));

        let ts_node = sample_node("ts", "pricing", "computeTax", "export function computeTax(subtotal: number): number", Some("pricing.ts"));
        let ts_w = compile_data_witness_for_node(&ts_node, "w_ts".to_string(), &dw).unwrap();
        assert!(ts_w.code.contains("import { computeTax as __ket_target } from \"./pricing.ts\""));
        assert!(ts_w.code.contains("JSON.stringify(__ket_actual) !== JSON.stringify(__ket_expected)"));

        let rs_node = sample_node("rs", "pricing_rs", "compute_tax", "pub fn compute_tax(subtotal: i64) -> i64", Some("pricing_rs.rs"));
        let rs_w = compile_data_witness_for_node(&rs_node, "w_rs".to_string(), &dw).unwrap();
        assert!(rs_w.code.contains("crate::pricing_rs::compute_tax(100)"));
        assert!(rs_w.code.contains("assert_eq!(__ket_actual, 8"));

        let bad_json = DataWitness {
            id: "dw_bad".to_string(),
            input_json: "{not valid json".to_string(),
            expected_output_json: "8".to_string(),
        };
        assert!(compile_data_witness_for_node(&py_node, "w_bad".to_string(), &bad_json).is_err());

        let go_node = sample_node("go", "pricing", "ComputeTax", "func ComputeTax(subtotal int) int", Some("pricing.go"));
        assert!(compile_data_witness_for_node(&go_node, "w_go".to_string(), &dw).is_err());
    }
}
