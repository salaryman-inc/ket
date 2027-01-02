//! Compilable contract-stub projection for `ConfidentialityMode::BodyOnly` and
//! read-restricted modules across TypeScript/Svelte (`.d.ts`), Python (`.pyi`), and Rust (`unimplemented!()`).

use ket_core::{
    render_contract_signature_meta, Contract, NodeKind, ProjectedModule, SemanticGraph,
    SemanticNode, SemanticNodeMeta,
};
use std::collections::{BTreeMap, BTreeSet};

/// Rewrite a source path to its corresponding contract-stub path for unauthorized lenses.
///
/// - TypeScript/TSX (`foo.ts`, `foo.tsx`) -> `foo.d.ts`
/// - Svelte (`Foo.svelte`) -> `Foo.svelte.d.ts`
/// - Python (`foo.py`) -> `foo.pyi`
/// - Rust (`foo.rs`) -> `foo.rs` (kept as `.rs` with `unimplemented!()` bodies for `cargo check`)
pub fn contract_stub_file_path(lang: &str, original_path: &str) -> String {
    match lang {
        "ts" | "tsx" => {
            if original_path.ends_with(".d.ts") {
                original_path.to_string()
            } else if let Some(stem) = original_path
                .strip_suffix(".tsx")
                .or_else(|| original_path.strip_suffix(".ts"))
            {
                format!("{stem}.d.ts")
            } else {
                format!("{original_path}.d.ts")
            }
        }
        "svelte" => {
            if original_path.ends_with(".d.ts") {
                original_path.to_string()
            } else {
                format!("{original_path}.d.ts")
            }
        }
        "py" => {
            if std::path::Path::new(original_path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pyi"))
            {
                original_path.to_string()
            } else if let Some(stem) = original_path.strip_suffix(".py") {
                format!("{stem}.pyi")
            } else {
                format!("{original_path}.pyi")
            }
        }
        _ => original_path.to_string(),
    }
}

/// Strip `.ts`/`.tsx`/`.d.ts` suffix from a relative import specifier when targeting a `.d.ts` stub
/// so `tsc --noEmit` resolves the declaration file cleanly.
pub fn stub_ts_import_specifier(specifier: &str) -> String {
    specifier
        .strip_suffix(".d.ts")
        .or_else(|| specifier.strip_suffix(".tsx"))
        .or_else(|| specifier.strip_suffix(".ts"))
        .unwrap_or(specifier)
        .to_string()
}

fn render_ts_contract_stub_parts(
    name: &str,
    kind: &NodeKind,
    exported: bool,
    contract: &Contract,
    span_indexed: bool,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if matches!(
        name,
        "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
    ) {
        return Ok(String::new());
    }
    let raw_sig = render_contract_signature_meta(contract, graph, Some(name), span_indexed)?;
    let sig = raw_sig.trim();
    if sig.is_empty() {
        return Ok(String::new());
    }
    match kind {
        NodeKind::Function => {
            let without_brace = sig.trim_end_matches('{').trim_end();
            let mut normalized = without_brace.to_string();
            if let Some(rest) = normalized.strip_prefix("export default ") {
                let trimmed = rest.trim_start();
                let cleaned = trimmed.strip_prefix("async ").unwrap_or(trimmed);
                if cleaned.starts_with("declare ") {
                    normalized = format!("export default {cleaned}");
                } else {
                    normalized = format!("export default declare {cleaned}");
                }
            } else if let Some(rest) = normalized.strip_prefix("export ") {
                let trimmed = rest.trim_start();
                let cleaned = trimmed.strip_prefix("async ").unwrap_or(trimmed);
                if cleaned.starts_with("declare ") {
                    normalized = format!("export {cleaned}");
                } else {
                    normalized = format!("export declare {cleaned}");
                }
            } else {
                let cleaned = normalized
                    .strip_prefix("async ")
                    .unwrap_or(normalized.as_str());
                let prefix = if exported { "export " } else { "" };
                if cleaned.starts_with("declare ") {
                    normalized = format!("{prefix}{cleaned}");
                } else {
                    normalized = format!("{prefix}declare {cleaned}");
                }
            }
            if !normalized.ends_with(';') {
                normalized.push(';');
            }
            Ok(normalized)
        }
        NodeKind::Type => {
            let mut out = sig.to_string();
            if out.starts_with("export enum ") {
                out = out.replacen("export enum ", "export declare enum ", 1);
            } else if out.starts_with("enum ") {
                out = if exported {
                    out.replacen("enum ", "export declare enum ", 1)
                } else {
                    out.replacen("enum ", "declare enum ", 1)
                };
            } else if exported && !out.starts_with("export ") {
                out = format!("export {out}");
            }
            if !out.ends_with('}') && !out.ends_with(';') {
                out.push(';');
            }
            Ok(out)
        }
        NodeKind::Class => {
            let header = sig
                .split('{')
                .next()
                .map_or(sig, str::trim)
                .trim_end_matches(';')
                .trim();
            let out = if let Some(rest) = header.strip_prefix("export ") {
                if rest.starts_with("declare ") {
                    format!("export {rest} {{}}")
                } else {
                    format!("export declare {rest} {{}}")
                }
            } else if exported {
                if header.starts_with("declare ") {
                    format!("export {header} {{}}")
                } else {
                    format!("export declare {header} {{}}")
                }
            } else if header.starts_with("declare ") {
                format!("{header} {{}}")
            } else {
                format!("declare {header} {{}}")
            };
            Ok(out)
        }
        NodeKind::Const => {
            let lhs = sig.split('=').next().map_or(sig, str::trim);
            let mut decl = lhs.trim_end_matches(';').trim().to_string();
            if !decl.contains(':') {
                decl.push_str(": unknown");
            }
            let out = if let Some(rest) = decl.strip_prefix("export ") {
                if rest.starts_with("declare ") {
                    format!("export {rest};")
                } else {
                    format!("export declare {rest};")
                }
            } else if exported {
                if decl.starts_with("declare ") {
                    format!("export {decl};")
                } else {
                    format!("export declare {decl};")
                }
            } else if decl.starts_with("declare ") {
                format!("{decl};")
            } else {
                format!("declare {decl};")
            };
            Ok(out)
        }
        _ => Ok(String::new()),
    }
}

fn render_py_contract_stub_parts(
    name: &str,
    kind: &NodeKind,
    contract: &Contract,
    span_indexed: bool,
    graph: &SemanticGraph,
) -> Result<String, String> {
    let raw_sig = render_contract_signature_meta(contract, graph, Some(name), span_indexed)?;
    let sig = raw_sig.trim();
    if sig.is_empty() {
        return Ok(String::new());
    }
    match kind {
        NodeKind::Function | NodeKind::Class => {
            let header = if sig.ends_with(':') {
                sig.to_string()
            } else {
                format!("{sig}:")
            };
            Ok(format!("{header} ..."))
        }
        NodeKind::Const | NodeKind::Type => {
            let lhs = sig.split('=').next().map_or(sig, str::trim);
            if lhs.contains(':') {
                Ok(format!("{lhs} = ..."))
            } else {
                Ok(format!("{lhs}: object = ..."))
            }
        }
        _ => Ok(String::new()),
    }
}

fn rust_default_const_value(ty: &str) -> &'static str {
    match ty.trim() {
        "bool" => "false",
        "f32" | "f64" => "0.0",
        "&str" | "&'static str" => "\"\"",
        "char" => "'\\0'",
        _ => "0",
    }
}

fn render_rust_contract_stub_parts(
    name: &str,
    kind: &NodeKind,
    contract: &Contract,
    span_indexed: bool,
    graph: &SemanticGraph,
) -> Result<String, String> {
    let raw_sig = render_contract_signature_meta(contract, graph, Some(name), span_indexed)?;
    let sig = raw_sig.trim();
    if sig.is_empty() {
        return Ok(String::new());
    }
    match kind {
        NodeKind::Function => {
            let header = sig.trim_end_matches('{').trim_end_matches(';').trim();
            let needs_tauri_attr = contract
                .behavior_tags
                .iter()
                .any(|t| t == "tauri_command")
                && !header.contains("#[tauri::command]");
            let attr_prefix = if needs_tauri_attr {
                "#[tauri::command]\n"
            } else {
                ""
            };
            Ok(format!(
                "#[allow(unused_variables, dead_code)]\n{attr_prefix}{header} {{\n    unimplemented!(\"ket:encrypted\")\n}}"
            ))
        }
        NodeKind::Type => {
            let trimmed = sig.trim();
            if trimmed.ends_with('}') || trimmed.ends_with(';') {
                Ok(trimmed.to_string())
            } else if trimmed.contains("trait ") || trimmed.contains("struct ") || trimmed.contains("enum ") {
                Ok(format!("{trimmed} {{}}"))
            } else {
                Ok(format!("{trimmed};"))
            }
        }
        NodeKind::Const => {
            let lhs = sig.split('=').next().map_or(sig, str::trim).trim_end_matches(';');
            let default_val = lhs
                .rsplit_once(':')
                .map_or("0", |(_, ty)| rust_default_const_value(ty));
            Ok(format!("#[allow(dead_code)]\n{lhs} = {default_val};"))
        }
        _ => Ok(String::new()),
    }
}

/// Render a compilable interface stub for a single `BodyOnly` or read-restricted [`SemanticNode`].
///
/// Guarantees that encrypted or restricted implementation bodies are never exposed.
pub fn render_node_contract_stub(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if node.is_opaque_scope() {
        return Ok(String::new());
    }
    if node.kind.is_secret() {
        return Ok(node
            .secret_metadata
            .as_deref()
            .map_or_else(
                || format!("{}=<REDACTED>", node.name),
                ket_core::SecretMetadata::redacted_schema_view,
            ));
    }
    match node.language.as_str() {
        "ts" | "tsx" | "svelte" => render_ts_contract_stub_parts(
            &node.name,
            &node.kind,
            node.exported,
            &node.contract,
            node.is_span_indexed(),
            graph,
        ),
        "py" => render_py_contract_stub_parts(
            &node.name,
            &node.kind,
            &node.contract,
            node.is_span_indexed(),
            graph,
        ),
        "rs" => render_rust_contract_stub_parts(
            &node.name,
            &node.kind,
            &node.contract,
            node.is_span_indexed(),
            graph,
        ),
        _ => render_contract_signature_meta(
            &node.contract,
            graph,
            Some(&node.name),
            node.is_span_indexed(),
        ),
    }
}

/// Render a compilable interface stub directly from lightweight [`SemanticNodeMeta`] without
/// decoding heavy node bodies.
pub fn render_node_meta_contract_stub(
    meta: &SemanticNodeMeta,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if meta.is_opaque_scope() {
        return Ok(String::new());
    }
    if meta.kind.is_secret() {
        return Ok(meta
            .secret_meta
            .as_deref()
            .map_or_else(
                || format!("{}=<REDACTED>", meta.name),
                ket_core::SecretMetaSummary::redacted_schema_view,
            ));
    }
    match meta.language.as_str() {
        "ts" | "tsx" | "svelte" => render_ts_contract_stub_parts(
            &meta.name,
            &meta.kind,
            meta.exported,
            &meta.contract,
            meta.is_span_indexed(),
            graph,
        ),
        "py" => render_py_contract_stub_parts(
            &meta.name,
            &meta.kind,
            &meta.contract,
            meta.is_span_indexed(),
            graph,
        ),
        "rs" => render_rust_contract_stub_parts(
            &meta.name,
            &meta.kind,
            &meta.contract,
            meta.is_span_indexed(),
            graph,
        ),
        _ => render_contract_signature_meta(
            &meta.contract,
            graph,
            Some(&meta.name),
            meta.is_span_indexed(),
        ),
    }
}

/// Project a specific source file's nodes as a compilable contract stub (`ProjectedModule`)
/// suitable for unauthorized lenses and caller-side type checking.
pub fn project_contract_stub_module_for_nodes(
    graph: &SemanticGraph,
    module: &str,
    lang: &str,
    original_path: &str,
    raw_nodes: &[&SemanticNode],
) -> Result<Option<ProjectedModule>, String> {
    if raw_nodes.is_empty() {
        return Ok(None);
    }
    let mut nodes: Vec<&SemanticNode> = raw_nodes.to_vec();
    if lang == "ts" || lang == "tsx" {
        nodes = graph.order_module_nodes(&nodes);
    } else {
        nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));
    }

    let stub_path = contract_stub_file_path(lang, original_path);

    let mut generated_imports = Vec::new();
    let mut seen_imports = BTreeSet::new();
    if lang == "ts" || lang == "tsx" || lang == "svelte" {
        let mut by_spec: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for n in &nodes {
            for e in &n.edges {
                if let Some(target) = graph.get_node_meta(&e.to) {
                    if (target.language == "ts" || target.language == "tsx")
                        && target.module != module
                        && target.kind == NodeKind::Type
                        && !target.is_opaque_scope()
                    {
                        let target_fp = target
                            .file_path
                            .as_deref()
                            .map_or_else(|| format!("{}.ts", target.module), str::to_owned);
                        let rel = relative_path_between(&stub_path, &target_fp);
                        let spec = stub_ts_import_specifier(&rel);
                        by_spec.entry(spec).or_default().insert(target.name.clone());
                    }
                }
            }
            for ei in &n.external_imports {
                if ei.is_type_only {
                    let line = format!("import type {} from \"{}\";", ei.clause, ei.specifier);
                    if seen_imports.insert(line.clone()) {
                        generated_imports.push(line);
                    }
                }
            }
        }
        for (spec, types) in by_spec {
            let list: Vec<String> = types.into_iter().collect();
            let line = format!("import type {{ {} }} from \"{spec}\";", list.join(", "));
            if seen_imports.insert(line.clone()) {
                generated_imports.push(line);
            }
        }
    } else if lang == "rs" {
        for n in &nodes {
            for e in &n.edges {
                if let Some(target) = graph.get_node_meta(&e.to) {
                    if target.language == "rs"
                        && target.module != module
                        && target.kind == NodeKind::Type
                        && !target.is_opaque_scope()
                    {
                        let rust_mod = target
                            .module
                            .rsplit_once("__src__")
                            .map_or(target.module.as_str(), |(_, name)| name)
                            .replace("__", "::");
                        let line = format!("use crate::{rust_mod}::{};", target.name);
                        if seen_imports.insert(line.clone()) {
                            generated_imports.push(line);
                        }
                    }
                }
            }
            for ei in &n.external_imports {
                if seen_imports.insert(ei.clause.as_str().to_owned()) {
                    generated_imports.push(ei.clause.as_str().to_owned());
                }
            }
        }
    } else if lang == "py" {
        for n in &nodes {
            for ei in &n.external_imports {
                let line = if ei.clause.is_empty() {
                    format!("import {}", ei.specifier)
                } else {
                    format!("from {} import {}", ei.specifier, ei.clause)
                };
                if seen_imports.insert(line.clone()) {
                    generated_imports.push(line);
                }
            }
        }
    }

    let mut sections = Vec::new();
    if !generated_imports.is_empty() {
        sections.push(generated_imports.join("\n"));
    }
    for n in &nodes {
        let stub = render_node_contract_stub(n, graph)?;
        let trimmed = stub.trim();
        if !trimmed.is_empty() {
            sections.push(trimmed.to_string());
        }
    }
    if sections.is_empty() {
        return Ok(None);
    }

    let file_name = stub_path
        .rsplit('/')
        .next()
        .unwrap_or(&stub_path)
        .to_string();
    Ok(Some(ProjectedModule {
        module_name: module.to_string(),
        file_name,
        file_path: Some(stub_path),
        generated_imports,
        code: format!("{}\n", sections.join("\n\n")),
    }))
}

/// Project all distinct source files sharing `(module, lang)` as compilable contract stubs.
pub fn project_contract_stub_modules(
    graph: &SemanticGraph,
    module: &str,
    lang: &str,
) -> Result<Vec<ProjectedModule>, String> {
    let nodes: Vec<&SemanticNode> = graph
        .get_nodes_by_module(module)
        .into_iter()
        .filter(|n| {
            n.language == lang
                && n.kind != NodeKind::Asset
                && !n.kind.is_polyglot_resource()
                && !n.kind.is_secret()
                && !n.is_opaque_scope()
        })
        .collect();
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let default_path = match lang {
        "ts" | "tsx" => format!("{}.ts", module.replace("__", "/")),
        "svelte" => format!("{}.svelte", module.replace("__", "/")),
        "py" => format!("{}.py", module.replace("__", "/")),
        "rs" => format!("src/{module}.rs"),
        _ => format!("{module}.{lang}"),
    };
    let mut out = Vec::new();
    for (original_path, group_nodes) in
        crate::registry::group_module_nodes_by_path(&nodes, || default_path)
    {
        if let Some(projected) =
            project_contract_stub_module_for_nodes(graph, module, lang, &original_path, &group_nodes)?
        {
            out.push(projected);
        }
    }
    Ok(out)
}

/// Project an entire module as a compilable contract stub (`ProjectedModule`) suitable for
/// unauthorized lenses and caller-side type checking.
pub fn project_contract_stub_module(
    graph: &SemanticGraph,
    module: &str,
    lang: &str,
) -> Result<Option<ProjectedModule>, String> {
    Ok(project_contract_stub_modules(graph, module, lang)?
        .into_iter()
        .next())
}

fn relative_path_between(from_file_path: &str, to_file_path: &str) -> String {
    let from_parts: Vec<&str> = from_file_path.split('/').collect();
    let to_parts: Vec<&str> = to_file_path.split('/').collect();
    let from_dir = &from_parts[..from_parts.len().saturating_sub(1)];
    let to_dir = &to_parts[..to_parts.len().saturating_sub(1)];
    let to_file = to_parts.last().copied().unwrap_or(to_file_path);

    let mut common = 0;
    while common < from_dir.len() && common < to_dir.len() && from_dir[common] == to_dir[common] {
        common += 1;
    }
    let ups = from_dir.len() - common;
    let mut rel = Vec::new();
    if ups == 0 {
        rel.push(".");
    } else {
        rel.resize(ups, "..");
    }
    for seg in &to_dir[common..] {
        rel.push(seg);
    }
    rel.push(to_file);
    rel.join("/")
}
