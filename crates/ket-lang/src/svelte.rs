use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::tauri_bridge::extract_tauri_invoke_calls;
use crate::ts::{
    bind_ts_body, check_typescript, extract_ts_contract, parse_ts_with_oxc, run_ts_witnesses,
    ts_workspace, TypeScriptLanguageAdapter,
};
use crate::ts_scope::render_ts_node_capture_safe;
use ket_core::{
    render_contract_signature_normalized, render_node_body, render_span_indexed, resolve_template,
    Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId, NodeKind,
    ProjectedModule, SemanticGraph, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef, VerificationResult, VerificationTimings, Witness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

pub(crate) struct ParsedSvelteSfc {
    pub(crate) script_open_tag: String,
    pub(crate) script_content: String,
    pub(crate) markup: String,
    pub(crate) style_tag: Option<String>,
}

pub(crate) fn split_svelte_sfc(source: &str) -> ParsedSvelteSfc {
    let mut remainder = source.to_string();
    let mut script_open_tag = "<script lang=\"ts\">".to_string();
    let mut script_content = String::new();
    let mut style_tag = None;

    if let Some(s_start) = remainder.find("<script") {
        if let Some(gt_rel) = remainder[s_start..].find('>') {
            let tag_end = s_start + gt_rel + 1;
            if let Some(close_rel) = remainder[tag_end..].find("</script>") {
                let close_start = tag_end + close_rel;
                let close_end = close_start + "</script>".len();
                script_open_tag = remainder[s_start..tag_end].to_string();
                script_content = remainder[tag_end..close_start].trim().to_string();
                remainder.replace_range(s_start..close_end, "");
            }
        }
    }

    if let Some(st_start) = remainder.find("<style") {
        if let Some(close_rel) = remainder[st_start..].find("</style>") {
            let close_end = st_start + close_rel + "</style>".len();
            style_tag = Some(remainder[st_start..close_end].trim().to_string());
            remainder.replace_range(st_start..close_end, "");
        }
    }

    ParsedSvelteSfc {
        script_open_tag,
        script_content,
        markup: remainder.trim().to_string(),
        style_tag,
    }
}

fn bind_svelte_markup(
    markup: &str,
    local_ids: &BTreeMap<String, (NodeId, ModuleName, NodeKind)>,
) -> (Vec<SymbolSpanRef>, Vec<Edge>) {
    let bytes = markup.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut spans = Vec::new();
    let mut edge_seen = BTreeSet::new();
    let mut edges = Vec::new();
    let mut scopes: Vec<BTreeSet<String>> = Vec::new();

    while i < len {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(rel_end) = markup[i + 4..].find("-->") {
                i = i + 4 + rel_end + 3;
                continue;
            }
            break;
        }
        if bytes[i] == b'{' {
            let expr_start = i + 1;
            let mut depth = 1usize;
            let mut p = expr_start;
            while p < len && depth > 0 {
                let b = bytes[p];
                if b == b'"' || b == b'\'' || b == b'`' {
                    p += 1;
                    while p < len {
                        if bytes[p] == b'\\' {
                            p += 2;
                            continue;
                        }
                        if bytes[p] == b {
                            p += 1;
                            break;
                        }
                        p += 1;
                    }
                    continue;
                }
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                p += 1;
            }
            let expr_end = p;
            let expr = &markup[expr_start..expr_end];
            let trimmed = expr.trim_start();
            let trim_off = expr.len() - trimmed.len();

            if trimmed.starts_with("/each") || trimmed.starts_with("/await") {
                scopes.pop();
                i = (expr_end + 1).min(len);
                continue;
            }

            let mut scan_start = expr_start + trim_off;
            let mut scan_end = expr_end;
            let mut push_locals: Option<BTreeSet<String>> = None;

            if let Some(after_each) = trimmed.strip_prefix("#each") {
                let lead = expr_start + trim_off + "#each".len();
                if let Some(as_pos) = after_each.find(" as ") {
                    scan_start = lead;
                    scan_end = lead + as_pos;
                    let rhs = &after_each[as_pos + 4..];
                    let mut locals = BTreeSet::new();
                    for tok in rhs.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                        if !tok.is_empty() {
                            locals.insert(tok.to_string());
                        }
                    }
                    push_locals = Some(locals);
                }
            } else if let Some(rest) = trimmed
                .strip_prefix(":then")
                .or_else(|| trimmed.strip_prefix(":catch"))
            {
                let mut locals = BTreeSet::new();
                for tok in rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !tok.is_empty() {
                        locals.insert(tok.to_string());
                    }
                }
                scopes.pop();
                scopes.push(locals);
                i = (expr_end + 1).min(len);
                continue;
            } else if let Some(prefix) = ["#if", ":else if", "#await", "#key", "@html", "@const"]
                .iter()
                .find(|p| trimmed.starts_with(**p))
            {
                if *prefix == "#await" {
                    push_locals = Some(BTreeSet::new());
                }
                scan_start = expr_start + trim_off + prefix.len();
            } else if trimmed.starts_with('/') || trimmed.starts_with(':') {
                i = (expr_end + 1).min(len);
                continue;
            }

            let mut j = scan_start;
            while j < scan_end {
                let b = bytes[j];
                if b == b'"' || b == b'\'' || b == b'`' {
                    j += 1;
                    while j < scan_end {
                        if bytes[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if bytes[j] == b {
                            j += 1;
                            break;
                        }
                        j += 1;
                    }
                    continue;
                }
                if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                    let id_start = j;
                    j += 1;
                    while j < scan_end
                        && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'$')
                    {
                        j += 1;
                    }
                    let ident = &markup[id_start..j];
                    let prev_non_ws = markup[scan_start..id_start].trim_end().as_bytes().last().copied();
                    let is_prop = prev_non_ws == Some(b'.');
                    let shadowed = scopes.iter().rev().any(|s| s.contains(ident));
                    if !is_prop && !shadowed {
                        if let Some((sym_id, _, _)) = local_ids.get(ident) {
                            spans.push(SymbolSpanRef {
                                start: id_start,
                                end: j,
                                target: SymbolRefTarget::Node {
                                    node_id: sym_id.clone(),
                                },
                                kind: SymbolSpanKind::MarkupExpression,
                                binding_mode: SpanBindingMode::Direct,
                            });
                            if edge_seen.insert(sym_id.clone()) {
                                edges.push(Edge {
                                    to: sym_id.clone(),
                                    kind: EdgeKind::Reads,
                                });
                            }
                        }
                    }
                    continue;
                }
                j += 1;
            }

            if let Some(locals) = push_locals {
                scopes.push(locals);
            }
            i = (expr_end + 1).min(len);
            continue;
        }
        i += 1;
    }

    (spans, edges)
}

fn rel_posix(root: &Path, abs: &Path) -> String {
    abs.strip_prefix(root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

fn file_to_svelte_mod(root: &Path, abs: &Path) -> ModuleName {
    let rel = rel_posix(root, abs);
    let stem = rel.strip_suffix(".svelte").unwrap_or(&rel);
    let clean: String = stem
        .replace('/', "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("svelte__{clean}")
}

#[derive(Debug, Default)]
pub struct SvelteLanguageAdapter;

impl LanguageAdapter for SvelteLanguageAdapter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "svelte"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".svelte"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = Vec::new();

        for abs in files {
            let rel = rel_posix(source_dir, abs);
            let module = file_to_svelte_mod(source_dir, abs);
            modules.push(module.clone());

            let raw = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            let sfc = split_svelte_sfc(&raw);
            let parsed = parse_ts_with_oxc("__svelte__.ts", &sfc.script_content);

            let external_imports: Vec<ExternalImport> = parsed
                .imports
                .iter()
                .map(|imp| ExternalImport {
                    specifier: imp.specifier.clone(),
                    clause: imp.clause.clone(),
                    is_type_only: imp.is_type_only,
                })
                .collect();

            if !external_imports.is_empty() {
                nodes.push(SemanticNode {
                    id: format!("sv_imports_{module}"),
                    module: module.clone(),
                    kind: NodeKind::Statement,
                    name: "__svelte_imports__".to_string(),
                    language: "svelte".to_string(),
                    file_path: Some(rel.clone()),
                    directive: Some(sfc.script_open_tag.clone()),
                    order_rank: Some(0),
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: false,
                    is_default_export: false,
                    contract: Contract {
                        signature: "svelte:imports".to_string(),
                        behavior_tags: vec!["svelte_imports".to_string()],
                        signature_spans: vec![],
                    },
                    body: String::new(),
                    edges: vec![],
                    external_imports,
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                });
            }

            let mut local_ids: BTreeMap<String, (NodeId, ModuleName, NodeKind)> = BTreeMap::new();
            for d in &parsed.decls {
                let prefix = match d.kind {
                    NodeKind::Type => "ty",
                    NodeKind::Const => "const",
                    NodeKind::Class => "cls",
                    _ => "fn",
                };
                let id = format!("sv_{prefix}_{module}_{}", d.name);
                local_ids.insert(d.name.clone(), (id, module.clone(), d.kind.clone()));
            }

            for d in parsed.decls {
                let (self_id, _, _) = local_ids[&d.name].clone();
                let (symbol_spans, edges, _) =
                    bind_ts_body(&d.text, &self_id, &d.name, |ident| local_ids.get(ident).cloned());
                total_edges += edges.len();

                let contract = extract_ts_contract(&d.kind, &d.text, &symbol_spans, vec![]);
                nodes.push(SemanticNode {
                    id: self_id,
                    module: module.clone(),
                    kind: d.kind,
                    name: d.name,
                    language: "svelte".to_string(),
                    file_path: Some(rel.clone()),
                    directive: Some(sfc.script_open_tag.clone()),
                    order_rank: Some(d.order_rank),
                    leading_trivia: d.leading_trivia,
                    previous_names: vec![],
                    exported: d.exported,
                    is_default_export: d.is_default_export,
                    contract,
                    body: d.text,
                    edges,
                    external_imports: vec![],
                    symbol_spans,
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                });
            }

            if !sfc.markup.is_empty() {
                let (markup_spans, markup_edges) = bind_svelte_markup(&sfc.markup, &local_ids);
                total_edges += markup_edges.len();
                nodes.push(SemanticNode {
                    id: format!("sv_markup_{module}"),
                    module: module.clone(),
                    kind: NodeKind::Statement,
                    name: "__svelte_markup__".to_string(),
                    language: "svelte".to_string(),
                    file_path: Some(rel.clone()),
                    directive: Some(sfc.script_open_tag.clone()),
                    order_rank: Some(100_000),
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: false,
                    is_default_export: false,
                    contract: Contract {
                        signature: "svelte:markup".to_string(),
                        behavior_tags: vec!["svelte_markup".to_string()],
                        signature_spans: vec![],
                    },
                    body: sfc.markup,
                    edges: markup_edges,
                    external_imports: vec![],
                    symbol_spans: markup_spans,
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                });
            }

            if let Some(style) = sfc.style_tag {
                nodes.push(SemanticNode {
                    id: format!("sv_style_{module}"),
                    module,
                    kind: NodeKind::Statement,
                    name: "__svelte_style__".to_string(),
                    language: "svelte".to_string(),
                    file_path: Some(rel),
                    directive: Some(sfc.script_open_tag.clone()),
                    order_rank: Some(200_000),
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: false,
                    is_default_export: false,
                    contract: Contract {
                        signature: "svelte:style".to_string(),
                        behavior_tags: vec!["svelte_style".to_string()],
                        signature_spans: vec![],
                    },
                    body: style,
                    edges: vec![],
                    external_imports: vec![],
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                });
            }
        }

        let graph = SemanticGraph::new(nodes).with_project_root(source_dir);
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            graph,
            files_ingested: files.len(),
            assets_ingested: 0,
            edges_resolved: total_edges,
            modules,
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        let parsed = parse_ts_with_oxc("__svelte_edit__.ts", &input.code);
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols = Vec::new();

        for d in parsed.decls {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    graph
                        .find_by_module_and_name(&input.module, &d.name)
                        .filter(|n| n.language == "svelte")
                });

            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let prefix = match d.kind {
                    NodeKind::Type => "sv_ty",
                    NodeKind::Const => "sv_const",
                    NodeKind::Class => "sv_cls",
                    _ => "sv_fn",
                };
                graph.allocate_deterministic_id(prefix, &input.module, &d.name)
            };

            let (symbol_spans, mut edges, bound) =
                bind_ts_body(&d.text, &node_id, &d.name, |ident| {
                    let candidates = graph.find_by_name(ident);
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|n| {
                            (n.language == "svelte" || n.language == "ts")
                                && n.kind != NodeKind::Statement
                                && n.module == input.module
                        })
                        .or_else(|| {
                            candidates.into_iter().find(|n| {
                                (n.language == "svelte" || n.language == "ts")
                                    && n.kind != NodeKind::Statement
                            })
                        });
                    chosen.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()))
                });

            for b in bound {
                if let Ok(a) = graph.assume_contract(&b.resolved_node_id) {
                    assumes.push(a);
                }
                bound_symbols.push(b);
            }

            for cmd in extract_tauri_invoke_calls(&d.text) {
                if let Some(tauri_node) = graph
                    .find_by_name(&cmd)
                    .into_iter()
                    .find(|n| n.kind == NodeKind::TauriCommand)
                {
                    if !edges
                        .iter()
                        .any(|e| e.to == tauri_node.id && e.kind == EdgeKind::UsesResource)
                    {
                        edges.push(Edge {
                            to: tauri_node.id.clone(),
                            kind: EdgeKind::UsesResource,
                        });
                    }
                    if let Ok(a) = graph.assume_contract(&tauri_node.id) {
                        if !assumes.contains(&a) {
                            assumes.push(a);
                        }
                    }
                    bound_symbols.push(BoundSymbol {
                        identifier: format!("invoke(\"{cmd}\")"),
                        resolved_node_id: tauri_node.id.clone(),
                        resolved_module: tauri_node.module.clone(),
                        edge_kind: EdgeKind::UsesResource,
                    });
                }
            }

            let (poly_edges, poly_assumes, poly_bound) =
                crate::contracts::bind_polyglot_resource_refs(
                    graph,
                    &d.name,
                    &d.text,
                    d.leading_trivia.as_deref(),
                );
            for pe in poly_edges {
                if !edges.iter().any(|e| e.to == pe.to && e.kind == pe.kind) {
                    edges.push(pe);
                }
            }
            for pa in poly_assumes {
                if !assumes.contains(&pa) {
                    assumes.push(pa);
                }
            }
            bound_symbols.extend(poly_bound);

            let new_contract = extract_ts_contract(
                &d.kind,
                &d.text,
                &symbol_spans,
                if let Some(ex) = existing {
                    if input.behavior_tags.is_empty() {
                        ex.contract.behavior_tags.clone()
                    } else {
                        input.behavior_tags.clone()
                    }
                } else {
                    input.behavior_tags.clone()
                },
            );

            if let Some(ex) = existing {
                let renamed = ex.name != d.name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: d.name.clone(),
                    });
                }
                let old_sig = render_contract_signature_normalized(
                    &ex.contract,
                    graph,
                    "__ket_self__",
                    ex.is_span_indexed(),
                )
                .unwrap_or_else(|_| ex.contract.signature.clone());
                let new_sig = render_contract_signature_normalized(
                    &new_contract,
                    graph,
                    "__ket_self__",
                    true,
                )
                .unwrap_or_else(|_| new_contract.signature.clone());
                let old_body_norm = if ex.is_span_indexed() {
                    render_span_indexed(&ex.body, &ex.symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| ex.body.clone())
                } else {
                    let mut norm = ex.clone();
                    norm.name = "__ket_self__".to_string();
                    resolve_template(&ex.body, graph, Some(&norm))
                        .unwrap_or_else(|_| ex.body.clone())
                };
                let new_body_norm =
                    render_span_indexed(&d.text, &symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| d.text.clone());
                let body_changed = old_body_norm.split_whitespace().collect::<Vec<_>>()
                    != new_body_norm.split_whitespace().collect::<Vec<_>>()
                    || ex.edges != edges;
                let sig_changed = old_sig.split_whitespace().collect::<Vec<_>>()
                    != new_sig.split_whitespace().collect::<Vec<_>>();
                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body: d.text,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: d.text,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                }
            } else {
                let sibling = graph
                    .get_nodes_by_module(&input.module)
                    .into_iter()
                    .find(|n| n.language == "svelte");
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: input.module.clone(),
                        kind: d.kind,
                        name: d.name,
                        language: "svelte".to_string(),
                        file_path: sibling.and_then(|s| s.file_path.clone()),
                        directive: sibling
                            .and_then(|s| s.directive.clone())
                            .or_else(|| Some("<script lang=\"ts\">".to_string())),
                        order_rank: None,
                        leading_trivia: d.leading_trivia,
                        previous_names: vec![],
                        exported: d.exported,
                        is_default_export: d.is_default_export,
                        contract: new_contract,
                        body: d.text,
                        edges,
                        external_imports: vec![],
                        symbol_spans,
                        span_indexed: true,
                        assumptions: vec![],
                        blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    },
                });
            }
        }

        Ok(LanguageBindResult {
            ops,
            assumes,
            bound_symbols,
        })
    }

    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
        let modules: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
        self.project_modules(graph, &modules)
    }

    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut out = Vec::new();
        for module in modules {
            let mut sv_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "svelte" && !n.is_opaque_scope())
                .collect();
            if sv_nodes.is_empty() {
                continue;
            }
            if sv_nodes.iter().all(|n| n.is_body_only()) {
                if let Some(stub_mod) =
                    crate::stubs::project_contract_stub_module(graph, module, "svelte")?
                {
                    out.push(stub_mod);
                }
                continue;
            }
            sv_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

            let script_nodes: Vec<&SemanticNode> = sv_nodes
                .iter()
                .copied()
                .filter(|n| {
                    !matches!(
                        n.name.as_str(),
                        "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                    )
                })
                .collect();
            let markup_node = sv_nodes
                .iter()
                .copied()
                .find(|n| n.name == "__svelte_markup__" && !n.is_body_only());
            let style_node = sv_nodes
                .iter()
                .copied()
                .find(|n| n.name == "__svelte_style__" && !n.is_body_only());
            let open_tag = sv_nodes
                .iter()
                .find_map(|n| n.directive.clone())
                .unwrap_or_else(|| "<script lang=\"ts\">".to_string());
            let exact_path = sv_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("{module}.svelte"));

            let mut generated_imports = Vec::new();
            let mut import_seen = BTreeSet::new();
            for n in &sv_nodes {
                for ei in &n.external_imports {
                    let line = if ei.is_type_only {
                        format!("import type {} from \"{}\";", ei.clause, ei.specifier)
                    } else {
                        format!("import {} from \"{}\";", ei.clause, ei.specifier)
                    };
                    if import_seen.insert(line.clone()) {
                        generated_imports.push(line);
                    }
                }
            }

            let mut script_lines = Vec::new();
            if !generated_imports.is_empty() {
                script_lines.push(generated_imports.join("\n"));
            }
            for n in &script_nodes {
                let rendered = if n.is_body_only() {
                    crate::stubs::render_node_contract_stub(n, graph)?
                } else {
                    render_ts_node_capture_safe(n, graph)?
                };
                let trimmed = rendered.trim();
                if let Some(trivia) = n.leading_trivia.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    if trimmed.is_empty() {
                        script_lines.push(trivia.to_string());
                    } else {
                        script_lines.push(format!("{trivia}\n{trimmed}"));
                    }
                } else if !trimmed.is_empty() {
                    script_lines.push(trimmed.to_string());
                }
            }

            let mut sections = Vec::new();
            if !script_lines.is_empty() {
                sections.push(format!(
                    "{open_tag}\n{}\n</script>",
                    script_lines.join("\n\n")
                ));
            }
            if let Some(mn) = markup_node {
                sections.push(render_node_body(mn, graph)?.trim().to_string());
            }
            if let Some(sn) = style_node {
                sections.push(render_node_body(sn, graph)?.trim().to_string());
            }

            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: format!("{module}.svelte"),
                file_path: Some(exact_path),
                generated_imports,
                code: format!("{}\n", sections.join("\n\n")),
            });
        }
        Ok(out)
    }

    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest = crate::files::write_output_file(
                out_dir,
                m.file_path.as_deref().unwrap_or(&m.file_name),
                &m.code,
            )?;
            written.push(dest.to_string_lossy().to_string());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(graph, witnesses, &crate::SandboxPolicy::default())
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        if projected.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: 0.0,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: 0.0,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }
        let mut scripts = Vec::new();
        for mut module in projected {
            let script = split_svelte_sfc(&module.code).script_content;
            if !script.is_empty() {
                let path = module.file_path.as_deref().unwrap_or(&module.file_name);
                module.file_path = Some(format!("{path}.ts"));
                module.code = script;
                scripts.push(module);
            }
        }
        let mut modules = TypeScriptLanguageAdapter.project(graph)?;
        modules.extend(scripts.iter().cloned());
        let workspace = ts_workspace(graph, &modules)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let (type_errors, compiler_telemetry) = if scripts.is_empty() {
            (vec![], None)
        } else {
            check_typescript(graph, &workspace, &scripts, true, policy)?
        };
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
        let t_wit = Instant::now();
        let wit_policy = workspace.policy_with_deps(policy);
        let witness_results = if type_errors.is_empty() {
            run_ts_witnesses(
                graph,
                &workspace.sources,
                &scripts,
                witnesses,
                "svelte",
                &wit_policy,
            )?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sandbox = crate::merge_sandbox_telemetry(
            compiler_telemetry,
            crate::aggregate_sandbox_telemetry(&witness_results),
        );
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}
