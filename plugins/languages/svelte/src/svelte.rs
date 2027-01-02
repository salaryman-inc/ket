use ket_core::{
    render_contract_signature_normalized, render_node_body, render_span_indexed, resolve_template,
    Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId, NodeKind,
    ProjectedModule, SemanticGraph, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use ket_lang::registry::{
    BoundSymbol, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use ket_lang::tauri_bridge::extract_tauri_invoke_calls;
use ket_lang_ts::ts::{bind_ts_body, extract_ts_contract, parse_ts_with_oxc};
use ket_lang_ts::ts_scope::render_ts_node_capture_safe;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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
                        && (bytes[j].is_ascii_alphanumeric()
                            || bytes[j] == b'_'
                            || bytes[j] == b'$')
                    {
                        j += 1;
                    }
                    let ident = &markup[id_start..j];
                    let prev_non_ws = markup[scan_start..id_start]
                        .trim_end()
                        .as_bytes()
                        .last()
                        .copied();
                    let is_prop = prev_non_ws == Some(b'.');
                    let shadowed = scopes.iter().rev().any(|s| s.contains(ident));
                    if !is_prop && !shadowed {
                        if let Some((sym_id, _, _)) = local_ids.get(ident) {
                            let shared_id = ket_core::SharedStr::new(sym_id);
                            spans.push(SymbolSpanRef {
                                start: id_start,
                                end: j,
                                target: SymbolRefTarget::Node {
                                    node_id: shared_id.clone(),
                                },
                                kind: SymbolSpanKind::MarkupExpression,
                                binding_mode: SpanBindingMode::Direct,
                            });
                            if edge_seen.insert(sym_id.clone()) {
                                edges.push(Edge {
                                    to: shared_id,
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

fn parse_svelte_file(
    source_dir: &Path,
    abs: &Path,
    raw: &str,
    used_ids: &mut BTreeSet<NodeId>,
) -> Vec<SemanticNode> {
    let mut alloc_id = |base: String| {
        if used_ids.insert(base.clone()) {
            return base;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base}__{suffix}");
            if used_ids.insert(candidate.clone()) {
                return candidate;
            }
            suffix += 1;
        }
    };

    let rel = rel_posix(source_dir, abs);
    let module = file_to_svelte_mod(source_dir, abs);
    let sfc = split_svelte_sfc(raw);
    let parsed = parse_ts_with_oxc("__svelte__.ts", &sfc.script_content);
    let mut nodes = Vec::new();

    let external_imports: Vec<ExternalImport> = parsed
        .imports
        .iter()
        .map(|imp| ExternalImport {
            specifier: ket_core::SharedStr::new(&imp.specifier),
            clause: ket_core::SharedStr::new(&imp.clause),
            is_type_only: imp.is_type_only,
        })
        .collect();

    let shared_module = ket_core::SharedStr::new(&module);
    let shared_lang = ket_core::SharedStr::new("svelte");
    let shared_file_path = Some(ket_core::SharedStr::new(&rel));
    let shared_directive = Some(ket_core::SharedStr::new(&sfc.script_open_tag));

    if !external_imports.is_empty() {
        nodes.push(SemanticNode {
            id: alloc_id(format!("sv_imports_{module}")),
            module: shared_module.clone(),
            kind: NodeKind::Statement,
            name: "__svelte_imports__".to_string(),
            language: shared_lang.clone(),
            file_path: shared_file_path.clone(),
            directive: shared_directive.clone(),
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
            external_imports: ket_core::SharedExternalImports::from(external_imports),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }

    let mut local_ids: BTreeMap<String, (NodeId, ModuleName, NodeKind)> = BTreeMap::new();
    let mut decl_ids = Vec::with_capacity(parsed.decls.len());
    for d in &parsed.decls {
        let prefix = match d.kind {
            NodeKind::Type => "ty",
            NodeKind::Const => "const",
            NodeKind::Class => "cls",
            _ => "fn",
        };
        let id = alloc_id(format!("sv_{prefix}_{module}_{}", d.name));
        local_ids.insert(d.name.clone(), (id.clone(), module.clone(), d.kind.clone()));
        decl_ids.push(id);
    }

    for (d, self_id) in parsed.decls.into_iter().zip(decl_ids) {
        let (symbol_spans, edges, _) = bind_ts_body(&d.text, &self_id, &d.name, |ident| {
            local_ids.get(ident).cloned()
        });
        let contract = extract_ts_contract(&d.kind, &d.text, &symbol_spans, vec![]);
        nodes.push(SemanticNode {
            id: self_id,
            module: shared_module.clone(),
            kind: d.kind,
            name: d.name,
            language: shared_lang.clone(),
            file_path: shared_file_path.clone(),
            directive: shared_directive.clone(),
            order_rank: Some(d.order_rank),
            leading_trivia: d.leading_trivia,
            previous_names: vec![],
            exported: d.exported,
            is_default_export: d.is_default_export,
            contract,
            body: d.text,
            edges,
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans,
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }

    if !sfc.markup.is_empty() {
        let (markup_spans, markup_edges) = bind_svelte_markup(&sfc.markup, &local_ids);
        nodes.push(SemanticNode {
            id: alloc_id(format!("sv_markup_{module}")),
            module: shared_module.clone(),
            kind: NodeKind::Statement,
            name: "__svelte_markup__".to_string(),
            language: shared_lang.clone(),
            file_path: shared_file_path.clone(),
            directive: shared_directive.clone(),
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
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: markup_spans,
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }

    if let Some(style) = sfc.style_tag {
        nodes.push(SemanticNode {
            id: alloc_id(format!("sv_style_{module}")),
            module: shared_module,
            kind: NodeKind::Statement,
            name: "__svelte_style__".to_string(),
            language: shared_lang,
            file_path: shared_file_path,
            directive: shared_directive,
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
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }

    nodes
}

struct SvelteStagedParse {
    root: PathBuf,
    used_ids: BTreeSet<NodeId>,
}

impl crate::StagedParse for SvelteStagedParse {
    fn index_files(&mut self, _files: &[PathBuf], _sources: &crate::Sources<'_>) -> Result<(), String> {
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        let mut out = Vec::with_capacity(files.len());
        for abs in files {
            let raw = *sources.get(abs).ok_or("Missing source")?;
            out.push(parse_svelte_file(&self.root, abs, raw, &mut self.used_ids));
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub(crate) struct SvelteLanguageAdapter;

impl crate::Adapter for SvelteLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        ket_lang_ts::ts::merge_script_units(source)
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "svelte"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".svelte"]
    }

    fn begin_parse(
        &self,
        root: PathBuf,
        _config: Option<String>,
    ) -> Result<Box<dyn crate::StagedParse>, String> {
        Ok(Box::new(SvelteStagedParse {
            root,
            used_ids: BTreeSet::new(),
        }))
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<LanguageIngestOutput, String> {
        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = BTreeSet::new();
        let mut used_ids = BTreeSet::new();

        for abs in files {
            let raw = *sources.get(abs).ok_or("Missing source")?;
            for node in parse_svelte_file(source_dir, abs, raw, &mut used_ids) {
                modules.insert(node.module.clone());
                total_edges += node.edges.len();
                nodes.push(node);
            }
        }

        let graph = SemanticGraph::new(nodes).with_project_root(source_dir);
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            graph,
            files_ingested: files.len(),
            assets_ingested: 0,
            edges_resolved: total_edges,
            modules: modules.into_iter().map(|m| m.to_string()).collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
        file_path: Option<&str>,
    ) -> Result<LanguageBindResult, String> {
        let script;
        let code = if input.code.trim_start().starts_with("<script") {
            script = split_svelte_sfc(&input.code);
            &script.script_content
        } else {
            &input.code
        };
        let parsed = parse_ts_with_oxc("__svelte_edit__.ts", code);
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols = Vec::new();

        for d in parsed.decls {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    ket_lang::find_bind_target(graph, "svelte", &input.module, &d.name, file_path)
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
                    let chosen = file_path
                        .and_then(|fp| {
                            candidates.iter().copied().find(|n| {
                                (n.language == "svelte" || n.language == "ts")
                                    && n.kind != NodeKind::Statement
                                    && n.module == input.module
                                    && n.file_path.as_deref() == Some(fp)
                            })
                        })
                        .or_else(|| {
                            candidates.iter().copied().find(|n| {
                                (n.language == "svelte" || n.language == "ts")
                                    && n.kind != NodeKind::Statement
                                    && n.module == input.module
                            })
                        })
                        .or_else(|| {
                            candidates.into_iter().find(|n| {
                                (n.language == "svelte" || n.language == "ts")
                                    && n.kind != NodeKind::Statement
                            })
                        });
                    chosen.map(|t| (t.id.clone(), t.module.to_string(), t.kind.clone()))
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
                            to: ket_core::SharedStr::new(&tauri_node.id),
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
                        resolved_module: tauri_node.module.to_string(),
                        edge_kind: EdgeKind::UsesResource,
                    });
                }
            }

            let (poly_edges, poly_assumes, poly_bound) =
                ket_lang::contracts::bind_polyglot_resource_refs(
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
                let sibling = file_path
                    .and_then(|fp| {
                        graph
                            .get_nodes_by_module(&input.module)
                            .into_iter()
                            .find(|n| n.language == "svelte" && n.file_path.as_deref() == Some(fp))
                    })
                    .or_else(|| {
                        graph
                            .get_nodes_by_module(&input.module)
                            .into_iter()
                            .find(|n| n.language == "svelte")
                    });
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: ket_core::SharedStr::new(&input.module),
                        kind: d.kind,
                        name: d.name,
                        language: ket_core::SharedStr::new("svelte"),
                        file_path: file_path
                            .map(ket_core::SharedStr::new)
                            .or_else(|| sibling.and_then(|s| s.file_path.clone())),
                        directive: sibling
                            .and_then(|s| s.directive.clone())
                            .or_else(|| Some(ket_core::SharedStr::new("<script lang=\"ts\">"))),
                        order_rank: None,
                        leading_trivia: d.leading_trivia,
                        previous_names: vec![],
                        exported: d.exported,
                        is_default_export: d.is_default_export,
                        contract: new_contract,
                        body: d.text,
                        edges,
                        external_imports: ket_core::SharedExternalImports::default(),
                        symbol_spans,
                        span_indexed: true,
                        assumptions: vec![],
                        blob_ref: None,
                        secret_metadata: None,
                        confidentiality: None,
                        source_layout: None,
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

    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut out = Vec::new();
        for module in modules {
            let sv_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "svelte" && !n.is_opaque_scope())
                .collect();
            if sv_nodes.is_empty() {
                continue;
            }
            for (exact_path, mut file_nodes) in
                ket_lang::group_module_nodes_by_path(&sv_nodes, || format!("{module}.svelte"))
            {
                if file_nodes.iter().all(|n| n.is_body_only()) {
                    if let Some(stub_mod) =
                        ket_lang::stubs::project_contract_stub_module_for_nodes(
                            graph,
                            module,
                            "svelte",
                            &exact_path,
                            &file_nodes,
                        )?
                    {
                        out.push(stub_mod);
                    }
                    continue;
                }
                file_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

                let script_nodes: Vec<&SemanticNode> = file_nodes
                    .iter()
                    .copied()
                    .filter(|n| {
                        !matches!(
                            n.name.as_str(),
                            "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                        )
                    })
                    .collect();
                let markup_node = file_nodes
                    .iter()
                    .copied()
                    .find(|n| n.name == "__svelte_markup__" && !n.is_body_only());
                let style_node = file_nodes
                    .iter()
                    .copied()
                    .find(|n| n.name == "__svelte_style__" && !n.is_body_only());
                let open_tag = file_nodes
                    .iter()
                    .find_map(|n| n.directive.as_deref())
                    .unwrap_or("<script lang=\"ts\">");

                let mut generated_imports = Vec::new();
                let mut import_seen = BTreeSet::new();
                for n in &file_nodes {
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
                        ket_lang::stubs::render_node_contract_stub(n, graph)?
                    } else {
                        render_ts_node_capture_safe(n, graph)?
                    };
                    let trimmed = rendered.trim();
                    if let Some(trivia) = n
                        .leading_trivia
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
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
        }
        Ok(out)
    }
}
