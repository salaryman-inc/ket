use crate::py_scope::{
    bind_py_body_scoped, extract_py_contract, parse_py_imports_detailed, parse_py_items,
    render_py_node_capture_safe, resolve_py_import_module, ParsedPyImport, ParsedPyItem,
};
use ket_core::{
    render_contract_signature_normalized, render_span_indexed, resolve_template, Edge,
    ExternalImport, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule, SemanticGraph,
    SemanticNode,
};
use ket_lang::registry::{
    BoundSymbol, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn normalize_py_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn parse_py_imports(
    source: &str,
) -> (BTreeMap<String, (String, String)>, Vec<ExternalImport>) {
    let (parsed, raw) = parse_py_imports_detailed(source);
    let mut map = BTreeMap::new();
    for imp in parsed {
        if !imp.is_bare_import {
            map.insert(imp.local_name, (imp.specifier, imp.imported_name));
        }
    }
    (map, raw)
}

const fn py_item_prefix(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Class => "py_cls",
        NodeKind::Const => "py_const",
        NodeKind::Statement => "py_stmt",
        _ => "py_fn",
    }
}

type ParsedPyEntry = (
    String,
    ModuleName,
    Vec<ParsedPyImport>,
    Vec<ExternalImport>,
    Vec<ParsedPyItem>,
);

struct PythonStagedParse {
    root: PathBuf,
    mod_lookup: BTreeMap<ModuleName, BTreeMap<String, (NodeId, ModuleName, NodeKind)>>,
    init_files: Vec<(String, ModuleName, Vec<ParsedPyImport>)>,
    pkg_reexports: BTreeMap<ModuleName, BTreeMap<String, (NodeId, ModuleName, NodeKind)>>,
    finalized: bool,
    used_ids: BTreeSet<NodeId>,
    override_ids: BTreeMap<(String, usize), NodeId>,
}

impl PythonStagedParse {
    const fn new(root: PathBuf) -> Self {
        Self {
            root,
            mod_lookup: BTreeMap::new(),
            init_files: Vec::new(),
            pkg_reexports: BTreeMap::new(),
            finalized: false,
            used_ids: BTreeSet::new(),
            override_ids: BTreeMap::new(),
        }
    }

    fn parse_chunk(
        &self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<ParsedPyEntry>, String> {
        let mut parsed = Vec::with_capacity(files.len());
        for abs in files {
            let rel = abs
                .strip_prefix(&self.root)
                .unwrap_or(abs)
                .to_string_lossy()
                .replace('\\', "/");
            let module = rel.strip_suffix(".py").unwrap_or(&rel).replace('/', "__");
            let src = *sources.get(abs).ok_or("Missing source")?;
            let (parsed_imports, raw_imports) = parse_py_imports_detailed(src);
            let defs = parse_py_items(src);
            parsed.push((rel, module, parsed_imports, raw_imports, defs));
        }
        Ok(parsed)
    }

    fn alloc_id(&mut self, rel: &str, idx: usize, base_id: String) -> NodeId {
        if self.used_ids.insert(base_id.clone()) {
            return base_id;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base_id}__{suffix}");
            if self.used_ids.insert(candidate.clone()) {
                self.override_ids
                    .insert((rel.to_owned(), idx), candidate.clone());
                return candidate;
            }
            suffix += 1;
        }
    }

    fn index_parsed(&mut self, parsed_files: &[ParsedPyEntry]) {
        for (rel, module, parsed_imports, _, defs) in parsed_files {
            if defs.is_empty() && rel.ends_with("__init__.py") {
                let _ = self.alloc_id(rel, usize::MAX, format!("py_pkg_{module}"));
            }
            for (idx, item) in defs.iter().enumerate() {
                let prefix = py_item_prefix(&item.kind);
                let id = self.alloc_id(rel, idx, format!("{prefix}_{module}_{}", item.name));
                if item.kind == NodeKind::Statement && item.name.starts_with("__stmt_") {
                    continue;
                }
                self.mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(item.name.clone(), (id, module.clone(), item.kind.clone()));
            }
            if rel.ends_with("__init__.py") {
                self.init_files
                    .push((rel.clone(), module.clone(), parsed_imports.clone()));
            }
        }
    }

    fn ensure_finalized(&mut self) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        for (rel, module, parsed_imports) in std::mem::take(&mut self.init_files) {
            let pkg_mod = module
                .strip_suffix("____init__")
                .unwrap_or(&module)
                .to_string();
            for imp in parsed_imports {
                if imp.is_bare_import {
                    continue;
                }
                let target_mod = resolve_py_import_module(&rel, &imp.specifier);
                let found = self
                    .mod_lookup
                    .get(&target_mod)
                    .and_then(|m| m.get(&imp.imported_name))
                    .cloned();
                if let Some(entry) = found {
                    self.pkg_reexports
                        .entry(pkg_mod.clone())
                        .or_default()
                        .insert(imp.local_name, entry);
                }
            }
        }
    }

    fn bind_parsed(&self, parsed_files: Vec<ParsedPyEntry>) -> Vec<Vec<SemanticNode>> {
        let mut per_file = Vec::with_capacity(parsed_files.len());
        for (rel, module, parsed_imports, raw_imports, defs) in parsed_files {
            let mut file_lookup: BTreeMap<String, (NodeId, ModuleName, NodeKind)> =
                self.mod_lookup.get(&module).cloned().unwrap_or_default();

            let mut external_imports = Vec::new();
            let mut reexport_edges = Vec::new();
            for imp in &parsed_imports {
                if imp.is_bare_import {
                    continue;
                }
                let target_mod = resolve_py_import_module(&rel, &imp.specifier);
                if let Some(target) = self
                    .mod_lookup
                    .get(&target_mod)
                    .and_then(|m| m.get(&imp.imported_name))
                    .or_else(|| {
                        self.pkg_reexports
                            .get(&target_mod)
                            .and_then(|m| m.get(&imp.imported_name))
                    })
                {
                    file_lookup.insert(imp.local_name.clone(), target.clone());
                    if rel.ends_with("__init__.py") {
                        reexport_edges.push(Edge {
                            to: ket_core::SharedStr::new(&target.0),
                            kind: ket_core::EdgeKind::Reads,
                        });
                    }
                }
            }
            for imp in raw_imports {
                let resolved_mod = resolve_py_import_module(&rel, &imp.specifier);
                let is_internal = self.mod_lookup.contains_key(&resolved_mod)
                    || self.pkg_reexports.contains_key(&resolved_mod);
                if !is_internal {
                    external_imports.push(imp);
                }
            }

            let shared_ext_imports = ket_core::SharedExternalImports::from(external_imports);
            let shared_lang = ket_core::SharedStr::new("py");
            if defs.is_empty()
                && (!shared_ext_imports.is_empty() || !reexport_edges.is_empty())
                && rel.ends_with("__init__.py")
            {
                let id = self
                    .override_ids
                    .get(&(rel.clone(), usize::MAX))
                    .cloned()
                    .unwrap_or_else(|| format!("py_pkg_{module}"));
                per_file.push(vec![SemanticNode {
                    id,
                    module: ket_core::SharedStr::from(module),
                    kind: NodeKind::Statement,
                    name: "__pkg_init__".to_string(),
                    language: shared_lang,
                    file_path: Some(ket_core::SharedStr::from(rel)),
                    directive: None,
                    order_rank: Some(100),
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: ket_core::Contract {
                        signature: "py:init".to_string(),
                        behavior_tags: vec!["py_package_init".to_string()],
                        signature_spans: vec![],
                    },
                    body: String::new(),
                    edges: reexport_edges,
                    external_imports: shared_ext_imports,
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                }]);
                continue;
            }

            let shared_module = ket_core::SharedStr::new(&module);
            let shared_file_path = Some(ket_core::SharedStr::new(&rel));
            let mut attach_reexports = reexport_edges;
            let mut file_nodes = Vec::with_capacity(defs.len());
            for (idx, item) in defs.into_iter().enumerate() {
                let prefix = py_item_prefix(&item.kind);
                let id = self
                    .override_ids
                    .get(&(rel.clone(), idx))
                    .cloned()
                    .unwrap_or_else(|| format!("{prefix}_{module}_{}", item.name));
                let (symbol_spans, mut edges, _) = bind_py_body_scoped(
                    &item.body,
                    &id,
                    &item.name,
                    item.allow_self_bind,
                    |ident| file_lookup.get(ident).cloned(),
                );
                if !attach_reexports.is_empty() {
                    for re in std::mem::take(&mut attach_reexports) {
                        if !edges.iter().any(|e| e.to == re.to && e.kind == re.kind) {
                            edges.push(re);
                        }
                    }
                }
                let contract = extract_py_contract(&item.kind, &item.body, &symbol_spans, vec![]);
                let exported =
                    !(item.kind == NodeKind::Statement && item.name.starts_with("__stmt_"));
                file_nodes.push(SemanticNode {
                    id,
                    module: shared_module.clone(),
                    kind: item.kind,
                    name: item.name,
                    language: shared_lang.clone(),
                    file_path: shared_file_path.clone(),
                    directive: None,
                    order_rank: Some(item.order_rank),
                    leading_trivia: item.leading_trivia,
                    previous_names: vec![],
                    exported,
                    is_default_export: false,
                    contract,
                    body: item.body,
                    edges,
                    external_imports: shared_ext_imports.clone(),
                    symbol_spans,
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                });
            }
            per_file.push(file_nodes);
        }
        per_file
    }
}

impl crate::StagedParse for PythonStagedParse {
    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        let parsed = self.parse_chunk(files, sources)?;
        self.index_parsed(&parsed);
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        self.ensure_finalized();
        let parsed = self.parse_chunk(files, sources)?;
        Ok(self.bind_parsed(parsed))
    }
}

#[derive(Debug, Default)]
pub(crate) struct PythonLanguageAdapter;

impl crate::Adapter for PythonLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        let items = parse_py_items(source);
        if items.len() != 1
            || !matches!(
                items[0].kind,
                NodeKind::Function | NodeKind::Class | NodeKind::Const
            )
        {
            return Err("Expected one Python declaration".into());
        }
        if items[0].kind == NodeKind::Class {
            let mut offset = 0;
            let mut starts = Vec::new();
            let mut indent = None;
            for line in source.split_inclusive('\n') {
                let text = line.trim_start();
                if text.starts_with("def ") || text.starts_with("async def ") {
                    let spaces = line.len() - text.len();
                    if *indent.get_or_insert(spaces) == spaces {
                        starts.push(offset);
                    }
                }
                offset += line.len();
            }
            if !starts.is_empty() {
                starts.push(source.len());
                return Ok(ket_lang::source_merge::Units::Structural(
                    starts.windows(2).map(|w| w[0]..w[1]).collect(),
                ));
            }
        }
        Ok(ket_lang::source_merge::Units::Lines)
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "py"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".py"]
    }

    fn begin_parse(
        &self,
        root: PathBuf,
        _config: Option<String>,
    ) -> Result<Box<dyn crate::StagedParse>, String> {
        Ok(Box::new(PythonStagedParse::new(root)))
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<LanguageIngestOutput, String> {
        let mut staged = PythonStagedParse::new(source_dir.to_path_buf());
        let parsed = staged.parse_chunk(files, sources)?;
        staged.index_parsed(&parsed);
        staged.ensure_finalized();
        let per_file = staged.bind_parsed(parsed);

        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = BTreeSet::new();
        for file_nodes in per_file {
            for node in file_nodes {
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
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols: Vec<BoundSymbol> = Vec::new();
        let (_, raw_imports) = parse_py_imports_detailed(&input.code);
        let defs = parse_py_items(&input.code);

        for item in defs {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    ket_lang::find_bind_target(graph, "py", &input.module, &item.name, file_path)
                });
            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let prefix = match item.kind {
                    NodeKind::Class => "py_cls",
                    NodeKind::Const => "py_const",
                    NodeKind::Statement => "py_stmt",
                    _ => "py_fn",
                };
                graph.allocate_deterministic_id(prefix, &input.module, &item.name)
            };

            let (symbol_spans, mut edges, bound) = bind_py_body_scoped(
                &item.body,
                &node_id,
                &item.name,
                item.allow_self_bind,
                |ident| {
                    let candidates = graph.find_by_name(ident);
                    let chosen = file_path
                        .and_then(|fp| {
                            candidates.iter().copied().find(|n| {
                                n.language == "py"
                                    && n.module == input.module
                                    && n.file_path.as_deref() == Some(fp)
                            })
                        })
                        .or_else(|| {
                            candidates
                                .iter()
                                .copied()
                                .find(|n| n.language == "py" && n.module == input.module)
                        })
                        .or_else(|| candidates.into_iter().find(|n| n.language == "py"));
                    chosen.map(|t| (t.id.clone(), t.module.to_string(), t.kind.clone()))
                },
            );

            for b in bound {
                if let Ok(a) = graph.assume_contract(&b.resolved_node_id) {
                    if !assumes.contains(&a) {
                        assumes.push(a);
                    }
                }
                bound_symbols.push(b);
            }

            let (poly_edges, poly_assumes, poly_bound) =
                ket_lang::contracts::bind_polyglot_resource_refs(
                    graph,
                    &item.name,
                    &item.body,
                    item.leading_trivia.as_deref(),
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

            let new_contract = extract_py_contract(
                &item.kind,
                &item.body,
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
                let renamed = ex.name != item.name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: item.name,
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
                let sig_changed = normalize_py_ws(&old_sig) != normalize_py_ws(&new_sig)
                    || (!input.behavior_tags.is_empty()
                        && ex.contract.behavior_tags != input.behavior_tags);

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
                    render_span_indexed(&item.body, &symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| item.body.clone());
                let body_changed = normalize_py_ws(&old_body_norm)
                    != normalize_py_ws(&new_body_norm)
                    || ex.edges != edges;

                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body: item.body,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: item.body,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                }
            } else {
                let sibling = graph
                    .get_nodes_by_module(&input.module)
                    .into_iter()
                    .find(|n| n.language == "py");
                let external_imports: Vec<ExternalImport> = raw_imports
                    .iter()
                    .filter(|imp| {
                        let norm = imp.specifier.trim_start_matches('.').replace('.', "__");
                        graph.get_nodes_by_module(&norm).is_empty()
                    })
                    .cloned()
                    .collect();
                let exported =
                    !(item.kind == NodeKind::Statement && item.name.starts_with("__stmt_"));
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: ket_core::SharedStr::new(&input.module),
                        kind: item.kind,
                        name: item.name,
                        language: ket_core::SharedStr::new("py"),
                        file_path: file_path
                            .map(ket_core::SharedStr::new)
                            .or_else(|| sibling.and_then(|s| s.file_path.clone()))
                            .or_else(|| {
                                Some(ket_core::SharedStr::from(format!(
                                    "{}.py",
                                    input.module.replace("__", "/")
                                )))
                            }),
                        directive: None,
                        order_rank: None,
                        leading_trivia: item.leading_trivia,
                        previous_names: vec![],
                        exported,
                        is_default_export: false,
                        contract: new_contract,
                        body: item.body,
                        edges,
                        external_imports: ket_core::SharedExternalImports::from(external_imports),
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
            let py_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "py" && !n.is_opaque_scope())
                .collect();
            if py_nodes.is_empty() {
                continue;
            }
            for (exact_path, mut file_nodes) in ket_lang::group_module_nodes_by_path(&py_nodes, || {
                format!("{}.py", module.replace("__", "/"))
            }) {
                if file_nodes.iter().all(|n| n.is_body_only()) {
                    if let Some(stub_mod) =
                        ket_lang::stubs::project_contract_stub_module_for_nodes(
                            graph,
                            module,
                            "py",
                            &exact_path,
                            &file_nodes,
                        )?
                    {
                        out.push(stub_mod);
                    }
                    continue;
                }
                file_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

                let mut generated_imports = Vec::new();
                let mut by_from_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                let mut ext_seen = BTreeSet::new();

                for n in &file_nodes {
                    for ei in &n.external_imports {
                        let line = if ei.clause.is_empty() {
                            format!("import {}", ei.specifier)
                        } else {
                            format!("from {} import {}", ei.specifier, ei.clause)
                        };
                        if ext_seen.insert(line.clone()) {
                            generated_imports.push(line);
                        }
                    }
                    for edge in &n.edges {
                        if let Some(target) = graph.get_node(&edge.to) {
                            if target.language == "py"
                                && target.module != *module
                                && !target.is_opaque_scope()
                            {
                                let py_mod = if exact_path.ends_with("__init__.py") {
                                    let pkg_prefix = module
                                        .strip_suffix("____init__")
                                        .unwrap_or(module.as_str());
                                    if let Some(sub) =
                                        target.module.strip_prefix(&format!("{pkg_prefix}__"))
                                    {
                                        format!(".{}", sub.replace("__", "."))
                                    } else {
                                        target.module.replace("__", ".")
                                    }
                                } else {
                                    target.module.replace("__", ".")
                                };
                                by_from_mod
                                    .entry(py_mod)
                                    .or_default()
                                    .insert(target.name.clone());
                            }
                        }
                    }
                }
                for (py_mod, names) in by_from_mod {
                    let list = names.into_iter().collect::<Vec<_>>().join(", ");
                    generated_imports.push(format!("from {py_mod} import {list}"));
                }

                let mut blocks = Vec::new();
                if !generated_imports.is_empty() {
                    blocks.push(generated_imports.join("\n"));
                }
                for n in &file_nodes {
                    let rendered = if n.is_body_only() {
                        ket_lang::stubs::render_node_contract_stub(n, graph)?
                    } else {
                        render_py_node_capture_safe(n, graph)?
                    };
                    let trimmed = rendered.trim();
                    if let Some(trivia) = n
                        .leading_trivia
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if trimmed.is_empty() {
                            blocks.push(trivia.to_string());
                        } else {
                            blocks.push(format!("{trivia}\n{trimmed}"));
                        }
                    } else if !trimmed.is_empty() {
                        blocks.push(trimmed.to_string());
                    }
                }
                out.push(ProjectedModule {
                    module_name: module.clone(),
                    file_name: format!("{module}.py"),
                    file_path: Some(exact_path),
                    generated_imports,
                    code: format!("{}\n", blocks.join("\n\n")),
                });
            }
        }
        Ok(out)
    }
}
