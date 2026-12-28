use crate::py_scope::{
    bind_py_body_scoped, extract_py_contract, find_header_colon, parse_py_imports_detailed,
    parse_py_items, render_py_node_capture_safe, resolve_py_import_module,
};
use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT,
};
use ket_core::{
    render_contract_signature_normalized, render_span_indexed, resolve_template, Edge,
    ExternalImport, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule, SandboxTelemetry,
    SemanticGraph, SemanticNode, VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

fn ket_module_to_py_import(module: &str) -> Option<String> {
    let trimmed = module
        .strip_suffix("____init__")
        .or_else(|| (module == "__init__").then_some(""))
        .unwrap_or(module);
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.replace("__", "."))
}

fn normalize_py_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn parse_py_imports(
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

pub fn extract_py_signature(body: &str) -> String {
    let colon = find_header_colon(body);
    let end = if colon < body.len() {
        colon + 1
    } else {
        body.len()
    };
    normalize_py_ws(&body[..end])
}

#[derive(Debug, Default)]
pub struct PythonLanguageAdapter;

impl LanguageAdapter for PythonLanguageAdapter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "py"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".py"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let mut parsed_files = Vec::new();
        let mut mod_lookup: BTreeMap<ModuleName, BTreeMap<String, (NodeId, ModuleName, NodeKind)>> =
            BTreeMap::new();
        let mut modules = BTreeSet::new();

        for abs in files {
            let rel = abs
                .strip_prefix(source_dir)
                .unwrap_or(abs)
                .to_string_lossy()
                .replace('\\', "/");
            let module = rel.strip_suffix(".py").unwrap_or(&rel).replace('/', "__");
            modules.insert(module.clone());
            let src = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            let (parsed_imports, raw_imports) = parse_py_imports_detailed(&src);
            let defs = parse_py_items(&src);
            for item in &defs {
                if item.kind == NodeKind::Statement && item.name.starts_with("__stmt_") {
                    continue;
                }
                let prefix = match item.kind {
                    NodeKind::Class => "py_cls",
                    NodeKind::Const => "py_const",
                    NodeKind::Statement => "py_stmt",
                    _ => "py_fn",
                };
                let id = format!("{prefix}_{module}_{}", item.name);
                mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(item.name.clone(), (id, module.clone(), item.kind.clone()));
            }
            parsed_files.push((rel, module, parsed_imports, raw_imports, defs));
        }

        let mut pkg_reexports: BTreeMap<ModuleName, BTreeMap<String, (NodeId, ModuleName, NodeKind)>> =
            BTreeMap::new();
        for (rel, module, parsed_imports, _, _) in &parsed_files {
            if !rel.ends_with("__init__.py") {
                continue;
            }
            let pkg_mod = module.strip_suffix("____init__").unwrap_or(module).to_string();
            for imp in parsed_imports {
                if imp.is_bare_import {
                    continue;
                }
                let target_mod = resolve_py_import_module(rel, &imp.specifier);
                let found = mod_lookup
                    .get(&target_mod)
                    .and_then(|m| m.get(&imp.imported_name))
                    .cloned();
                if let Some(entry) = found {
                    pkg_reexports
                        .entry(pkg_mod.clone())
                        .or_default()
                        .insert(imp.local_name.clone(), entry);
                }
            }
        }

        let mut nodes = Vec::new();
        let mut total_edges = 0;

        for (rel, module, parsed_imports, raw_imports, defs) in parsed_files {
            let mut file_lookup: BTreeMap<String, (NodeId, ModuleName, NodeKind)> = mod_lookup
                .get(&module)
                .cloned()
                .unwrap_or_default();

            let mut external_imports = Vec::new();
            let mut reexport_edges = Vec::new();
            for imp in &parsed_imports {
                if imp.is_bare_import {
                    continue;
                }
                let target_mod = resolve_py_import_module(&rel, &imp.specifier);
                if let Some(target) = mod_lookup
                    .get(&target_mod)
                    .and_then(|m| m.get(&imp.imported_name))
                    .or_else(|| {
                        pkg_reexports
                            .get(&target_mod)
                            .and_then(|m| m.get(&imp.imported_name))
                    })
                {
                    file_lookup.insert(imp.local_name.clone(), target.clone());
                    if rel.ends_with("__init__.py") {
                        reexport_edges.push(Edge {
                            to: target.0.clone(),
                            kind: ket_core::EdgeKind::Reads,
                        });
                    }
                }
            }
            for imp in raw_imports {
                let resolved_mod = resolve_py_import_module(&rel, &imp.specifier);
                let is_internal = mod_lookup.contains_key(&resolved_mod)
                    || pkg_reexports.contains_key(&resolved_mod);
                if !is_internal {
                    external_imports.push(imp);
                }
            }

            if defs.is_empty()
                && (!external_imports.is_empty() || !reexport_edges.is_empty())
                && rel.ends_with("__init__.py")
            {
                total_edges += reexport_edges.len();
                nodes.push(SemanticNode {
                    id: format!("py_pkg_{module}"),
                    module,
                    kind: NodeKind::Statement,
                    name: "__pkg_init__".to_string(),
                    language: "py".to_string(),
                    file_path: Some(rel),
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
                    external_imports,
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                });
                continue;
            }

            let mut attach_reexports = reexport_edges;
            for item in defs {
                let prefix = match item.kind {
                    NodeKind::Class => "py_cls",
                    NodeKind::Const => "py_const",
                    NodeKind::Statement => "py_stmt",
                    _ => "py_fn",
                };
                let id = format!("{prefix}_{module}_{}", item.name);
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
                total_edges += edges.len();
                let contract = extract_py_contract(&item.kind, &item.body, &symbol_spans, vec![]);
                let exported =
                    !(item.kind == NodeKind::Statement && item.name.starts_with("__stmt_"));
                nodes.push(SemanticNode {
                    id,
                    module: module.clone(),
                    kind: item.kind,
                    name: item.name,
                    language: "py".to_string(),
                    file_path: Some(rel.clone()),
                    directive: None,
                    order_rank: Some(item.order_rank),
                    leading_trivia: item.leading_trivia,
                    previous_names: vec![],
                    exported,
                    is_default_export: false,
                    contract,
                    body: item.body,
                    edges,
                    external_imports: external_imports.clone(),
                    symbol_spans,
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
            modules: modules.into_iter().collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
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
                    graph
                        .find_by_module_and_name(&input.module, &item.name)
                        .filter(|n| n.language == "py")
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
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|n| n.language == "py" && n.module == input.module)
                        .or_else(|| candidates.into_iter().find(|n| n.language == "py"));
                    chosen.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()))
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
                crate::contracts::bind_polyglot_resource_refs(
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
                let body_changed = normalize_py_ws(&old_body_norm) != normalize_py_ws(&new_body_norm)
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
                        module: input.module.clone(),
                        kind: item.kind,
                        name: item.name,
                        language: "py".to_string(),
                        file_path: sibling
                            .and_then(|s| s.file_path.clone())
                            .or_else(|| Some(format!("{}.py", input.module.replace("__", "/")))),
                        directive: None,
                        order_rank: None,
                        leading_trivia: item.leading_trivia,
                        previous_names: vec![],
                        exported,
                        is_default_export: false,
                        contract: new_contract,
                        body: item.body,
                        edges,
                        external_imports,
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
            let mut py_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "py" && !n.is_opaque_scope())
                .collect();
            if py_nodes.is_empty() {
                continue;
            }
            if py_nodes.iter().all(|n| n.is_body_only()) {
                if let Some(stub_mod) =
                    crate::stubs::project_contract_stub_module(graph, module, "py")?
                {
                    out.push(stub_mod);
                }
                continue;
            }
            py_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));
            let exact_path = py_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("{}.py", module.replace("__", "/")));

            let mut generated_imports = Vec::new();
            let mut by_from_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut ext_seen = BTreeSet::new();

            for n in &py_nodes {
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
            for n in &py_nodes {
                let rendered = if n.is_body_only() {
                    crate::stubs::render_node_contract_stub(n, graph)?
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
        self.verify_with_sandbox(graph, witnesses, &SandboxPolicy::default())
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        let workspace = crate::verification::Workspace::new(graph, &["pyproject.toml", ".venv"])?;
        let written = workspace.write(&projected)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if written.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: proj_ms,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: proj_ms,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }

        let t_type = Instant::now();
        let mut type_errors = Vec::new();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        for file in &written {
            let interpreter = python_interpreter(&workspace, file);
            let project = workspace
                .ancestors(file)
                .find(|dir| dir.join("pyproject.toml").is_file());
            let check_dir = project.unwrap_or(&workspace.root);
            let file_str = file.to_string_lossy().into_owned();
            let dir_str = check_dir.to_string_lossy().into_owned();
            let run = if project.is_some() || Path::new(&interpreter).is_absolute() {
                run_sandboxed_witness_with_policy(
                    &interpreter,
                    &["-I", "-B", "-c", CHECK_PROJECT_IMPORTS, &file_str, &dir_str],
                    &workspace.root,
                    &compiler_policy,
                )
            } else {
                run_sandboxed_witness_with_policy(
                    &interpreter,
                    &["-I", "-B", "-c", CHECK_SYNTAX_ONLY, &file_str],
                    &workspace.root,
                    &compiler_policy,
                )
            };
            match run {
                Ok(out) => {
                    compiler_telemetry =
                        merge_sandbox_telemetry(compiler_telemetry, Some(out.telemetry));
                    if !out.success {
                        let msg = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
                        type_errors.push(if out.timed_out || msg.is_empty() {
                            out.status_desc
                        } else {
                            msg
                        });
                    }
                }
                Err(e) => {
                    type_errors.push(format!(
                        "Python interpreter unavailable (fail-closed): {e}"
                    ));
                    break;
                }
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        let py_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
            })
            .collect();

        if type_errors.is_empty() && !py_witnesses.is_empty() {
            let mut import_lines = Vec::new();
            for m in &projected {
                if let Some(py_mod) = ket_module_to_py_import(&m.module_name) {
                    import_lines.push(format!("from {py_mod} import *"));
                }
            }
            let imports_header = format!(
                "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
                import_lines.join("\n")
            );
            for (idx, w) in py_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let harness = workspace.sources.join(format!("_ket_witness_{idx}.py"));
                fs::write(&harness, format!("{imports_header}\n{code}\n"))
                    .map_err(|e| e.to_string())?;
                let harness_str = harness.to_string_lossy().to_string();
                let target = w
                    .target_nodes
                    .iter()
                    .filter_map(|id| graph.get_node(id))
                    .find(|n| n.language == "py")
                    .and_then(|n| n.file_path.as_ref())
                    .map_or_else(|| written[0].clone(), |rel| workspace.sources.join(rel));
                let interpreter = python_interpreter(&workspace, &target);
                let run = run_sandboxed_witness_with_policy(
                    &interpreter,
                    &[&harness_str],
                    &workspace.root,
                    policy,
                );
                match run {
                    Ok(out) => {
                        let passed = out.success;
                        let err = if passed {
                            None
                        } else {
                            let combined = format!("{}\n{}", out.stdout, out.stderr)
                                .trim()
                                .to_string();
                            Some(if out.timed_out || combined.is_empty() {
                                out.status_desc
                            } else {
                                combined
                            })
                        };
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed,
                            error: err,
                            sandbox: Some(out.telemetry),
                            counterexample: None,
                        });
                    }
                    Err(e) => {
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed: false,
                            error: Some(format!(
                                "Python interpreter unavailable (fail-closed): {e}"
                            )),
                            sandbox: None,
                            counterexample: None,
                        });
                    }
                }
            }
        }
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}

pub(crate) const CHECK_SYNTAX_ONLY: &str = r"
import sys
path = sys.argv[1]
with open(path, 'rb') as source:
    compile(source.read(), path, 'exec', dont_inherit=True)
";

pub(crate) const CHECK_PROJECT_IMPORTS: &str = r"
import ast, importlib.util, os, sys
path = sys.argv[1]
project_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(path)
base_path = list(sys.path)
with open(path, 'rb') as source:
    raw = source.read()
compile(raw, path, 'exec', dont_inherit=True)
tree = ast.parse(raw, filename=path)
try:
    sys.path[:] = [os.path.dirname(path), os.path.join(project_dir, 'src')] + base_path
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            names = [alias.name for alias in stmt.names]
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
            names = [stmt.module]
        else:
            continue
        for name in names:
            package = name.partition('.')[0]
            if importlib.util.find_spec(package) is None:
                raise ModuleNotFoundError(package)
finally:
    sys.path[:] = base_path
";

fn default_system_python() -> &'static str {
    static CACHED: OnceLock<&'static str> = OnceLock::new();
    CACHED.get_or_init(|| {
        if cfg!(windows) || Command::new("python").arg("--version").output().is_ok() {
            "python"
        } else {
            "python3"
        }
    })
}

pub(crate) fn python_interpreter_in(
    root: &Path,
    original: Option<&Path>,
    file: &Path,
) -> String {
    if let Ok(custom) = std::env::var("KET_PYTHON_CMD") {
        if !custom.trim().is_empty() {
            return custom.trim().to_owned();
        }
    }
    if let Some(orig) = original {
        for dir in crate::verification::ancestors_in(root, file) {
            let Ok(relative) = dir.strip_prefix(root) else {
                continue;
            };
            let venv = orig.join(relative).join(".venv");
            if venv.is_dir() {
                for executable in ["Scripts/python.exe", "bin/python", "bin/python3"] {
                    let path = venv.join(executable);
                    if path.is_file() {
                        return path.to_string_lossy().into_owned();
                    }
                }
                return venv.join("bin/python").to_string_lossy().into_owned();
            }
        }
    }
    default_system_python().into()
}

fn python_interpreter(workspace: &crate::verification::Workspace, file: &Path) -> String {
    python_interpreter_in(&workspace.root, workspace.original.as_deref(), file)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_python_witnesses(
    graph: &SemanticGraph,
    root: &Path,
    sources: &Path,
    original: Option<&Path>,
    module_names: &[ModuleName],
    default_file: &Path,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let py_witnesses: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
        })
        .collect();
    if py_witnesses.is_empty() {
        return Ok(vec![]);
    }
    let mut import_lines = Vec::new();
    for module_name in module_names {
        if let Some(py_mod) = ket_module_to_py_import(module_name) {
            import_lines.push(format!("from {py_mod} import *"));
        }
    }
    let imports_header = format!(
        "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
        import_lines.join("\n")
    );
    let mut witness_results = Vec::with_capacity(py_witnesses.len());
    for (idx, w) in py_witnesses.iter().enumerate() {
        let code = resolve_template(&w.code, graph, None)?;
        let harness = sources.join(format!("_ket_witness_{idx}.py"));
        fs::write(&harness, format!("{imports_header}\n{code}\n")).map_err(|e| e.to_string())?;
        let harness_str = harness.to_string_lossy().to_string();
        let target = w
            .target_nodes
            .iter()
            .filter_map(|id| graph.get_node(id))
            .find(|n| n.language == "py")
            .and_then(|n| n.file_path.as_ref())
            .map_or_else(|| default_file.to_path_buf(), |rel| sources.join(rel));
        let interpreter = python_interpreter_in(root, original, &target);
        let run = run_sandboxed_witness_with_policy(&interpreter, &["-B", &harness_str], root, policy);
        let _ = fs::remove_file(&harness);
        match run {
            Ok(out) => {
                let passed = out.success;
                let err = if passed {
                    None
                } else {
                    let combined = format!("{}\n{}", out.stdout, out.stderr)
                        .trim()
                        .to_string();
                    Some(if out.timed_out || combined.is_empty() {
                        out.status_desc
                    } else {
                        combined
                    })
                };
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: err,
                    sandbox: Some(out.telemetry),
                    counterexample: None,
                });
            }
            Err(e) => {
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Python interpreter unavailable (fail-closed): {e}")),
                    sandbox: None,
                    counterexample: None,
                });
            }
        }
    }
    Ok(witness_results)
}
