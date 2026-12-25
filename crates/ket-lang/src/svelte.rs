use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::tauri_bridge::extract_tauri_invoke_calls;
use crate::ts::{
    bind_ts_body, extract_ts_signature, parse_ts_with_oxc, run_ts_witnesses, run_tsc_no_emit,
};
use ket_core::{
    resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId,
    NodeKind, ProjectedModule, SemanticGraph, SemanticNode, VerificationResult, VerificationTimings,
    Witness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const SKIP_DIRS: &[&str] = &["node_modules", ".git", ".ket", ".svelte-kit", "dist", "target"];

struct ParsedSvelteSfc {
    script_open_tag: String,
    script_content: String,
    markup: String,
    style_tag: Option<String>,
}

fn split_svelte_sfc(source: &str) -> ParsedSvelteSfc {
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

fn replace_word_boundary(src: &str, needle: &str, replacement: &str) -> (String, bool) {
    let mut out = String::with_capacity(src.len());
    let mut found = false;
    let bytes = src.as_bytes();
    let nbytes = needle.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(nbytes) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_idx = i + nbytes.len();
            let next_ok = next_idx == bytes.len()
                || !(bytes[next_idx].is_ascii_alphanumeric() || bytes[next_idx] == b'_');
            if prev_ok && next_ok {
                out.push_str(replacement);
                found = true;
                i = next_idx;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, found)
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
    fn id(&self) -> &'static str {
        "svelte"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".svelte"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(rd) = fs::read_dir(dir) else {
                return;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                let p = entry.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("svelte"))
                {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        walk(source_dir, &mut files);
        files.sort();

        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = Vec::new();

        for abs in &files {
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
                let (template_body, edges, _) =
                    bind_ts_body(&d.text, &self_id, &d.name, |ident| local_ids.get(ident).cloned());
                total_edges += edges.len();

                let sig = extract_ts_signature(&d.kind, &template_body);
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
                    contract: Contract {
                        signature: sig,
                        behavior_tags: vec![],
                    },
                    body: template_body,
                    edges,
                    external_imports: external_imports.clone(),
                });
            }

            if !sfc.markup.is_empty() {
                let mut markup_body = sfc.markup.replace("@{", "@@{");
                let mut markup_edges = Vec::new();
                for (sym_name, (sym_id, _, _)) in &local_ids {
                    let (replaced, hit) =
                        replace_word_boundary(&markup_body, sym_name, &format!("@{{{sym_id}}}"));
                    if hit {
                        markup_body = replaced;
                        markup_edges.push(Edge {
                            to: sym_id.clone(),
                            kind: EdgeKind::Reads,
                        });
                    }
                }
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
                    },
                    body: markup_body,
                    edges: markup_edges,
                    external_imports: vec![],
                });
            }

            if let Some(style) = sfc.style_tag {
                nodes.push(SemanticNode {
                    id: format!("sv_style_{module}"),
                    module: module.clone(),
                    kind: NodeKind::Statement,
                    name: "__svelte_style__".to_string(),
                    language: "svelte".to_string(),
                    file_path: Some(rel.clone()),
                    directive: Some(sfc.script_open_tag.clone()),
                    order_rank: Some(200_000),
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: false,
                    is_default_export: false,
                    contract: Contract {
                        signature: "svelte:style".to_string(),
                        behavior_tags: vec!["svelte_style".to_string()],
                    },
                    body: style.replace("@{", "@@{"),
                    edges: vec![],
                    external_imports: vec![],
                });
            }
        }

        let graph = SemanticGraph::new(nodes);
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
                graph.allocate_unique_id(prefix, &input.module, &d.name)
            };

            let (template_body, mut edges, bound) =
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
                        assumes.push(a);
                    }
                    bound_symbols.push(BoundSymbol {
                        identifier: format!("invoke(\"{cmd}\")"),
                        resolved_node_id: tauri_node.id.clone(),
                        resolved_module: tauri_node.module.clone(),
                        edge_kind: EdgeKind::UsesResource,
                    });
                }
            }

            let sig = extract_ts_signature(&d.kind, &template_body);

            if let Some(ex) = existing {
                let renamed = ex.name != d.name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: d.name.clone(),
                    });
                }
                let body_changed = ex.body.split_whitespace().collect::<Vec<_>>()
                    != template_body.split_whitespace().collect::<Vec<_>>()
                    || ex.edges != edges;
                let sig_changed = ex.contract.signature != sig;
                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract: Contract {
                            signature: sig,
                            behavior_tags: if input.behavior_tags.is_empty() {
                                ex.contract.behavior_tags.clone()
                            } else {
                                input.behavior_tags.clone()
                            },
                        },
                        new_body: template_body,
                        new_edges: edges,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: template_body,
                        new_edges: edges,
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
                        contract: Contract {
                            signature: sig,
                            behavior_tags: input.behavior_tags.clone(),
                        },
                        body: template_body,
                        edges,
                        external_imports: vec![],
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
        let mut out = Vec::new();
        for module in graph.get_modules() {
            let mut sv_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(&module)
                .into_iter()
                .filter(|n| n.language == "svelte")
                .collect();
            if sv_nodes.is_empty() {
                continue;
            }
            sv_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

            let script_nodes: Vec<&SemanticNode> = sv_nodes
                .iter()
                .copied()
                .filter(|n| n.name != "__svelte_markup__" && n.name != "__svelte_style__")
                .collect();
            let markup_node = sv_nodes.iter().copied().find(|n| n.name == "__svelte_markup__");
            let style_node = sv_nodes.iter().copied().find(|n| n.name == "__svelte_style__");
            let open_tag = sv_nodes
                .iter()
                .find_map(|n| n.directive.clone())
                .unwrap_or_else(|| "<script lang=\"ts\">".to_string());
            let exact_path = sv_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("{module}.svelte"));

            let mut imports = BTreeSet::new();
            for n in &script_nodes {
                for ei in &n.external_imports {
                    let line = if ei.is_type_only {
                        format!("import type {} from \"{}\";", ei.clause, ei.specifier)
                    } else {
                        format!("import {} from \"{}\";", ei.clause, ei.specifier)
                    };
                    imports.insert(line);
                }
            }

            let mut script_lines = Vec::new();
            if !imports.is_empty() {
                script_lines.push(imports.iter().cloned().collect::<Vec<_>>().join("\n"));
            }
            for n in &script_nodes {
                let rendered = resolve_template(&n.body, graph, Some(n))?;
                if let Some(trivia) = n.leading_trivia.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    script_lines.push(format!("{trivia}\n{}", rendered.trim()));
                } else {
                    script_lines.push(rendered.trim().to_string());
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
                sections.push(resolve_template(&mn.body, graph, Some(mn))?.trim().to_string());
            }
            if let Some(sn) = style_node {
                sections.push(resolve_template(&sn.body, graph, Some(sn))?.trim().to_string());
            }

            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: format!("{module}.svelte"),
                file_path: Some(exact_path),
                generated_imports: imports.into_iter().collect(),
                code: format!("{}\n", sections.join("\n\n")),
            });
        }
        Ok(out)
    }

    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest = out_dir.join(m.file_path.as_deref().unwrap_or(&m.file_name));
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&dest, m.code).map_err(|e| e.to_string())?;
            written.push(dest.to_string_lossy().to_string());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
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
                },
            });
        }
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        fs::write(
            tmp.path().join("__svelte_shims__.d.ts"),
            "declare module \"@tauri-apps/api/core\" {\n  export function invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;\n}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            tmp.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"target":"ES2023","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"noEmit":true,"skipLibCheck":true}}"#,
        )
        .map_err(|e| e.to_string())?;

        for m in &projected {
            let sfc = split_svelte_sfc(&m.code);
            if !sfc.script_content.is_empty() {
                fs::write(
                    tmp.path().join(format!("{}.ts", m.module_name)),
                    format!("{}\n", sfc.script_content),
                )
                .map_err(|e| e.to_string())?;
            }
        }
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let run = run_tsc_no_emit(&tmp.path().join("tsconfig.json"));

        let mut type_errors = Vec::new();
        match run {
            Ok(output) => {
                if !output.status.success() {
                    let msg = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                    .trim()
                    .to_string();
                    type_errors.push(if msg.is_empty() {
                        format!(
                            "TypeScript compiler exited with status {}",
                            output.status
                        )
                    } else {
                        msg
                    });
                }
            }
            Err(e) => {
                type_errors.push(format!(
                    "TypeScript compiler unavailable (fail-closed): {e}"
                ));
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
        let t_wit = Instant::now();
        let witness_results = if type_errors.is_empty() {
            run_ts_witnesses(graph, tmp.path(), &projected, witnesses, "svelte")?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
            },
        })
    }
}
