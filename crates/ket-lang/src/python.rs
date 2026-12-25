use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use ket_core::{
    resolve_template, Contract, GraphOp, NodeKind, ProjectedModule, SemanticGraph, SemanticNode,
    VerificationResult, VerificationTimings, Witness,
};
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const SKIP_DIRS: &[&str] = &["__pycache__", ".venv", ".git", ".ket", "node_modules", "target"];

fn collect_py_files(dir: &Path) -> Vec<PathBuf> {
    fn walk(cur: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(cur) else {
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
                .is_some_and(|e| e.eq_ignore_ascii_case("py"))
            {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out.sort();
    out
}

fn parse_py_defs(source: &str) -> Vec<(NodeKind, String, String, Option<String>, i64)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut items = Vec::new();
    let mut i = 0usize;
    let mut seq = 0i64;
    let mut pending_trivia = Vec::new();

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with('@') {
            pending_trivia.push(line.to_string());
            i += 1;
            continue;
        }
        if line.starts_with("def ") || line.starts_with("async def ") || line.starts_with("class ") {
            let kind = if line.starts_with("class ") {
                NodeKind::Class
            } else {
                NodeKind::Function
            };
            let rest = line
                .strip_prefix("async def ")
                .or_else(|| line.strip_prefix("def "))
                .or_else(|| line.strip_prefix("class "))
                .unwrap_or("");
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let start = i;
            i += 1;
            while i < lines.len() {
                let l = lines[i];
                if l.trim().is_empty() || l.starts_with(' ') || l.starts_with('\t') {
                    i += 1;
                } else {
                    break;
                }
            }
            let body = lines[start..i].join("\n").trim_end().to_string();
            let trivia = if pending_trivia.is_empty() {
                None
            } else {
                Some(pending_trivia.join("\n"))
            };
            pending_trivia.clear();
            if !name.is_empty() {
                seq += 1;
                items.push((kind, name, body, trivia, seq * 100));
            }
            continue;
        }
        pending_trivia.clear();
        i += 1;
    }
    items
}

#[derive(Debug, Default)]
pub struct PythonLanguageAdapter;

impl LanguageAdapter for PythonLanguageAdapter {
    fn id(&self) -> &'static str {
        "py"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".py"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        let files = collect_py_files(source_dir);
        let mut nodes = Vec::new();
        let mut modules = BTreeSet::new();

        for abs in &files {
            let rel = abs
                .strip_prefix(source_dir)
                .unwrap_or(abs)
                .to_string_lossy()
                .replace('\\', "/");
            let module = rel.strip_suffix(".py").unwrap_or(&rel).replace('/', "__");
            modules.insert(module.clone());
            let src = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            for (kind, name, body, trivia, rank) in parse_py_defs(&src) {
                let id = format!("py_fn_{module}_{name}");
                let template = body.replacen(&format!(" {name}("), concat!(" @{", "self}("), 1);
                nodes.push(SemanticNode {
                    id,
                    module: module.clone(),
                    kind,
                    name,
                    language: "py".to_string(),
                    file_path: Some(rel.clone()),
                    directive: None,
                    order_rank: Some(rank),
                    leading_trivia: trivia,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: Contract {
                        signature: template.lines().next().unwrap_or(&template).trim().to_string(),
                        behavior_tags: vec![],
                    },
                    body: template,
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
            edges_resolved: 0,
            modules: modules.into_iter().collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        let mut ops = Vec::new();
        let assumes = Vec::new();
        let bound_symbols: Vec<BoundSymbol> = Vec::new();

        for (kind, name, body, trivia, _) in parse_py_defs(&input.code) {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    graph
                        .nodes
                        .values()
                        .find(|n| n.language == "py" && n.module == input.module && n.name == name)
                });
            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let mut h = Sha384::new();
                h.update(format!("{}::{}", input.module, name).as_bytes());
                format!("py_fn_{}", &hex::encode(h.finalize())[..8])
            };
            let template = body.replacen(&format!(" {name}("), concat!(" @{", "self}("), 1);
            if let Some(ex) = existing {
                if ex.name != name {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: name,
                    });
                }
                ops.push(GraphOp::MutateBody {
                    node_id,
                    new_body: template,
                    new_edges: vec![],
                });
            } else {
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: input.module.clone(),
                        kind,
                        name,
                        language: "py".to_string(),
                        file_path: Some(format!("{}.py", input.module)),
                        directive: None,
                        order_rank: None,
                        leading_trivia: trivia,
                        previous_names: vec![],
                        exported: true,
                        is_default_export: false,
                        contract: Contract {
                            signature: template.lines().next().unwrap_or(&template).trim().to_string(),
                            behavior_tags: input.behavior_tags.clone(),
                        },
                        body: template,
                        edges: vec![],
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
            let mut py_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(&module)
                .into_iter()
                .filter(|n| n.language == "py")
                .collect();
            if py_nodes.is_empty() {
                continue;
            }
            py_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));
            let exact_path = py_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("{module}.py"));
            let mut blocks = Vec::new();
            for n in &py_nodes {
                let rendered = resolve_template(&n.body, graph, Some(n))?;
                if let Some(trivia) = n.leading_trivia.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    blocks.push(format!("{trivia}\n{}", rendered.trim()));
                } else {
                    blocks.push(rendered.trim().to_string());
                }
            }
            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: format!("{module}.py"),
                file_path: Some(exact_path),
                generated_imports: vec![],
                code: format!("{}\n", blocks.join("\n\n")),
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
        _witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let written = self.export_to_dir(graph, tmp.path())?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let mut type_errors = Vec::new();
        for file in &written {
            if let Ok(out) = Command::new("python").args(["-m", "py_compile", file]).output() {
                if !out.status.success() {
                    type_errors.push(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
        Ok(VerificationResult {
            ok: type_errors.is_empty(),
            type_errors,
            witness_results: vec![],
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: 0.0,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
            },
        })
    }
}
