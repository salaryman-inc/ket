//! Native Blood adapter. The compiler is only needed for verification.
pub(crate) mod bind;
mod syntax;
mod verify;
use crate::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
    PolyglotResourceLinkResult, SandboxPolicy,
};
use ket_core::{
    Contract, Edge, EdgeKind, GraphOp, NodeKind, ProjectedModule, SemanticGraph, SemanticNode,
    SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef, VerificationResult, Witness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
pub(crate) use verify::{case_name, probe, run_probe, trace, verdict, Overlay};

#[derive(Debug, Default)]
pub struct BloodLanguageAdapter;

impl LanguageAdapter for BloodLanguageAdapter {
    fn id(&self) -> &'static str {
        "blood"
    }
    fn extensions(&self) -> Vec<&str> {
        vec![".blood"]
    }
    fn merge_units(&self, source: &str) -> Result<crate::source_merge::Units, String> {
        let mut start = 0;
        Ok(crate::source_merge::Units::Structural(
            syntax::parse("", "", source)?
                .iter()
                .map(|n| {
                    let end = start + n.body.len();
                    let range = start..end;
                    start = end;
                    range
                })
                .collect(),
        ))
    }
    fn ingest(&self, root: &Path) -> Result<LanguageIngestOutput, String> {
        self.ingest_files(root, &crate::project_files(root)?)
    }
    fn ingest_files(&self, root: &Path, files: &[PathBuf]) -> Result<LanguageIngestOutput, String> {
        let mut nodes = vec![];
        let mut modules = BTreeSet::new();
        for file in files.iter().filter(|p| {
            p.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("blood"))
        }) {
            let path = file
                .strip_prefix(root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");
            let module = crate::plugin::file_to_plugin_module(root, file, &[".blood".into()]);
            if !modules.insert(module.clone()) {
                return Err(format!("Ambiguous Blood module {module}"));
            }
            nodes.extend(syntax::parse(
                &module,
                &path,
                &std::fs::read_to_string(file).map_err(|e| e.to_string())?,
            )?);
        }
        let index = SemanticGraph::new(nodes.clone());
        let mut edges_resolved = 0;
        for n in &mut nodes {
            bind::resolve(&index, n)?;
            edges_resolved += n.edges.len();
        }
        Ok(LanguageIngestOutput {
            nodes_extracted: nodes.len(),
            graph: SemanticGraph::new(nodes).with_project_root(root),
            files_ingested: modules.len(),
            assets_ingested: 0,
            edges_resolved,
            modules: modules.into_iter().collect(),
        })
    }
    fn bind_edit(
        &self,
        g: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        bind::edit(g, input)
    }
    fn project(&self, g: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
        self.project_modules(g, &g.get_modules().into_iter().collect())
    }
    fn project_modules(
        &self,
        g: &SemanticGraph,
        modules: &BTreeSet<String>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut out = vec![];
        for module in modules {
            let mut nodes = g
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "blood")
                .collect::<Vec<_>>();
            nodes.sort_by_key(|n| (bind::moved(n), n.order_rank, &n.id));
            let Some(first) = nodes.first() else { continue };
            let path = first
                .file_path
                .clone()
                .unwrap_or_else(|| format!("{}.blood", module.replace("__", "/")));
            let mut code = String::new();
            for n in nodes {
                if n.file_path.as_ref().is_some_and(|p| p != &path) {
                    return Err(format!("Conflicting Blood paths for {module}"));
                }
                if bind::moved(n) && !code.ends_with('\n') {
                    code.push('\n');
                }
                code.push_str(&bind::render(g, n)?);
            }
            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: path.clone(),
                file_path: Some(path),
                generated_imports: vec![],
                code,
            });
        }
        Ok(out)
    }
    fn export_to_dir(&self, g: &SemanticGraph, dir: &Path) -> Result<Vec<String>, String> {
        self.project(g)?
            .into_iter()
            .map(|m| {
                crate::write_output_file(dir, &m.file_name, m.code)?;
                Ok(m.file_name)
            })
            .collect()
    }
    fn discover_tests(&self, g: &SemanticGraph) -> Result<Vec<crate::plugin::TestCase>, String> {
        g.nodes
            .values()
            .filter(|n| {
                n.language == "blood"
                    && (n.name.starts_with("test ") || n.name.starts_with("prop "))
            })
            .map(|n| {
                Ok(crate::plugin::TestCase {
                    node_id: n.id.clone(),
                    witness: Witness {
                        id: n.id.clone(),
                        description: n.name.clone(),
                        code: bind::render(g, n)?,
                        target_nodes: std::iter::once(n.id.clone())
                            .chain(n.edges.iter().map(|e| e.to.clone()))
                            .collect(),
                    },
                })
            })
            .collect()
    }
    fn verify(&self, g: &SemanticGraph, w: &[Witness]) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(g, w, &SandboxPolicy::default())
    }
    fn verify_with_sandbox(
        &self,
        g: &SemanticGraph,
        w: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        Ok(Overlay::default().verify(g, w, policy))
    }
    fn verifier_fingerprint_identity(&self) -> Option<String> {
        Some(format!(
            "blood-query-v2:{}",
            crate::cache::compiler_digest("blood").unwrap_or_else(|| "missing".into())
        ))
    }
    fn extract_resources(&self, g: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        let mut exports = BTreeMap::new();
        for n in g
            .nodes
            .values()
            .filter(|n| n.language == "blood" && n.kind == NodeKind::Function && n.exported)
        {
            for a in syntax::lex(&n.body)?.windows(5) {
                if a[0].text == "@" && a[1].text == "export" && a[2].text == "(" && a[4].text == ")"
                {
                    let key = a[3].text.trim_matches('"');
                    if exports.insert(key, n).is_some() {
                        return Err(format!("Ambiguous Blood export {key}"));
                    }
                }
            }
        }
        let mut links = PolyglotResourceLinkResult::default();
        if exports.is_empty() {
            return Ok(links);
        }
        for n in g
            .nodes
            .values()
            .filter(|n| matches!(n.language.as_str(), "ts" | "svelte"))
        {
            let Ok(tokens) = syntax::lex(&n.body) else {
                continue;
            };
            for call in tokens.windows(4) {
                if call[0].text == "exports" && call[1].text == "." && call[3].text == "(" {
                    if let Some(target) = exports.get(call[2].text) {
                        links.added_edges.push((
                            n.id.clone(),
                            Edge {
                                to: target.id.clone(),
                                kind: EdgeKind::UsesResource,
                            },
                        ));
                        links
                            .added_assumptions
                            .push((n.id.clone(), g.assume_contract(&target.id)?));
                    }
                }
            }
        }
        Ok(links)
    }
}
