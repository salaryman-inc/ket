#![forbid(unsafe_code)]
mod bind;
mod syntax;
include!("../../worker.rs");
use ket_core::{
    Contract, Edge, EdgeKind, GraphOp, NodeKind, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use ket_lang::blood::bind::{moved, render};
use ket_lang::BoundSymbol;

struct Blood;
struct Session {
    root: PathBuf,
    modules: BTreeSet<String>,
    index: SemanticGraph,
}

impl StagedParse for Session {
    fn index_files(&mut self, files: &[PathBuf], sources: &Sources<'_>) -> Result<(), String> {
        for file in files {
            let path = file
                .strip_prefix(&self.root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let module = ket_lang::official::module("blood", &path).ok_or("Invalid Blood path")?;
            if !self.modules.insert(module.clone()) {
                return Err(format!("Ambiguous Blood module {module}"));
            }
            for node in syntax::parse(&module, &path, sources[file])? {
                self.index.upsert_node(node);
            }
        }
        Ok(())
    }
    fn emit_files(
        &mut self,
        files: &[PathBuf],
        _: &Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        files
            .iter()
            .map(|file| {
                let path = file
                    .strip_prefix(&self.root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let module =
                    ket_lang::official::module("blood", &path).ok_or("Invalid Blood path")?;
                let mut nodes = self
                    .index
                    .get_nodes_by_module(&module)
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>();
                nodes.sort_by_key(|n| n.order_rank);
                for n in &mut nodes {
                    bind::resolve(&self.index, n)?;
                }
                Ok(nodes)
            })
            .collect()
    }
}

impl Adapter for Blood {
    fn id(&self) -> &'static str {
        "blood"
    }
    fn extensions(&self) -> Vec<&str> {
        vec![".blood"]
    }
    fn merge_units(&self, source: &str) -> Result<Units, String> {
        let mut start = 0;
        Ok(Units::Structural(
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

    fn begin_parse(
        &self,
        root: PathBuf,
        _: Option<String>,
    ) -> Result<Box<dyn StagedParse>, String> {
        Ok(Box::new(Session {
            root,
            modules: BTreeSet::new(),
            index: SemanticGraph::new(vec![]),
        }))
    }
    fn ingest_files(
        &self,
        root: &Path,
        files: &[PathBuf],
        sources: &Sources<'_>,
    ) -> Result<LanguageIngestOutput, String> {
        let mut session = self.begin_parse(root.into(), None)?;
        session.index_files(files, sources)?;
        let nodes: Vec<_> = session
            .emit_files(files, sources)?
            .into_iter()
            .flatten()
            .collect();
        let graph = SemanticGraph::new(nodes);
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            edges_resolved: graph.nodes.values().map(|n| n.edges.len()).sum(),
            modules: graph.get_modules().into_iter().collect(),
            files_ingested: files.len(),
            assets_ingested: 0,
            graph,
        })
    }
    fn bind_edit(
        &self,
        g: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        bind::edit(g, input)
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
            nodes.sort_by_key(|n| (moved(n), n.order_rank, &n.id));
            let Some(first) = nodes.first() else { continue };
            let path = first
                .file_path
                .as_deref()
                .map_or_else(|| format!("{}.blood", module.replace("__", "/")), str::to_owned);
            let mut code = String::new();
            for n in nodes {
                if n.file_path.as_deref().is_some_and(|p| p != path) {
                    return Err(format!("Conflicting Blood paths for {module}"));
                }
                if moved(n) && !code.ends_with('\n') {
                    code.push('\n');
                }
                code.push_str(&render(g, n)?);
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
}
fn analyze(_: &Value) -> Result<Value, String> {
    Err("Unknown analysis".into())
}
fn main() {
    serve(&Blood);
}
