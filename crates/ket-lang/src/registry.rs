use ket_core::{
    Assumption, Edge, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule, SemanticGraph,
    SemanticNode, VerificationResult, Witness,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct LanguageIngestOutput {
    pub graph: SemanticGraph,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub nodes_extracted: usize,
    pub edges_resolved: usize,
    pub modules: Vec<ModuleName>,
}

#[derive(Debug, Clone)]
pub struct LanguageBindRequest {
    pub module: ModuleName,
    pub code: String,
    pub target_node_id: Option<NodeId>,
    pub behavior_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundSymbol {
    pub identifier: String,
    pub resolved_node_id: NodeId,
    pub resolved_module: ModuleName,
    pub edge_kind: ket_core::EdgeKind,
}

#[derive(Debug, Clone)]
pub struct LanguageBindResult {
    pub ops: Vec<GraphOp>,
    pub assumes: Vec<Assumption>,
    pub bound_symbols: Vec<BoundSymbol>,
}

#[derive(Debug, Default, Clone)]
pub struct PolyglotResourceLinkResult {
    pub added_nodes: Vec<SemanticNode>,
    pub added_edges: Vec<(NodeId, Edge)>,
    pub added_assumptions: Vec<(NodeId, Assumption)>,
}

pub trait LanguageAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String>;
    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String>;
    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String>;
    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String>;
    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String>;

    fn extract_resources(&self, _graph: &SemanticGraph) -> PolyglotResourceLinkResult {
        PolyglotResourceLinkResult::default()
    }
}

/// Tier-2 External Language Plugin Pin (verified via SHA-512 before execution).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalLanguagePluginPin {
    pub id: String,
    pub extensions: Vec<String>,
    pub entry_path: String,
    pub expected_sha512: String,
}

pub fn verify_external_plugin_digest(pin: &ExternalLanguagePluginPin) -> Result<String, String> {
    let p = Path::new(&pin.entry_path);
    if !p.exists() {
        return Err(format!("Plugin entry not found: {}", pin.entry_path));
    }
    let bytes = fs::read(p).map_err(|e| e.to_string())?;
    let mut h = Sha512::new();
    h.update(&bytes);
    let actual = hex::encode(h.finalize());
    if actual != pin.expected_sha512 {
        return Err(format!(
            "Plugin \"{}\" SHA-512 mismatch (possible tampering)",
            pin.id
        ));
    }
    Ok(actual)
}

type AdapterFactory = Box<dyn Fn() -> Arc<dyn LanguageAdapter> + Send + Sync>;
type ResourceLinker = Box<dyn Fn(&SemanticGraph) -> PolyglotResourceLinkResult + Send + Sync>;

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".ket",
    ".next",
    ".svelte-kit",
    "dist",
    "target",
    "__pycache__",
    ".venv",
];

#[derive(Debug, Clone)]
pub struct PolyglotIngestSummary {
    pub graph: SemanticGraph,
    pub languages_detected: Vec<String>,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub nodes_extracted: usize,
    pub edges_resolved: usize,
    pub polyglot_resources_linked: usize,
}

/// Lazy-loading language adapter registry.
///
/// Pure TS repos never instantiate Rust, Svelte, or Python adapters; polyglot repos (e.g., Tauri)
/// detect and unify all present languages into ONE `SemanticGraph` with cross-language IPC edges.
pub struct LanguageRegistry {
    factories: BTreeMap<String, AdapterFactory>,
    ext_to_lang: BTreeMap<String, String>,
    loaded: RwLock<BTreeMap<String, Arc<dyn LanguageAdapter>>>,
    resource_linkers: Vec<ResourceLinker>,
}

impl std::fmt::Debug for LanguageRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanguageRegistry")
            .field("registered", &self.factories.keys().collect::<Vec<_>>())
            .field(
                "loaded",
                &self.loaded.read().unwrap().keys().cloned().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Default for LanguageRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl LanguageRegistry {
    pub fn new() -> Self {
        Self {
            factories: BTreeMap::new(),
            ext_to_lang: BTreeMap::new(),
            loaded: RwLock::new(BTreeMap::new()),
            resource_linkers: Vec::new(),
        }
    }

    pub fn register_lazy<F>(&mut self, id: &str, extensions: &[&str], factory: F)
    where
        F: Fn() -> Arc<dyn LanguageAdapter> + Send + Sync + 'static,
    {
        self.factories.insert(id.to_string(), Box::new(factory));
        for ext in extensions {
            self.ext_to_lang.insert(ext.to_ascii_lowercase(), id.to_string());
        }
    }

    pub fn register_resource_linker<F>(&mut self, linker: F)
    where
        F: Fn(&SemanticGraph) -> PolyglotResourceLinkResult + Send + Sync + 'static,
    {
        self.resource_linkers.push(Box::new(linker));
    }

    pub fn is_loaded(&self, id: &str) -> bool {
        self.loaded.read().unwrap().contains_key(id)
    }

    pub fn get_adapter(&self, id: &str) -> Result<Arc<dyn LanguageAdapter>, String> {
        if let Some(a) = self.loaded.read().unwrap().get(id).cloned() {
            return Ok(a);
        }
        let factory = self
            .factories
            .get(id)
            .ok_or_else(|| format!("No LanguageAdapter registered for \"{id}\""))?;
        let instance = factory();
        self.loaded
            .write()
            .unwrap()
            .insert(id.to_string(), instance.clone());
        Ok(instance)
    }

    pub fn detect_languages_in_dir(&self, root_dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, ext_to_lang: &BTreeMap<String, String>, found: &mut BTreeSet<String>) {
            let Ok(rd) = fs::read_dir(dir) else {
                return;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, ext_to_lang, found);
                } else {
                    if name.ends_with(".d.ts") || name.ends_with(".test.ts") || name.ends_with(".test.tsx") {
                        continue;
                    }
                    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                        let key = format!(".{}", ext.to_ascii_lowercase());
                        if let Some(lang) = ext_to_lang.get(&key) {
                            found.insert(lang.clone());
                        }
                    }
                }
            }
        }
        let mut found = BTreeSet::new();
        if root_dir.exists() {
            walk(root_dir, &self.ext_to_lang, &mut found);
        }
        found.into_iter().collect()
    }

    pub fn ingest_polyglot_repo(&self, root_dir: &Path) -> Result<PolyglotIngestSummary, String> {
        fn apply_link(
            graph: &mut SemanticGraph,
            res: PolyglotResourceLinkResult,
            polyglot_resources_linked: &mut usize,
            edges_resolved: &mut usize,
        ) {
            for n in res.added_nodes {
                graph.upsert_node(n);
                *polyglot_resources_linked += 1;
            }
            for (from, edge) in res.added_edges {
                if graph.add_edge(&from, edge) {
                    *edges_resolved += 1;
                }
            }
        }

        let languages_detected = self.detect_languages_in_dir(root_dir);
        let mut collected_nodes = Vec::new();
        let mut files_ingested = 0;
        let mut assets_ingested = 0;
        let mut edges_resolved = 0;
        let mut loaded_adapters = Vec::new();

        for lang_id in &languages_detected {
            let adapter = self.get_adapter(lang_id)?;
            loaded_adapters.push(adapter.clone());
            let out = adapter.ingest(root_dir)?;
            files_ingested += out.files_ingested;
            assets_ingested += out.assets_ingested;
            edges_resolved += out.edges_resolved;
            for node in out.graph.nodes.values() {
                collected_nodes.push(node.clone());
            }
        }
        let mut graph = SemanticGraph::new(collected_nodes);

        let mut polyglot_resources_linked = 0;

        for adapter in &loaded_adapters {
            let res = adapter.extract_resources(&graph);
            apply_link(
                &mut graph,
                res,
                &mut polyglot_resources_linked,
                &mut edges_resolved,
            );
        }
        for linker in &self.resource_linkers {
            let res = linker(&graph);
            apply_link(
                &mut graph,
                res,
                &mut polyglot_resources_linked,
                &mut edges_resolved,
            );
        }

        Ok(PolyglotIngestSummary {
            nodes_extracted: graph.nodes.len(),
            graph,
            languages_detected,
            files_ingested,
            assets_ingested,
            edges_resolved,
            polyglot_resources_linked,
        })
    }

    pub fn export_polyglot_graph(
        &self,
        graph: &SemanticGraph,
        out_dir: &Path,
    ) -> Result<Vec<String>, String> {
        let mut present_langs = BTreeSet::new();
        for node in graph.nodes.values() {
            if node.kind == NodeKind::Asset {
                present_langs.insert("ts".to_string());
            } else if node.kind != NodeKind::TauriCommand {
                present_langs.insert(node.language.clone());
            }
        }
        let mut written = BTreeSet::new();
        for lang in present_langs {
            if !self.factories.contains_key(&lang) {
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            for f in adapter.export_to_dir(graph, out_dir)? {
                written.insert(f);
            }
        }
        Ok(written.into_iter().collect())
    }

    /// Incrementally export ONLY files belonging to modules whose nodes changed between `prev`
    /// and `next` (computed via `O(k log N)` Merkle diff), avoiding full-repo disk writes!
    pub fn export_dirty_modules(
        &self,
        prev: &SemanticGraph,
        next: &SemanticGraph,
        out_dir: &Path,
    ) -> Result<Vec<String>, String> {
        let dirty_mods = prev.dirty_modules(next);
        if dirty_mods.is_empty() {
            return Ok(Vec::new());
        }
        let mut dirty_sub = SemanticGraph::default();
        let mut touched_langs = BTreeSet::new();
        for module in &dirty_mods {
            for node in next.get_nodes_by_module(module) {
                if node.kind == NodeKind::Asset {
                    touched_langs.insert("ts".to_string());
                } else if node.kind != NodeKind::TauriCommand {
                    touched_langs.insert(node.language.clone());
                }
                dirty_sub.upsert_node(node.clone());
                for edge in &node.edges {
                    if let Some(target) = next.get_node(&edge.to) {
                        if !dirty_sub.nodes.contains_key(&target.id) {
                            dirty_sub.upsert_node(target.clone());
                        }
                    }
                }
            }
        }

        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for lang in touched_langs {
            if !self.factories.contains_key(&lang) {
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            for m in adapter.project(&dirty_sub)? {
                if !dirty_mods.contains(&m.module_name) {
                    continue;
                }
                let dest = out_dir.join(m.file_path.as_deref().unwrap_or(&m.file_name));
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&dest, m.code).map_err(|e| e.to_string())?;
                written.push(dest.to_string_lossy().to_string());
            }
        }
        Ok(written)
    }

    /// Run language verifiers across all languages present in `graph` and aggregate errors/witnesses.
    pub fn verify_polyglot_graph(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        let mut present_langs = BTreeSet::new();
        for node in graph.nodes.values() {
            if !matches!(node.kind, NodeKind::Asset | NodeKind::TauriCommand) {
                present_langs.insert(node.language.clone());
            }
        }
        let mut type_errors = Vec::new();
        let mut witness_results = Vec::new();
        let mut proj_ms = 0.0;
        let mut type_ms = 0.0;
        let mut wit_ms = 0.0;
        let mut total_ms = 0.0;

        for lang in present_langs {
            if !self.factories.contains_key(&lang) {
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            let res = adapter.verify(graph, witnesses)?;
            type_errors.extend(res.type_errors);
            witness_results.extend(res.witness_results);
            proj_ms += res.timings.projection_ms;
            type_ms += res.timings.typecheck_ms;
            wit_ms += res.timings.witnesses_ms;
            total_ms += res.timings.total_ms;
        }

        let ok = type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
        Ok(VerificationResult {
            ok,
            type_errors,
            witness_results,
            timings: ket_core::VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
            },
        })
    }
}
