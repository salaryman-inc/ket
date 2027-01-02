use ket_core::{
    Assumption, Edge, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule, SemanticGraph,
    SemanticNode, VerificationResult, Witness,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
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

/// Raw extracted nodes returned by an adapter before unified graph construction.
#[derive(Debug, Clone)]
pub struct LanguageIngestNodes {
    pub nodes: Vec<SemanticNode>,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub edges_resolved: usize,
    pub modules: Vec<ModuleName>,
}

/// Compacted `Arc<SemanticNode>` batch returned by an adapter before unified graph construction.
#[derive(Debug, Clone)]
pub struct LanguageIngestArcs {
    pub nodes: Vec<Arc<SemanticNode>>,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub edges_resolved: usize,
    pub modules: Vec<ModuleName>,
}

/// Summary statistics returned by a streaming language ingestion pass.
#[derive(Debug, Clone, Default)]
pub struct LanguageIngestStreamStats {
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub edges_resolved: usize,
    pub modules: Vec<ModuleName>,
}

/// Summary returned by [`LanguageRegistry::ingest_polyglot_streaming`] before cross-file linking.
#[derive(Debug, Clone)]
pub struct StreamingPolyglotSummary {
    pub languages_detected: Vec<String>,
    pub loaded_language_ids: Vec<String>,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub nodes_streamed: usize,
    pub edges_resolved: usize,
    pub has_custom_resource_linkers: bool,
    pub has_adapter_resource_extractors: bool,
    pub has_resource_registry: bool,
    pub has_any_derived_sidecars: bool,
    pub gate_metrics: ket_core::ByteBudgetMetrics,
}

/// Group nodes that share a derived module name by distinct source `file_path`.
///
/// Pathless nodes (`file_path == None`) remain compatible: if every explicit node in the
/// group shares one `file_path`, pathless nodes join that path; otherwise they fall back
/// to `default_path()`.
pub fn group_module_nodes_by_path<'a>(
    nodes: &[&'a SemanticNode],
    default_path: impl FnOnce() -> String,
) -> BTreeMap<String, Vec<&'a SemanticNode>> {
    let mut explicit_paths = BTreeSet::new();
    for node in nodes {
        if let Some(fp) = node.file_path.as_deref() {
            explicit_paths.insert(fp);
        }
    }
    let fallback_path = if explicit_paths.len() == 1 {
        (*explicit_paths
            .iter()
            .next()
            .expect("single explicit path"))
        .to_owned()
    } else {
        default_path()
    };
    let mut by_path: BTreeMap<String, Vec<&'a SemanticNode>> = BTreeMap::new();
    for &node in nodes {
        let path = node
            .file_path
            .as_deref()
            .map_or_else(|| fallback_path.clone(), str::to_owned);
        by_path.entry(path).or_default().push(node);
    }
    by_path
}

/// Resolve an existing declaration node for `bind_edit`, respecting `file_path` when provided.
///
/// When `file_path` is `Some(fp)`, only nodes whose `file_path` matches `fp` (or pathless
/// legacy nodes with `file_path == None`) are eligible; nodes explicitly belonging to a
/// different source file with the same derived module name are never matched.
pub fn find_bind_target<'a>(
    graph: &'a SemanticGraph,
    lang: &str,
    module: &str,
    name: &str,
    file_path: Option<&str>,
) -> Option<&'a SemanticNode> {
    let Some(fp) = file_path else {
        return graph
            .find_by_module_and_name(module, name)
            .filter(|n| n.language == lang);
    };
    let mut exact: Option<&'a SemanticNode> = None;
    let mut pathless: Option<&'a SemanticNode> = None;
    for node in graph.get_nodes_by_module(module) {
        if node.language != lang || node.name != name {
            continue;
        }
        match node.file_path.as_deref() {
            Some(node_fp) if node_fp == fp => {
                if exact.is_none_or(|cur| node.id < cur.id) {
                    exact = Some(node);
                }
            }
            None => {
                if pathless.is_none_or(|cur| node.id < cur.id) {
                    pathless = Some(node);
                }
            }
            Some(_) => {}
        }
    }
    exact.or(pathless)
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

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolyglotResourceLinkResult {
    pub added_nodes: Vec<SemanticNode>,
    pub added_edges: Vec<(NodeId, Edge)>,
    pub added_assumptions: Vec<(NodeId, Assumption)>,
}

/// Summary returned by incremental polyglot resource re-linking.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncrementalRelinkReport {
    pub updated_resource_ids: Vec<NodeId>,
    pub removed_resource_ids: Vec<NodeId>,
    pub relinked_node_ids: Vec<NodeId>,
}

pub trait LanguageAdapter: Send + Sync {
    /// Return lossless structural units or explicitly opt into bounded line merging.
    /// Errors (including unsupported handlers) are terminal.
    fn merge_units(&self, _source: &str) -> Result<crate::source_merge::Units, String> {
        Err("Adapter does not support lossless source merging".into())
    }

    /// Optional lossless proposal, with byte ranges for base, sorted writers and result.
    fn propose_merge(
        &self,
        _base: &str,
        _writers: &[&str],
    ) -> Result<Option<crate::source_merge::Proposal>, String> {
        Ok(None)
    }

    /// External test cases are transplanted onto the base by the host.
    fn discover_tests(
        &self,
        _graph: &SemanticGraph,
    ) -> Result<Vec<crate::plugin::TestCase>, String> {
        Ok(Vec::new())
    }

    fn source_worker(self: Arc<Self>) -> Option<Arc<crate::ExternalPluginAdapter>> {
        None
    }
    fn id(&self) -> &str;
    fn extensions(&self) -> Vec<&str>;

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String>;
    /// The registry provides the prefiltered source paths for adapters that support it.
    fn ingest_files(
        &self,
        source_dir: &Path,
        _files: &[PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        self.ingest(source_dir)
    }

    /// Return extracted nodes without constructing an intermediate `SemanticGraph`.
    fn ingest_files_nodes(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestNodes, String> {
        let out = self.ingest_files(source_dir, files)?;
        Ok(LanguageIngestNodes {
            nodes: out.graph.nodes.values().cloned().collect(),
            files_ingested: out.files_ingested,
            assets_ingested: out.assets_ingested,
            edges_resolved: out.edges_resolved,
            modules: out.modules,
        })
    }

    /// Return compacted `Arc<SemanticNode>` handles directly without retaining an intermediate
    /// contiguous `Vec<SemanticNode>` during polyglot ingestion.
    fn ingest_files_arcs(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestArcs, String> {
        let out = self.ingest_files_nodes(source_dir, files)?;
        let nodes = out
            .nodes
            .into_iter()
            .map(|mut node| {
                node.compact();
                Arc::new(node)
            })
            .collect();
        Ok(LanguageIngestArcs {
            nodes,
            files_ingested: out.files_ingested,
            assets_ingested: out.assets_ingested,
            edges_resolved: out.edges_resolved,
            modules: out.modules,
        })
    }

    /// Ingest candidate source files that matched this language by extension without a prior
    /// full-file `is_text` pass; non-text (binary or invalid UTF-8) files are skipped so the
    /// caller can fall back to asset ingestion.
    fn ingest_candidate_files_arcs(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestArcs, String> {
        let mut text_files = Vec::with_capacity(files.len());
        for path in files {
            if crate::files::is_text(path)? {
                text_files.push(path.clone());
            }
        }
        if text_files.is_empty() {
            return Ok(LanguageIngestArcs {
                nodes: Vec::new(),
                files_ingested: 0,
                assets_ingested: 0,
                edges_resolved: 0,
                modules: Vec::new(),
            });
        }
        self.ingest_files_arcs(source_dir, &text_files)
    }

    /// Stream extracted nodes directly into `on_node` under bounded memory and backpressure.
    #[allow(clippy::too_many_arguments)]
    fn ingest_files_streaming_with_budget(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
        skip_non_text: bool,
        _budget: &ket_core::IngestBudgetConfig,
        _gate: &ket_core::ByteBudgetGate,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        on_node: &mut dyn FnMut(SemanticNode) -> Result<(), String>,
    ) -> Result<LanguageIngestStreamStats, String> {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("Ingestion cancelled before adapter ingest".into());
        }
        let out = if skip_non_text {
            self.ingest_candidate_files_arcs(source_dir, files)?
        } else {
            self.ingest_files_arcs(source_dir, files)?
        };
        for arc_node in out.nodes {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("Ingestion cancelled while streaming adapter nodes".into());
            }
            let node = Arc::try_unwrap(arc_node).unwrap_or_else(|a| (*a).clone());
            on_node(node)?;
        }
        Ok(LanguageIngestStreamStats {
            files_ingested: out.files_ingested,
            assets_ingested: out.assets_ingested,
            edges_resolved: out.edges_resolved,
            modules: out.modules,
        })
    }

    /// Return `true` when this adapter synthesizes additional resources in [`Self::extract_resources`].
    fn has_resource_extractor(&self) -> bool {
        false
    }

    /// Retire any idle worker process owned by this adapter without disturbing active requests.
    fn retire_idle_worker(&self) -> bool {
        false
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String>;
    /// Bind an edit scoped to a specific repository-relative source path when available,
    /// so colliding derived module names never cross-bind declarations across sibling files.
    fn bind_edit_for_path(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
        file_path: Option<&str>,
    ) -> Result<LanguageBindResult, String> {
        let _ = file_path;
        self.bind_edit(graph, input)
    }
    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String>;
    /// Project only the specified modules in `O(|modules|)` time without touching unchanged modules.
    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        Ok(self
            .project(graph)?
            .into_iter()
            .filter(|m| modules.contains(&m.module_name))
            .collect())
    }
    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String>;
    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String>;

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let _ = policy;
        self.verify(graph, witnesses)
    }

    fn extract_resources(&self, _graph: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        Ok(PolyglotResourceLinkResult::default())
    }

    /// Optional canonical identity included in verification cache fingerprints.
    ///
    /// External plugins include their pinned `SHA-512` digest, ABI protocol version,
    /// effective runtime, and runtime arguments so upgrading or reconfiguring a plugin
    /// never collides with cached verdicts.
    fn verifier_fingerprint_identity(&self) -> Option<String> {
        None
    }

    /// Checked variant of [`Self::verifier_fingerprint_identity`] that fails closed with
    /// [`ket_core::EvidenceReason::UnknownInput`] when the adapter's worker, runtime, or verifier
    /// tool cannot be resolved, instead of yielding a stable fallback identity.
    fn verifier_fingerprint_identity_checked(
        &self,
    ) -> Result<Option<String>, ket_core::EvidenceReason> {
        Ok(self.verifier_fingerprint_identity())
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
    if pin.expected_sha512.len() != 128
        || !pin.expected_sha512.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "Plugin \"{}\" has missing or malformed SHA-512 pin (expected 128 hex chars)",
            pin.id
        ));
    }
    let p = Path::new(&pin.entry_path);
    if !p.exists() {
        return Err(format!("Plugin entry not found: {}", pin.entry_path));
    }
    let bytes = fs::read(p).map_err(|e| e.to_string())?;
    let mut h = Sha512::new();
    h.update(&bytes);
    let actual = hex::encode(h.finalize());
    if !actual.eq_ignore_ascii_case(&pin.expected_sha512) {
        return Err(format!(
            "Plugin \"{}\" SHA-512 mismatch (possible tampering)",
            pin.id
        ));
    }
    Ok(actual)
}

type PackageGuard = Box<dyn Fn() -> Result<(), String> + Send + Sync>;
type AdapterFactory = Box<dyn Fn() -> Result<Arc<dyn LanguageAdapter>, String> + Send + Sync>;
type FormatMatcher = Box<dyn Fn(&str, &[u8]) -> bool + Send + Sync>;
type ResourceLinker = Box<dyn Fn(&SemanticGraph) -> PolyglotResourceLinkResult + Send + Sync>;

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
    /// Used only by disk and Git projection clients.
    pub formatters: Option<crate::ProjectionFormatters>,
    external: BTreeSet<String>,
    packages: BTreeSet<String>,
    plugin_fingerprints: BTreeMap<String, String>,
    guards: BTreeMap<String, PackageGuard>,
    matchers: BTreeMap<String, FormatMatcher>,
    opaque: BTreeSet<String>,
    factories: BTreeMap<String, AdapterFactory>,
    ext_to_lang: BTreeMap<String, String>,
    loaded: RwLock<BTreeMap<String, Arc<dyn LanguageAdapter>>>,
    resource_linkers: Vec<ResourceLinker>,
    has_custom_resource_linkers: bool,
    resource_registry: Option<Arc<crate::resource::ResourceRegistry>>,
    test_runner_registry: Arc<crate::test_runner::TestRunnerRegistry>,
    semantic_key_cache: Arc<crate::semantic_key::SemanticKeyCache>,
    canonical_projection_cache: Arc<crate::canonical_cache::CanonicalProjectionCache>,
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
            formatters: None,
            external: BTreeSet::new(),
            packages: BTreeSet::new(),
            plugin_fingerprints: BTreeMap::new(),
            guards: BTreeMap::new(),
            matchers: BTreeMap::new(),
            opaque: BTreeSet::new(),
            factories: BTreeMap::new(),
            ext_to_lang: BTreeMap::new(),
            loaded: RwLock::new(BTreeMap::new()),
            resource_linkers: Vec::new(),
            has_custom_resource_linkers: false,
            resource_registry: None,
            test_runner_registry: Arc::new(
                crate::test_runner::TestRunnerRegistry::with_first_party_defaults(),
            ),
            semantic_key_cache: Arc::new(crate::semantic_key::SemanticKeyCache::in_memory()),
            canonical_projection_cache: Arc::new(
                crate::canonical_cache::CanonicalProjectionCache::in_memory(),
            ),
        }
    }

    /// Access the independent test runner plugin registry attached to this workspace.
    pub const fn test_runners(&self) -> &Arc<crate::test_runner::TestRunnerRegistry> {
        &self.test_runner_registry
    }

    /// Replace the attached [`crate::test_runner::TestRunnerRegistry`].
    pub fn set_test_runner_registry(
        &mut self,
        registry: Arc<crate::test_runner::TestRunnerRegistry>,
    ) {
        self.test_runner_registry = registry;
    }

    /// Register a test runner plugin directly on the attached test runner registry.
    pub fn register_test_runner_plugin(
        &self,
        plugin: Arc<dyn crate::test_runner::TestRunnerPlugin>,
    ) {
        self.test_runner_registry.register(plugin);
    }

    /// Replace the registry's versioned semantic key cache (e.g., with a disk-backed
    /// workspace cache under `.ket/cache/semantic-keys.json`).
    pub fn set_semantic_key_cache(&mut self, cache: Arc<crate::semantic_key::SemanticKeyCache>) {
        self.semantic_key_cache = cache;
    }

    /// Access the registry's versioned semantic key cache.
    pub const fn semantic_key_cache(&self) -> &Arc<crate::semantic_key::SemanticKeyCache> {
        &self.semantic_key_cache
    }

    /// Replace the registry's versioned canonical projection cache (e.g., with a disk-backed
    /// workspace cache under `.ket/cache/canonical-projection.json`).
    pub fn set_canonical_projection_cache(
        &mut self,
        cache: Arc<crate::canonical_cache::CanonicalProjectionCache>,
    ) {
        self.canonical_projection_cache = cache;
    }

    /// Access the registry's versioned canonical projection cache.
    pub const fn canonical_projection_cache(
        &self,
    ) -> &Arc<crate::canonical_cache::CanonicalProjectionCache> {
        &self.canonical_projection_cache
    }

    /// Attach a lazy [`crate::resource::ResourceRegistry`] for semantic ingestion and projection
    /// of non-code resource files (structured data, Markdown/prose, and opaque assets).
    pub fn with_resource_registry(
        mut self,
        resource_registry: Arc<crate::resource::ResourceRegistry>,
    ) -> Self {
        self.resource_registry = Some(resource_registry);
        self
    }

    pub fn set_resource_registry(&mut self, registry: Arc<crate::ResourceRegistry>) {
        self.resource_registry = Some(registry);
    }

    /// Use the configured handlers, retaining built-in replay for a plugin-free graph.
    pub fn resources(&self) -> Arc<crate::resource::ResourceRegistry> {
        self.resource_registry
            .clone()
            .unwrap_or_else(|| Arc::new(crate::create_default_resource_registry()))
    }

    pub fn allows_resource(&self, path: &str) -> bool {
        !self.opaque.contains(path) && self.resource_registry.is_some()
    }

    /// Return the attached [`crate::resource::ResourceRegistry`], if configured.
    pub const fn resource_registry(&self) -> Option<&Arc<crate::resource::ResourceRegistry>> {
        self.resource_registry.as_ref()
    }

    pub(crate) fn is_package(&self, id: &str) -> bool {
        self.packages.contains(id)
    }

    pub fn register_lazy<F>(&mut self, id: &str, extensions: &[&str], factory: F)
    where
        F: Fn() -> Arc<dyn LanguageAdapter> + Send + Sync + 'static,
    {
        self.factories
            .insert(id.to_string(), Box::new(move || Ok(factory())));
        for ext in extensions {
            self.ext_to_lang.insert(ext.to_ascii_lowercase(), id.to_string());
        }
    }

    /// Defer acquisition until this language actually occurs in the selected graph.
    pub fn register_package<F>(
        &mut self,
        id: &str,
        extensions: &[String],
        load: F,
    ) -> Result<(), String>
    where
        F: Fn() -> Result<crate::ExternalPluginAdapter, String> + Send + Sync + 'static,
    {
        let replaces =
            crate::official::matches_package(id, extensions) && !self.external.contains(id);
        if (!replaces && self.has_adapter(id))
            || extensions.iter().any(|e| {
                self.ext_to_lang
                    .get(e)
                    .is_some_and(|owner| !replaces || owner != id)
            })
        {
            return Err(format!("Ambiguous plugin handler {id}"));
        }
        self.loaded
            .get_mut()
            .map_err(|_| "Registry poisoned")?
            .remove(id);
        self.packages.insert(id.into());
        self.external.insert(id.into());
        for ext in extensions {
            self.ext_to_lang.insert(ext.clone(), id.into());
        }
        self.factories
            .insert(id.into(), Box::new(move || Ok(Arc::new(load()?))));
        Ok(())
    }

    /// Register a `SHA-512`-pinned Tier-2 external language plugin after verifying its digest.
    pub fn register_external_plugin(
        &mut self,
        pin: ExternalLanguagePluginPin,
        policy: crate::SandboxPolicy,
    ) -> Result<(), String> {
        let adapter = Arc::new(crate::ExternalPluginAdapter::new(pin.clone(), policy)?);
        self.loaded
            .get_mut()
            .map_err(|_| "Adapter registry poisoned")?
            .remove(&pin.id);
        self.external.insert(pin.id.clone());
        self.plugin_fingerprints
            .insert(pin.id.clone(), format!("ext-v1:{}", pin.expected_sha512));
        let id = pin.id;
        let exts = pin.extensions;
        self.factories
            .insert(id.clone(), Box::new(move || Ok(adapter.clone())));
        for ext in exts {
            let normalized = if ext.starts_with('.') {
                ext.to_ascii_lowercase()
            } else {
                format!(".{}", ext.to_ascii_lowercase())
            };
            self.ext_to_lang.insert(normalized, id.clone());
        }
        Ok(())
    }

    /// Register a `SHA-512`-pinned Tier-2 external language plugin with an explicit runtime command.
    pub fn register_external_plugin_with_runtime(
        &mut self,
        pin: ExternalLanguagePluginPin,
        runtime: impl Into<String>,
        args: Vec<String>,
        policy: crate::SandboxPolicy,
    ) -> Result<(), String> {
        let runtime_str = runtime.into();
        let fp = format!("ext-v1:{}:{runtime_str}:{args:?}", pin.expected_sha512);
        let adapter = Arc::new(
            crate::ExternalPluginAdapter::new(pin.clone(), policy)?
                .with_runtime(runtime_str, args),
        );
        self.loaded
            .get_mut()
            .map_err(|_| "Adapter registry poisoned")?
            .remove(&pin.id);
        self.external.insert(pin.id.clone());
        self.plugin_fingerprints.insert(pin.id.clone(), fp);
        let id = pin.id;
        let exts = pin.extensions;
        self.factories
            .insert(id.clone(), Box::new(move || Ok(adapter.clone())));
        for ext in exts {
            let normalized = if ext.starts_with('.') {
                ext.to_ascii_lowercase()
            } else {
                format!(".{}", ext.to_ascii_lowercase())
            };
            self.ext_to_lang.insert(normalized, id.clone());
        }
        Ok(())
    }

    pub fn register_resource_linker<F>(&mut self, linker: F)
    where
        F: Fn(&SemanticGraph) -> PolyglotResourceLinkResult + Send + Sync + 'static,
    {
        self.has_custom_resource_linkers = true;
        self.resource_linkers.push(Box::new(linker));
    }

    pub(crate) fn register_builtin_resource_linker<F>(&mut self, linker: F)
    where
        F: Fn(&SemanticGraph) -> PolyglotResourceLinkResult + Send + Sync + 'static,
    {
        self.resource_linkers.push(Box::new(linker));
    }

    /// Return `true` when any non-default custom resource linker has been registered.
    pub const fn has_custom_resource_linkers(&self) -> bool {
        self.has_custom_resource_linkers
    }

    pub(crate) fn run_resource_linkers(
        &self,
        graph: &SemanticGraph,
    ) -> Vec<PolyglotResourceLinkResult> {
        self.resource_linkers.iter().map(|l| l(graph)).collect()
    }

    pub fn is_loaded(&self, id: &str) -> bool {
        self.loaded.read().unwrap().contains_key(id)
    }

    /// Returns `true` if a language adapter factory is registered for `id`.
    pub fn has_adapter(&self, id: &str) -> bool {
        self.factories.contains_key(id)
    }

    /// Recheck current publisher policy before reusing a warm worker.
    pub fn guard_package(
        &mut self,
        id: &str,
        guard: impl Fn() -> Result<(), String> + Send + Sync + 'static,
    ) {
        self.guards.insert(id.into(), Box::new(guard));
    }

    /// Record a deterministic version/digest fingerprint for a registered portable package.
    pub fn set_package_fingerprint(&mut self, id: &str, fingerprint: String) {
        self.plugin_fingerprints.insert(id.to_string(), fingerprint);
    }

    /// Returns `true` if `id` is registered as an external plugin or portable language package.
    pub fn is_external_adapter(&self, id: &str) -> bool {
        self.external.contains(id)
    }

    /// Returns `true` if `id` may produce plugin-discovered witnesses beyond built-in suite discovery.
    pub fn may_discover_plugin_tests(&self, id: &str) -> bool {
        self.has_adapter(id)
            && (self.external.contains(id) || !matches!(id, "ts" | "rs" | "py" | "svelte"))
    }

    /// Compute a stable cache-validation fingerprint for language adapter `id` (enforcing any
    /// publisher policy guard before returning). Returns `Ok(None)` for built-in host adapters
    /// that neither discover plugin tests nor override a language worker.
    pub fn plugin_witness_fingerprint(&self, id: &str) -> Result<Option<String>, String> {
        if !self.has_adapter(id) {
            return Ok(None);
        }
        if let Some(guard) = self.guards.get(id) {
            guard()?;
        }
        if let Some(fp) = self.plugin_fingerprints.get(id) {
            return Ok(Some(fp.clone()));
        }
        if id == "blood" && !self.external.contains("blood") {
            return Ok(Some("blood-source-v1".to_string()));
        }
        if matches!(id, "ts" | "rs" | "py" | "svelte") && !self.external.contains(id) {
            return Ok(None);
        }
        let adapter = self.get_adapter(id)?;
        Ok(Some(
            adapter
                .verifier_fingerprint_identity()
                .map_or_else(|| "uncacheable".to_string(), |fp| format!("adapter-v1:{fp}")),
        ))
    }

    /// Fast `O(|adapters|)` fingerprint of all witness-relevant adapters registered on this
    /// registry (never scans the graph or spawns external plugins).
    pub fn witness_registry_fingerprints(&self) -> Result<BTreeMap<String, String>, String> {
        let mut out = BTreeMap::new();
        for id in self.factories.keys() {
            if !self.external.contains(id) && matches!(id.as_str(), "ts" | "rs" | "py" | "svelte") {
                continue;
            }
            if let Some(fp) = self.plugin_witness_fingerprint(id)? {
                out.insert(id.clone(), fp);
            }
        }
        Ok(out)
    }

    pub fn has_portable_packages(&self) -> bool {
        !self.guards.is_empty() || self.resource_registry.is_some()
    }

    pub fn get_adapter(&self, id: &str) -> Result<Arc<dyn LanguageAdapter>, String> {
        if let Some(a) = self.loaded.read().unwrap().get(id).cloned() {
            if let Some(guard) = self.guards.get(id) {
                guard()?;
            }
            return Ok(a);
        }
        let factory = self
            .factories
            .get(id)
            .ok_or_else(|| format!("No LanguageAdapter registered for \"{id}\""))?;
        let mut loaded = self.loaded.write().unwrap();
        if let Some(instance) = loaded.get(id) {
            return Ok(instance.clone());
        }
        let instance = factory()?;
        loaded.insert(id.to_string(), instance.clone());
        Ok(instance)
    }

    /// Consider signed format hints only for new files without an assigned handler.
    pub fn register_matcher(
        &mut self,
        id: &str,
        matches: impl Fn(&str, &[u8]) -> bool + Send + Sync + 'static,
    ) {
        self.matchers.insert(id.into(), Box::new(matches));
    }

    pub fn language_for_content(&self, path: &str, bytes: &[u8]) -> Result<Option<&str>, String> {
        let assigned = self.language_for_path(path);
        if assigned.is_some() || self.opaque.contains(path) || self.matchers.is_empty() {
            return Ok(assigned);
        }
        let prefix = &bytes[..bytes.len().min(4096)];
        if self.claims_path(path, prefix) {
            return Ok(None);
        }
        let mut matches = self.matchers.iter().filter(|(_, f)| f(path, prefix));
        let result = matches.next().map(|(id, _)| id.as_str());
        if matches.next().is_some() {
            return Err(format!("Ambiguous language handlers for {path}"));
        }
        Ok(result)
    }

    /// Resolve eligible source files without instantiating or running any adapter.
    pub fn language_for_path(&self, path: &str) -> Option<&str> {
        if self.opaque.contains(path) {
            return None;
        }
        let ext = crate::files::source_extension(Path::new(path))?;
        self.ext_to_lang.get(&format!(".{ext}")).map(String::as_str)
    }

    pub const fn has_format_matchers(&self) -> bool {
        !self.matchers.is_empty()
    }

    pub(crate) fn native_blood(&self) -> bool {
        (!self.external.contains("blood") || self.is_package("blood")) && self.has_adapter("blood")
    }

    pub const fn has_external_plugins(&self) -> bool {
        !self.external.is_empty()
    }

    /// Preserve local opaque overrides and formatter configuration.
    pub fn inherit_settings(&mut self, other: &Self) {
        self.opaque.extend(other.opaque.iter().cloned());
        self.formatters.clone_from(&other.formatters);
        self.semantic_key_cache = Arc::clone(&other.semantic_key_cache);
        self.canonical_projection_cache = Arc::clone(&other.canonical_projection_cache);
    }

    pub fn extend_opaque_paths(&mut self, paths: &BTreeSet<String>) {
        self.opaque.extend(paths.iter().cloned());
    }

    pub fn set_opaque_paths(&mut self, paths: &BTreeSet<String>) {
        self.opaque.clone_from(paths);
    }

    /// Adding a package cannot retroactively claim an existing plain-text asset.
    pub fn claims_tracked_asset(&self, path: &str, bytes: &[u8]) -> bool {
        if self
            .language_for_path(path)
            .is_some_and(|id| self.packages.contains(id))
        {
            return self.resource_registry().is_some_and(|registry| {
                registry
                    .resolve_adapter_id(path, &crate::infer_media_type(path, bytes), bytes)
                    .is_some_and(|id| id != crate::resource::RESOURCE_ADAPTER_OPAQUE)
            });
        }
        self.claims_path(path, bytes)
    }

    pub fn claims_path(&self, path: &str, bytes: &[u8]) -> bool {
        Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                self.ext_to_lang
                    .contains_key(&format!(".{}", ext.to_ascii_lowercase()))
            })
            || self.resource_registry().is_some_and(|registry| {
                registry
                    .resolve_adapter_id(path, &crate::infer_media_type(path, bytes), bytes)
                    .is_some_and(|id| id != crate::resource::RESOURCE_ADAPTER_OPAQUE)
            })
    }

    pub fn detect_languages_in_dir(&self, root_dir: &Path) -> Vec<String> {
        crate::project_files(root_dir)
            .and_then(|files| self.sources_by_language(root_dir, &files))
            .map_or_else(|_| Vec::new(), |sources| sources.into_keys().collect())
    }

    fn sources_by_language(
        &self,
        root: &Path,
        files: &[PathBuf],
    ) -> Result<BTreeMap<String, Vec<PathBuf>>, String> {
        let mut by_language: BTreeMap<String, Vec<_>> = BTreeMap::new();
        let has_matchers = !self.matchers.is_empty();

        if !has_matchers {
            let mut candidates: Vec<(&str, &PathBuf)> = Vec::new();
            for path in files {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(lang) = self.language_for_path(&rel) {
                    candidates.push((lang, path));
                }
            }
            if candidates.len() >= 64 {
                let workers = std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(16)
                    .min(candidates.len());
                let chunk_size = candidates.len().div_ceil(workers);
                let chunk_results: Vec<Result<Vec<(&str, PathBuf)>, String>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for chunk in candidates.chunks(chunk_size) {
                            handles.push(scope.spawn(move || {
                                let mut kept = Vec::with_capacity(chunk.len());
                                for &(lang, path) in chunk {
                                    if crate::files::is_text(path)? {
                                        kept.push((lang, path.clone()));
                                    }
                                }
                                Ok::<_, String>(kept)
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("sources_by_language worker"))
                            .collect()
                    });
                for chunk in chunk_results {
                    for (lang, path) in chunk? {
                        by_language.entry(lang.to_owned()).or_default().push(path);
                    }
                }
            } else {
                for (lang, path) in candidates {
                    if crate::files::is_text(path)? {
                        by_language
                            .entry(lang.to_owned())
                            .or_default()
                            .push(path.clone());
                    }
                }
            }
            return Ok(by_language);
        }

        let classify_one = |path: &PathBuf| -> Result<Option<(String, PathBuf)>, String> {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let lang = if let Some(lang) = self.language_for_path(&rel) {
                Some(lang)
            } else {
                use std::io::Read;
                let mut prefix = Vec::new();
                fs::File::open(path)
                    .map_err(|e| e.to_string())?
                    .take(4096)
                    .read_to_end(&mut prefix)
                    .map_err(|e| e.to_string())?;
                self.language_for_content(&rel, &prefix)?
            };
            if let Some(lang) = lang {
                if crate::files::is_text(path)? {
                    return Ok(Some((lang.to_owned(), path.clone())));
                }
            }
            Ok(None)
        };

        if files.len() >= 64 {
            let workers = std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(8)
                .min(files.len());
            let chunk_size = files.len().div_ceil(workers);
            let chunk_results: Vec<Result<Vec<(String, PathBuf)>, String>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for chunk in files.chunks(chunk_size) {
                        handles.push(scope.spawn(move || {
                            let mut kept = Vec::new();
                            for path in chunk {
                                if let Some(entry) = classify_one(path)? {
                                    kept.push(entry);
                                }
                            }
                            Ok::<_, String>(kept)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("sources_by_language matcher worker"))
                        .collect()
                });
            for chunk in chunk_results {
                for (lang, path) in chunk? {
                    by_language.entry(lang).or_default().push(path);
                }
            }
        } else {
            for path in files {
                if let Some((lang, path)) = classify_one(path)? {
                    by_language.entry(lang).or_default().push(path);
                }
            }
        }
        Ok(by_language)
    }

    /// Retire any idle external or bundled language worker processes owned by this registry
    /// without disturbing workers currently handling concurrent requests.
    pub fn retire_idle_workers(&self) -> usize {
        let loaded: Vec<Arc<dyn LanguageAdapter>> = self
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        let mut retired = 0usize;
        for adapter in loaded {
            if adapter.retire_idle_worker() {
                retired += 1;
            }
        }
        retired + crate::official::retire_idle_workers()
    }

    pub fn ingest_polyglot_repo(&self, root_dir: &Path) -> Result<PolyglotIngestSummary, String> {
        self.ingest_polyglot_repo_with_store(
            root_dir,
            None,
            &crate::storage_codec::StorageCodecRegistry::default(),
        )
    }

    /// Stream-ingest a polyglot repository under bounded memory and backpressure, invoking
    /// `on_node` for each extracted language, resource, or asset node without retaining
    /// all node bodies in memory simultaneously.
    pub fn ingest_polyglot_streaming<F>(
        &self,
        root_dir: &Path,
        chunk_store: Option<&crate::chunk_store::ChunkStore>,
        codec_registry: &crate::storage_codec::StorageCodecRegistry,
        budget: &ket_core::IngestBudgetConfig,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        mut on_node: F,
    ) -> Result<StreamingPolyglotSummary, String>
    where
        F: FnMut(SemanticNode) -> Result<(), String>,
    {
        let check_cancel = |stage: &str| -> Result<(), String> {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(format!("Ingestion cancelled during {stage}"));
            }
            Ok(())
        };
        check_cancel("discovery")?;

        let t_discover = std::time::Instant::now();
        let files = crate::project_files(root_dir)?;
        ket_core::startup_profile_span(
            "ingest.discover_files",
            t_discover,
            &format!("files={}", files.len()),
        );
        check_cancel("classification")?;

        let t_classify = std::time::Instant::now();
        let skip_prefilter = !self.has_format_matchers();
        let by_language: BTreeMap<String, Vec<PathBuf>> = if skip_prefilter {
            let mut map: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
            for path in &files {
                let rel = path
                    .strip_prefix(root_dir)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(lang) = self.language_for_path(&rel) {
                    map.entry(lang.to_owned()).or_default().push(path.clone());
                }
            }
            map
        } else {
            self.sources_by_language(root_dir, &files)?
        };
        ket_core::startup_profile_span(
            "ingest.classify_languages",
            t_classify,
            &format!(
                "langs={} matched={}",
                by_language.len(),
                by_language.values().map(Vec::len).sum::<usize>()
            ),
        );
        let has_any_derived_sidecars = files.iter().any(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".ket-derived"))
        });

        let mut language_path_set: HashSet<&Path> =
            HashSet::with_capacity(by_language.values().map(Vec::len).sum());
        for paths in by_language.values() {
            for p in paths {
                language_path_set.insert(p.as_path());
            }
        }
        let mut non_lang_files: Vec<PathBuf> =
            Vec::with_capacity(files.len().saturating_sub(language_path_set.len()));
        let mut lang_files_all: Vec<PathBuf> = Vec::with_capacity(language_path_set.len());
        for path in files {
            if language_path_set.contains(path.as_path()) {
                lang_files_all.push(path);
            } else {
                non_lang_files.push(path);
            }
        }
        drop(language_path_set);

        let mut loaded_adapters: Vec<(String, Arc<dyn LanguageAdapter>, Vec<PathBuf>)> =
            Vec::with_capacity(by_language.len());
        let mut has_adapter_resource_extractors = false;
        let mut loaded_language_ids = Vec::with_capacity(by_language.len());
        for (lang_id, paths) in by_language {
            let adapter = self.get_adapter(&lang_id)?;
            if adapter.has_resource_extractor() {
                has_adapter_resource_extractors = true;
            }
            loaded_language_ids.push(lang_id.clone());
            loaded_adapters.push((lang_id, adapter, paths));
        }

        let input_budget = (budget.max_inflight_bytes / 3).max(64 * 1024);
        let output_budget = budget
            .max_inflight_bytes
            .saturating_sub(input_budget)
            .max(64 * 1024);
        let gate = ket_core::ByteBudgetGate::with_lane_budgets(input_budget, output_budget);
        let mut represented_files: HashSet<String> = HashSet::with_capacity(lang_files_all.len());
        let mut languages_detected = Vec::with_capacity(loaded_adapters.len());
        let mut files_ingested = 0usize;
        let mut assets_ingested = 0usize;
        let mut nodes_streamed = 0usize;
        let mut edges_resolved = 0usize;

        let max_lang_conc = budget
            .max_concurrent_languages
            .max(1)
            .min(loaded_adapters.len().max(1));

        if max_lang_conc == 1 || loaded_adapters.len() <= 1 {
            for (lang_id, adapter, paths) in &loaded_adapters {
                check_cancel(&format!("language {lang_id}"))?;
                let t_lang = std::time::Instant::now();
                let mut lang_nodes = 0usize;
                let stats = adapter.ingest_files_streaming_with_budget(
                    root_dir,
                    paths.as_slice(),
                    skip_prefilter,
                    budget,
                    &gate,
                    cancel,
                    &mut |node| {
                        if let Some(ref fp) = node.file_path {
                            represented_files.insert(fp.as_str().to_owned());
                        }
                        lang_nodes += 1;
                        nodes_streamed += 1;
                        on_node(node)
                    },
                );
                let _ = adapter.retire_idle_worker();
                let stats = stats?;
                ket_core::startup_profile_span(
                    &format!("ingest.worker.{lang_id}"),
                    t_lang,
                    &format!("files={} nodes={lang_nodes}", stats.files_ingested),
                );
                if stats.files_ingested > 0 || !skip_prefilter {
                    languages_detected.push(lang_id.clone());
                }
                files_ingested += stats.files_ingested;
                assets_ingested += stats.assets_ingested;
                edges_resolved += stats.edges_resolved;
            }
        } else {
            let next_lang_idx = std::sync::atomic::AtomicUsize::new(0);
            let (batch_tx, batch_rx) = std::sync::mpsc::sync_channel::<Vec<SemanticNode>>(4);
            let adapters_ref = &loaded_adapters;
            let gate_ref = &gate;
            let next_ref = &next_lang_idx;
            let mut per_lang_stats: Vec<Option<LanguageIngestStreamStats>> =
                vec![None; loaded_adapters.len()];

            let stream_res: Result<Vec<(usize, LanguageIngestStreamStats)>, String> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(max_lang_conc);
                    for _ in 0..max_lang_conc {
                        let tx = batch_tx.clone();
                        handles.push(scope.spawn(move || {
                            let mut finished = Vec::new();
                            loop {
                                if cancel.is_some_and(|c| {
                                    c.load(std::sync::atomic::Ordering::Relaxed)
                                }) {
                                    return Err("Ingestion cancelled during language dispatch".into());
                                }
                                let idx =
                                    next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if idx >= adapters_ref.len() {
                                    break;
                                }
                                let (lang_id, adapter, paths) = &adapters_ref[idx];
                                let t_lang = std::time::Instant::now();
                                let mut lang_nodes = 0usize;
                                let mut batch = Vec::with_capacity(64);
                                let stats = adapter.ingest_files_streaming_with_budget(
                                    root_dir,
                                    paths.as_slice(),
                                    skip_prefilter,
                                    budget,
                                    gate_ref,
                                    cancel,
                                    &mut |node| {
                                        lang_nodes += 1;
                                        batch.push(node);
                                        if batch.len() >= 64 {
                                            let send_batch = std::mem::replace(
                                                &mut batch,
                                                Vec::with_capacity(64),
                                            );
                                            tx.send(send_batch).map_err(|_| {
                                                "Streaming ingestion consumer stopped".to_string()
                                            })?;
                                        }
                                        Ok(())
                                    },
                                );
                                let _ = adapter.retire_idle_worker();
                                let stats = stats?;
                                if !batch.is_empty() {
                                    tx.send(batch).map_err(|_| {
                                        "Streaming ingestion consumer stopped".to_string()
                                    })?;
                                }
                                ket_core::startup_profile_span(
                                    &format!("ingest.worker.{lang_id}"),
                                    t_lang,
                                    &format!("files={} nodes={lang_nodes}", stats.files_ingested),
                                );
                                finished.push((idx, stats));
                            }
                            Ok::<_, String>(finished)
                        }));
                    }
                    drop(batch_tx);

                    let mut consumer_err: Option<String> = None;
                    for batch in batch_rx {
                        if consumer_err.is_some() {
                            continue;
                        }
                        for node in batch {
                            if let Some(ref fp) = node.file_path {
                                represented_files.insert(fp.as_str().to_owned());
                            }
                            nodes_streamed += 1;
                            if let Err(e) = on_node(node) {
                                consumer_err = Some(e);
                                break;
                            }
                        }
                    }

                    let mut all_stats = Vec::with_capacity(adapters_ref.len());
                    let mut worker_err: Option<String> = None;
                    for h in handles {
                        match h.join() {
                            Ok(Ok(part)) => all_stats.extend(part),
                            Ok(Err(e)) => {
                                if worker_err.is_none() {
                                    worker_err = Some(e);
                                }
                            }
                            Err(_) => {
                                if worker_err.is_none() {
                                    worker_err =
                                        Some("Streaming language worker thread panicked".into());
                                }
                            }
                        }
                    }
                    if let Some(e) = consumer_err {
                        return Err(e);
                    }
                    if let Some(e) = worker_err {
                        return Err(e);
                    }
                    Ok(all_stats)
                });
            for (idx, stats) in stream_res? {
                per_lang_stats[idx] = Some(stats);
            }
            for ((lang_id, _, _), stats_opt) in loaded_adapters.iter().zip(per_lang_stats) {
                if let Some(stats) = stats_opt {
                    if stats.files_ingested > 0 || !skip_prefilter {
                        languages_detected.push(lang_id.clone());
                    }
                    files_ingested += stats.files_ingested;
                    assets_ingested += stats.assets_ingested;
                    edges_resolved += stats.edges_resolved;
                }
            }
        }

        check_cancel("non-language assets")?;
        let res_reg_ref = self.resource_registry.as_deref();
        let opaque_ref = &self.opaque;
        let mut asset_interner = ket_core::ScopedNodeInterner::new();
        let t_assets = std::time::Instant::now();
        let non_lang_count = unrepresented_files_streaming(
            root_dir,
            non_lang_files,
            None,
            chunk_store,
            codec_registry,
            res_reg_ref,
            opaque_ref,
            has_any_derived_sidecars,
            budget,
            &gate,
            cancel,
            &mut |mut asset| {
                asset_interner.intern_node(&mut asset);
                asset.compact();
                nodes_streamed += 1;
                on_node(asset)
            },
        )?;
        assets_ingested += non_lang_count;
        ket_core::startup_profile_span(
            "ingest.unrepresented_files",
            t_assets,
            &format!("assets={non_lang_count}"),
        );

        if !lang_files_all.is_empty() {
            check_cancel("fallback assets")?;
            let fallback_count = unrepresented_files_streaming(
                root_dir,
                lang_files_all,
                Some(&represented_files),
                chunk_store,
                codec_registry,
                res_reg_ref,
                opaque_ref,
                has_any_derived_sidecars,
                budget,
                &gate,
                cancel,
                &mut |mut asset| {
                    asset_interner.intern_node(&mut asset);
                    asset.compact();
                    nodes_streamed += 1;
                    on_node(asset)
                },
            )?;
            assets_ingested += fallback_count;
        }
        drop(asset_interner);

        Ok(StreamingPolyglotSummary {
            languages_detected,
            loaded_language_ids,
            files_ingested,
            assets_ingested,
            nodes_streamed,
            edges_resolved,
            has_custom_resource_linkers: self.has_custom_resource_linkers,
            has_adapter_resource_extractors,
            has_resource_registry: self.resource_registry.is_some(),
            has_any_derived_sidecars,
            gate_metrics: gate.metrics(),
        })
    }

    /// Ingest a polyglot repository while streaming binary/large assets directly into
    /// `chunk_store` via `codec_registry` so zero raw/base64 binary bytes enter `SemanticGraph`.
    pub fn ingest_polyglot_repo_with_store(
        &self,
        root_dir: &Path,
        chunk_store: Option<&crate::chunk_store::ChunkStore>,
        codec_registry: &crate::storage_codec::StorageCodecRegistry,
    ) -> Result<PolyglotIngestSummary, String> {
        fn apply_link(
            graph: &mut SemanticGraph,
            res: PolyglotResourceLinkResult,
            polyglot_resources_linked: &mut usize,
            edges_resolved: &mut usize,
        ) {
            let (nodes_added, edges_added) = graph.apply_link_batch(
                res.added_nodes,
                res.added_edges,
                res.added_assumptions,
            );
            *polyglot_resources_linked += nodes_added;
            *edges_resolved += edges_added;
        }

        let t_discover = std::time::Instant::now();
        let files = crate::project_files(root_dir)?;
        ket_core::startup_profile_span(
            "ingest.discover_files",
            t_discover,
            &format!("files={}", files.len()),
        );
        let t_classify = std::time::Instant::now();
        let skip_prefilter = !self.has_format_matchers();
        let by_language: BTreeMap<String, Vec<PathBuf>> = if skip_prefilter {
            let mut map: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
            for path in &files {
                let rel = path
                    .strip_prefix(root_dir)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(lang) = self.language_for_path(&rel) {
                    map.entry(lang.to_owned()).or_default().push(path.clone());
                }
            }
            map
        } else {
            self.sources_by_language(root_dir, &files)?
        };
        ket_core::startup_profile_span(
            "ingest.classify_languages",
            t_classify,
            &format!(
                "langs={} matched={}",
                by_language.len(),
                by_language.values().map(Vec::len).sum::<usize>()
            ),
        );
        let has_any_derived_sidecars = files.iter().any(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".ket-derived"))
        });

        let mut language_path_set: HashSet<&Path> = HashSet::with_capacity(
            by_language.values().map(Vec::len).sum(),
        );
        for paths in by_language.values() {
            for p in paths {
                language_path_set.insert(p.as_path());
            }
        }
        let mut non_lang_files: Vec<PathBuf> = Vec::with_capacity(
            files.len().saturating_sub(language_path_set.len()),
        );
        let mut lang_files_all: Vec<PathBuf> = Vec::with_capacity(language_path_set.len());
        for path in files {
            if language_path_set.contains(path.as_path()) {
                lang_files_all.push(path);
            } else {
                non_lang_files.push(path);
            }
        }
        drop(language_path_set);

        let mut loaded_adapters: Vec<(String, Arc<dyn LanguageAdapter>, Vec<PathBuf>)> =
            Vec::with_capacity(by_language.len());
        for (lang_id, paths) in by_language {
            let adapter = self.get_adapter(&lang_id)?;
            loaded_adapters.push((lang_id, adapter, paths));
        }

        let res_reg_ref = self.resource_registry.as_deref();
        let opaque_ref = &self.opaque;

        let (lang_outputs, non_lang_assets) = std::thread::scope(|scope| {
            let mut lang_handles = Vec::with_capacity(loaded_adapters.len());
            for (lang_id, adapter, paths) in &loaded_adapters {
                let lang_id_ref = lang_id.as_str();
                let adapter_ref = adapter.as_ref();
                let paths_slice = paths.as_slice();
                lang_handles.push(scope.spawn(move || {
                    let t_lang = std::time::Instant::now();
                    let out = if skip_prefilter {
                        adapter_ref.ingest_candidate_files_arcs(root_dir, paths_slice)?
                    } else {
                        adapter_ref.ingest_files_arcs(root_dir, paths_slice)?
                    };
                    ket_core::startup_profile_span(
                        &format!("ingest.worker.{lang_id_ref}"),
                        t_lang,
                        &format!("files={} nodes={}", out.files_ingested, out.nodes.len()),
                    );
                    Ok::<_, String>((lang_id_ref.to_owned(), out))
                }));
            }
            let non_lang_handle = scope.spawn(move || {
                let t_assets = std::time::Instant::now();
                let assets = unrepresented_files_with_options(
                    root_dir,
                    non_lang_files,
                    std::iter::empty(),
                    chunk_store,
                    codec_registry,
                    res_reg_ref,
                    opaque_ref,
                    has_any_derived_sidecars,
                )?;
                ket_core::startup_profile_span(
                    "ingest.unrepresented_files",
                    t_assets,
                    &format!("assets={}", assets.len()),
                );
                Ok::<_, String>(assets)
            });

            let mut lang_results = Vec::with_capacity(lang_handles.len());
            for handle in lang_handles {
                let res = handle
                    .join()
                    .map_err(|_| "Language ingest worker panicked".to_string())??;
                lang_results.push(res);
            }
            let assets = non_lang_handle
                .join()
                .map_err(|_| "Asset ingest worker panicked".to_string())??;
            Ok::<_, String>((lang_results, assets))
        })?;

        let mut languages_detected = Vec::with_capacity(lang_outputs.len());
        let mut collected_nodes: Vec<Arc<SemanticNode>> = Vec::new();
        let mut files_ingested = 0;
        let mut assets_ingested = 0;
        let mut edges_resolved = 0;

        for (lang_id, out) in lang_outputs {
            if out.files_ingested > 0 || !skip_prefilter {
                languages_detected.push(lang_id);
            }
            files_ingested += out.files_ingested;
            assets_ingested += out.assets_ingested;
            edges_resolved += out.edges_resolved;
            collected_nodes.extend(out.nodes);
        }

        let fallback_assets = if lang_files_all.is_empty() {
            Vec::new()
        } else {
            unrepresented_files_with_options(
                root_dir,
                lang_files_all,
                collected_nodes.iter().map(Arc::as_ref),
                chunk_store,
                codec_registry,
                res_reg_ref,
                opaque_ref,
                has_any_derived_sidecars,
            )?
        };
        assets_ingested += non_lang_assets.len() + fallback_assets.len();
        collected_nodes.reserve(non_lang_assets.len() + fallback_assets.len());
        let mut asset_interner = ket_core::ScopedNodeInterner::new();
        for mut asset in non_lang_assets {
            asset_interner.intern_node(&mut asset);
            asset.compact();
            collected_nodes.push(Arc::new(asset));
        }
        for mut asset in fallback_assets {
            asset_interner.intern_node(&mut asset);
            asset.compact();
            collected_nodes.push(Arc::new(asset));
        }
        drop(asset_interner);
        let t_graph = std::time::Instant::now();
        let total_nodes_before_link = collected_nodes.len();
        let mut graph = SemanticGraph::from_arcs(collected_nodes).with_project_root(root_dir);
        ket_core::startup_profile_span(
            "ingest.graph_from_arcs",
            t_graph,
            &format!("nodes={total_nodes_before_link}"),
        );
        if self.resource_registry.is_some() {
            let t_md = std::time::Instant::now();
            crate::resource_markdown::bind_markdown_links_in_graph(&mut graph);
            ket_core::startup_profile_span("ingest.markdown_links", t_md, "");
        }

        let mut polyglot_resources_linked = 0;

        let t_res = std::time::Instant::now();
        for (_, adapter, _) in &loaded_adapters {
            let res = adapter.extract_resources(&graph)?;
            apply_link(
                &mut graph,
                res,
                &mut polyglot_resources_linked,
                &mut edges_resolved,
            );
        }
        ket_core::startup_profile_span("ingest.adapter_extract_resources", t_res, "");
        let t_contracts = std::time::Instant::now();
        let resources = self.resources().extract_contracts(&graph)?;
        apply_link(
            &mut graph,
            resources,
            &mut polyglot_resources_linked,
            &mut edges_resolved,
        );
        ket_core::startup_profile_span("ingest.resource_extract_contracts", t_contracts, "");
        let t_linkers = std::time::Instant::now();
        let linker_results: Vec<PolyglotResourceLinkResult> = if self.resource_linkers.len() <= 1 {
            self.resource_linkers.iter().map(|l| l(&graph)).collect()
        } else {
            let graph_ref = &graph;
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(self.resource_linkers.len());
                for linker in &self.resource_linkers {
                    handles.push(scope.spawn(move || linker(graph_ref)));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("resource linker worker panicked"))
                    .collect()
            })
        };
        for res in linker_results {
            apply_link(
                &mut graph,
                res,
                &mut polyglot_resources_linked,
                &mut edges_resolved,
            );
        }
        ket_core::startup_profile_span(
            "ingest.resource_linkers",
            t_linkers,
            &format!("linked={polyglot_resources_linked}"),
        );

        let t_derived = std::time::Instant::now();
        crate::derived::relink(&mut graph)?;
        ket_core::startup_profile_span("ingest.derived_relink", t_derived, "");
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

    /// Incrementally re-link cross-language resources, edges, and assumptions after a patch
    /// modifies `touched_ids`.
    ///
    /// Updates provider-derived resource contracts (adding new resources, updating changed
    /// contracts, removing orphaned ones) and refreshes edges + `Assumption::Contract`s ONLY
    /// on nodes in `touched_ids` (plus newly-added resources for previously unlinked consumers),
    /// leaving untouched stale consumers' stored assumptions intact so contract drift surfaces
    /// immediately as a `CausalConflict`.
    pub fn relink_incremental(
        &self,
        graph: &mut SemanticGraph,
        touched_ids: &BTreeSet<NodeId>,
    ) -> Result<IncrementalRelinkReport, String> {
        if touched_ids.is_empty() {
            return Ok(IncrementalRelinkReport::default());
        }
        let mut desired_resources: BTreeMap<NodeId, SemanticNode> = BTreeMap::new();
        let mut desired_edges: BTreeMap<NodeId, Vec<Edge>> = BTreeMap::new();
        let mut desired_assumptions: BTreeMap<NodeId, Vec<Assumption>> = BTreeMap::new();

        let mut adapters_by_id: BTreeMap<String, Arc<dyn LanguageAdapter>> = {
            let guard = self.loaded.read().unwrap();
            guard
                .iter()
                .filter(|(id, _)| !self.packages.contains(*id))
                .map(|(id, adapter)| (id.clone(), adapter.clone()))
                .collect()
        };
        for node in graph.nodes.values() {
            if node.kind == NodeKind::Asset
                || node.kind.is_secret()
                || node.is_opaque_scope()
                || node.kind.is_resource_semantic()
            {
                continue;
            }
            if !self.packages.contains(node.language.as_str())
                && self.factories.contains_key(node.language.as_str())
                && !adapters_by_id.contains_key(node.language.as_str())
            {
                let adapter = self.get_adapter(&node.language)?;
                adapters_by_id.insert(node.language.as_str().to_owned(), adapter);
            }
        }
        let mut results = Vec::new();
        for adapter in adapters_by_id.values() {
            results.push(adapter.extract_resources(graph)?);
        }
        results.push(self.resources().extract_contracts(graph)?);
        for linker in &self.resource_linkers {
            results.push(linker(graph));
        }

        for res in results {
            for n in res.added_nodes {
                desired_resources.insert(n.id.clone(), n);
            }
            for (from, edge) in res.added_edges {
                let list = desired_edges.entry(from).or_default();
                if !list.iter().any(|e| e.to == edge.to && e.kind == edge.kind) {
                    list.push(edge);
                }
            }
            for (node_id, assumption) in res.added_assumptions {
                let list = desired_assumptions.entry(node_id).or_default();
                if !list.contains(&assumption) {
                    list.push(assumption);
                }
            }
        }

        let mut report = IncrementalRelinkReport::default();
        let mut newly_added_resources = BTreeSet::new();

        for (rid, fresh_res) in &desired_resources {
            match graph.get_node(rid) {
                None => {
                    graph.upsert_node(fresh_res.clone());
                    report.updated_resource_ids.push(rid.clone());
                    newly_added_resources.insert(rid.clone());
                }
                Some(existing) => {
                    if existing.contract != fresh_res.contract
                        || existing.body != fresh_res.body
                        || existing.name != fresh_res.name
                        || existing.edges != fresh_res.edges
                    {
                        graph.upsert_node(fresh_res.clone());
                        report.updated_resource_ids.push(rid.clone());
                    }
                }
            }
        }

        let existing_resource_ids: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|n| n.kind.is_polyglot_resource())
            .map(|n| n.id.clone())
            .collect();
        for rid in existing_resource_ids {
            if !desired_resources.contains_key(&rid) {
                graph.remove_node(&rid);
                report.removed_resource_ids.push(rid);
            }
        }

        let mut affected = touched_ids.clone();
        let changed_layouts: BTreeSet<_> = touched_ids
            .iter()
            .filter_map(|id| graph.get_node(id))
            .filter(|n| {
                n.kind == NodeKind::ResourceDocument
                    && n.language.starts_with(crate::plugin::resource::PREFIX)
            })
            .map(|n| &n.module)
            .collect();
        if !changed_layouts.is_empty() {
            affected.extend(
                graph
                    .nodes
                    .values()
                    .filter(|n| changed_layouts.contains(&n.module))
                    .map(|n| n.id.clone()),
            );
        }
        for nid in &affected {
            let Some(node) = graph.get_node(nid) else {
                continue;
            };
            if node.kind.is_polyglot_resource() {
                continue;
            }
            let new_edges = desired_edges.get(nid).cloned().unwrap_or_default();
            let new_assumes = desired_assumptions.get(nid).cloned().unwrap_or_default();
            let edge_changed = graph.replace_resource_edges(nid, new_edges);
            let assume_changed = graph.replace_assumptions(nid, new_assumes);
            if edge_changed || assume_changed {
                report.relinked_node_ids.push(nid.clone());
            }
        }

        if !newly_added_resources.is_empty() {
            for (consumer_id, edges) in &desired_edges {
                if touched_ids.contains(consumer_id) {
                    continue;
                }
                for edge in edges {
                    if newly_added_resources.contains(edge.to.as_str()) {
                        graph.add_edge(consumer_id, edge.clone());
                    }
                }
            }
            for (consumer_id, assumes) in &desired_assumptions {
                if touched_ids.contains(consumer_id) {
                    continue;
                }
                for assumption in assumes {
                    let targets_new = match assumption {
                        Assumption::Contract { node_id, .. }
                        | Assumption::BehaviorTag { node_id, .. } => {
                            newly_added_resources.contains(node_id)
                        }
                        Assumption::Query { .. } => false,
                    };
                    if targets_new {
                        graph.add_assumption(consumer_id, assumption.clone());
                    }
                }
            }
        }

        crate::derived::relink(graph)?;
        Ok(report)
    }

    /// Keep the full graph for reference rendering, but request only selected source modules.
    pub fn export_selected(
        &self,
        graph: &SemanticGraph,
        out_dir: &Path,
        selected: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<String>, String> {
        let mut modules: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut resources = false;
        let mut written = Vec::new();
        for node in graph.nodes.values() {
            if node.file_path.as_deref().is_some_and(|p| !selected(p)) {
                continue;
            }
            if node.kind == NodeKind::Asset {
                if let Some(path) =
                    crate::assets::write_asset_for_graph(out_dir, graph, node, false)?
                {
                    written.push(path);
                }
            } else if node.kind.is_resource_semantic() {
                resources = true;
            } else if !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                modules
                    .entry(&node.language)
                    .or_default()
                    .insert(node.module.as_str().to_owned());
            }
        }
        if resources {
            let store = graph
                .store_root()
                .map(crate::chunk_store::ChunkStore::open_readonly);
            let codecs = crate::storage_codec::StorageCodecRegistry::default();
            for r in self
                .resources()
                .project_semantic_resources(graph, store.as_ref(), &codecs)?
            {
                if selected(&r.file_path) {
                    written.push(
                        crate::files::write_output_file(out_dir, &r.file_path, &r.bytes)?
                            .display()
                            .to_string(),
                    );
                }
            }
        }
        for (id, names) in modules {
            for file in self.get_adapter(id)?.project_modules(graph, &names)? {
                let path = file.file_path.as_deref().unwrap_or(&file.file_name);
                if selected(path) {
                    written.push(
                        crate::files::write_output_file(out_dir, path, &file.code)?
                            .display()
                            .to_string(),
                    );
                }
            }
        }
        Ok(written)
    }

    pub fn export_polyglot_graph(
        &self,
        graph: &SemanticGraph,
        out_dir: &Path,
    ) -> Result<Vec<String>, String> {
        let mut present_langs = BTreeSet::new();
        let mut has_semantic_resources = false;
        for node in graph.nodes.values() {
            if node.kind.is_resource_semantic() {
                has_semantic_resources = true;
                continue;
            }
            if node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                present_langs.insert(node.language.clone());
            }
        }
        let mut written = BTreeSet::new();
        if !present_langs.contains("ts") {
            for asset in graph
                .nodes
                .values()
                .filter(|node| node.kind == NodeKind::Asset)
            {
                if let Some(path) =
                    crate::assets::write_asset_for_graph(out_dir, graph, asset, false)?
                {
                    written.insert(path);
                }
            }
        }
        if has_semantic_resources {
            let store = graph
                .store_root()
                .map(crate::chunk_store::ChunkStore::open_readonly);
            let codecs = crate::storage_codec::StorageCodecRegistry::default();
            let projected = if let Some(ref res_reg) = self.resource_registry {
                res_reg.project_semantic_resources(graph, store.as_ref(), &codecs)?
            } else {
                crate::resource::create_default_resource_registry().project_semantic_resources(
                    graph,
                    store.as_ref(),
                    &codecs,
                )?
            };
            for res in projected {
                let dest = crate::files::write_output_file(out_dir, &res.file_path, &res.bytes)?;
                written.insert(dest.to_string_lossy().to_string());
            }
        }
        for lang in present_langs {
            if !self.factories.contains_key(lang.as_str()) {
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            for f in adapter.export_to_dir(graph, out_dir)? {
                written.insert(f);
            }
        }
        Ok(written.into_iter().collect())
    }

    fn canonical_format_worker(
        &self,
        lang: &str,
    ) -> Result<Arc<crate::ExternalPluginAdapter>, String> {
        let adapter = self.get_adapter(lang)?;
        if let Some(worker) = adapter.source_worker() {
            return Ok(worker);
        }
        crate::official::worker(lang)
    }

    /// Deterministically format an already-rendered authorized module for `lang` (`rs` or `ts`)
    /// through the pinned language plugin and versioned rendered-output cache (`#323`).
    ///
    /// Non-Rust/non-TypeScript languages pass through unchanged. Fails closed if the configured
    /// backend is unavailable, mismatched, or reports a formatting/syntax error.
    pub fn format_canonical_file(
        &self,
        lang: &str,
        file_path: &str,
        rendered_source: &str,
        config: &ket_core::CanonicalProjectionConfig,
        visibility: &ket_core::CanonicalVisibilityContext,
    ) -> Result<crate::CanonicalFormatOutput, String> {
        config.validate()?;
        if !matches!(lang, "rs" | "ts") {
            return Ok(crate::CanonicalFormatOutput {
                code: rendered_source.to_owned(),
                plugin_version: String::new(),
                backend: "passthrough".to_owned(),
                formatter_version: "passthrough".to_owned(),
            });
        }
        ket_core::validate_relative_path(file_path)?;

        let worker = self.canonical_format_worker(lang)?;
        let plugin_version = worker.canonical_plugin_identity()?;
        let config_digest = config.effective_config_digest(lang)?;

        let (backend_name, formatter_version_key, resolved_external) = match lang {
            "rs" => match config.rust.backend {
                ket_core::RustFormatterBackend::Builtin => (
                    "builtin",
                    config.rust.effective_version()?.to_owned(),
                    None,
                ),
                ket_core::RustFormatterBackend::Rustfmt => {
                    let pinned = config.rust.effective_version()?;
                    let (bin_path, bin_sha) = crate::plugin::resolve_external_formatter_binary(
                        "rustfmt",
                        pinned,
                        config.rust.backend_path.as_deref(),
                        config.rust.backend_sha512.as_deref(),
                    )?;
                    ("rustfmt", format!("{pinned}:{bin_sha}"), Some(bin_path))
                }
            },
            "ts" => match config.typescript.backend {
                ket_core::TsFormatterBackend::Builtin => (
                    "builtin",
                    config.typescript.effective_version()?.to_owned(),
                    None,
                ),
                ket_core::TsFormatterBackend::Prettier => {
                    let pinned = config.typescript.effective_version()?;
                    let (bin_path, bin_sha) = crate::plugin::resolve_external_formatter_binary(
                        "prettier",
                        pinned,
                        config.typescript.backend_path.as_deref(),
                        config.typescript.backend_sha512.as_deref(),
                    )?;
                    ("prettier", format!("{pinned}:{bin_sha}"), Some(bin_path))
                }
            },
            _ => unreachable!(),
        };

        let cache_key = crate::canonical_cache::CanonicalProjectionCacheKey {
            rendered_input_sha512: crate::sha512_hex(rendered_source.as_bytes()),
            language: lang.to_owned(),
            file_path: file_path.to_owned(),
            config_digest,
            plugin_version,
            formatter_backend: backend_name.to_owned(),
            formatter_version: formatter_version_key,
            visibility_context: visibility.key_string().to_owned(),
        };

        if let Some(hit) = self.canonical_projection_cache.get(&cache_key) {
            return Ok(crate::CanonicalFormatOutput {
                code: hit.code,
                plugin_version: hit.plugin_version,
                backend: hit.formatter_backend,
                formatter_version: hit.formatter_version,
            });
        }

        self.canonical_projection_cache.record_backend_invocation();
        let output = worker.format_canonical_source(
            lang,
            file_path,
            rendered_source,
            config,
            resolved_external.as_deref(),
        )?;

        let entry = crate::canonical_cache::CanonicalProjectionCacheEntry {
            code_sha512: crate::sha512_hex(output.code.as_bytes()),
            code: output.code.clone(),
            plugin_version: cache_key.plugin_version.clone(),
            formatter_backend: cache_key.formatter_backend.clone(),
            formatter_version: cache_key.formatter_version.clone(),
        };
        self.canonical_projection_cache
            .put(cache_key, entry, visibility);
        let _ = self.canonical_projection_cache.flush();

        Ok(output)
    }

    /// Project a selected module set for `lang` under explicit [`ket_core::CanonicalProjectionOptions`].
    ///
    /// Preserved mode delegates directly to the language adapter without invoking formatters.
    /// Canonical mode renders complete modules with visibility rules applied and formats Rust
    /// and TypeScript modules through the pinned language plugin and rendered-output cache.
    pub fn project_modules_with_options(
        &self,
        lang: &str,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
        options: &ket_core::CanonicalProjectionOptions,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut projected = self.get_adapter(lang)?.project_modules(graph, modules)?;
        if !options.mode.is_canonical() || !matches!(lang, "rs" | "ts") {
            return Ok(projected);
        }
        options.config.validate()?;
        for module in &mut projected {
            let path = module
                .file_path
                .as_deref()
                .unwrap_or(&module.file_name)
                .to_owned();
            let formatted = self.format_canonical_file(
                lang,
                &path,
                &module.code,
                &options.config,
                &options.visibility,
            )?;
            module.code = formatted.code;
        }
        Ok(projected)
    }

    /// Export selected paths under explicit [`ket_core::CanonicalProjectionOptions`].
    ///
    /// In canonical mode, all selected Rust and TypeScript modules are formatted and validated
    /// before any file is written to `out_dir`, so formatter failures never leave partial output.
    pub fn export_selected_with_options(
        &self,
        graph: &SemanticGraph,
        out_dir: &Path,
        selected: &dyn Fn(&str) -> bool,
        options: &ket_core::CanonicalProjectionOptions,
    ) -> Result<Vec<String>, String> {
        if !options.mode.is_canonical() {
            return self.export_selected(graph, out_dir, selected);
        }
        options.config.validate()?;

        let mut modules: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut assets_to_write = Vec::new();
        let mut resources = false;
        for node in graph.nodes.values() {
            if node.file_path.as_deref().is_some_and(|p| !selected(p)) {
                continue;
            }
            if node.kind == NodeKind::Asset {
                assets_to_write.push(node);
            } else if node.kind.is_resource_semantic() {
                resources = true;
            } else if !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                modules
                    .entry(&node.language)
                    .or_default()
                    .insert(node.module.as_str().to_owned());
            }
        }

        let mut staged_code: Vec<(String, String)> = Vec::new();
        for (id, names) in modules {
            for file in self.project_modules_with_options(id, graph, &names, options)? {
                let path = file.file_path.as_deref().unwrap_or(&file.file_name);
                if selected(path) {
                    staged_code.push((path.to_owned(), file.code));
                }
            }
        }

        let mut staged_resources = Vec::new();
        if resources {
            let store = graph
                .store_root()
                .map(crate::chunk_store::ChunkStore::open_readonly);
            let codecs = crate::storage_codec::StorageCodecRegistry::default();
            for r in self
                .resources()
                .project_semantic_resources(graph, store.as_ref(), &codecs)?
            {
                if selected(&r.file_path) {
                    staged_resources.push(r);
                }
            }
        }

        let mut written = Vec::new();
        for asset in assets_to_write {
            if let Some(path) =
                crate::assets::write_asset_for_graph(out_dir, graph, asset, false)?
            {
                written.push(path);
            }
        }
        for r in staged_resources {
            written.push(
                crate::files::write_output_file(out_dir, &r.file_path, &r.bytes)?
                    .display()
                    .to_string(),
            );
        }
        for (path, code) in staged_code {
            written.push(
                crate::files::write_output_file(out_dir, &path, &code)?
                    .display()
                    .to_string(),
            );
        }
        Ok(written)
    }

    /// Export the entire polyglot graph under explicit [`ket_core::CanonicalProjectionOptions`].
    ///
    /// Preserved mode delegates directly to [`Self::export_polyglot_graph`]. Canonical mode
    /// formats all Rust and TypeScript modules through the pinned plugin trust boundary before
    /// writing files to `out_dir`.
    pub fn export_polyglot_graph_with_options(
        &self,
        graph: &SemanticGraph,
        out_dir: &Path,
        options: &ket_core::CanonicalProjectionOptions,
    ) -> Result<Vec<String>, String> {
        if !options.mode.is_canonical() {
            return self.export_polyglot_graph(graph, out_dir);
        }
        options.config.validate()?;

        let mut modules_by_lang: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut has_semantic_resources = false;
        for node in graph.nodes.values() {
            if node.kind.is_resource_semantic() {
                has_semantic_resources = true;
                continue;
            }
            if node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                modules_by_lang
                    .entry(node.language.to_string())
                    .or_default()
                    .insert(node.module.as_str().to_owned());
            }
        }

        let mut staged_code: Vec<(String, String)> = Vec::new();
        let mut non_canonical_langs = Vec::new();
        for (lang, mods) in &modules_by_lang {
            if !self.factories.contains_key(lang.as_str()) {
                continue;
            }
            if matches!(lang.as_str(), "rs" | "ts") {
                for file in self.project_modules_with_options(lang, graph, mods, options)? {
                    let path = file.file_path.as_deref().unwrap_or(&file.file_name);
                    staged_code.push((path.to_owned(), file.code));
                }
            } else {
                non_canonical_langs.push(lang.clone());
            }
        }

        let staged_resources = if has_semantic_resources {
            let store = graph
                .store_root()
                .map(crate::chunk_store::ChunkStore::open_readonly);
            let codecs = crate::storage_codec::StorageCodecRegistry::default();
            if let Some(ref res_reg) = self.resource_registry {
                res_reg.project_semantic_resources(graph, store.as_ref(), &codecs)?
            } else {
                crate::resource::create_default_resource_registry().project_semantic_resources(
                    graph,
                    store.as_ref(),
                    &codecs,
                )?
            }
        } else {
            Vec::new()
        };

        let mut written = BTreeSet::new();
        for asset in graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Asset)
        {
            if let Some(path) =
                crate::assets::write_asset_for_graph(out_dir, graph, asset, false)?
            {
                written.insert(path);
            }
        }
        for res in staged_resources {
            let dest = crate::files::write_output_file(out_dir, &res.file_path, &res.bytes)?;
            written.insert(dest.to_string_lossy().to_string());
        }
        for (path, code) in staged_code {
            let dest = crate::files::write_output_file(out_dir, &path, &code)?;
            written.insert(dest.to_string_lossy().to_string());
        }
        for lang in non_canonical_langs {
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
        let mut touched_langs = BTreeSet::new();
        let mut dirty_resource_paths = BTreeSet::new();
        for module in &dirty_mods {
            for node in next.get_nodes_by_module(module) {
                if node.kind.is_resource_semantic() {
                    if let Some(ref fp) = node.file_path {
                        dirty_resource_paths.insert(fp.clone());
                    }
                    continue;
                }
                if node.kind != NodeKind::Asset
                    && !node.kind.is_polyglot_resource()
                    && !node.kind.is_secret()
                    && !node.is_opaque_scope()
                {
                    touched_langs.insert(node.language.clone());
                }
            }
        }

        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for id in prev.diff_node_ids(next) {
            if let Some(asset) = next.get_node(&id).filter(|n| n.kind == NodeKind::Asset) {
                if let Some(path) =
                    crate::assets::write_asset_for_graph(out_dir, next, asset, false)?
                {
                    written.push(path);
                }
            } else if let Some(res_node) = next
                .get_node(&id)
                .filter(|n| n.kind.is_resource_semantic())
            {
                if let Some(ref fp) = res_node.file_path {
                    dirty_resource_paths.insert(fp.clone());
                }
            }
        }
        if !dirty_resource_paths.is_empty() {
            let store = next
                .store_root()
                .map(crate::chunk_store::ChunkStore::open_readonly);
            let codecs = crate::storage_codec::StorageCodecRegistry::default();
            let fallback_reg = if self.resource_registry.is_none() {
                Some(crate::resource::create_default_resource_registry())
            } else {
                None
            };
            let res_reg = self
                .resource_registry
                .as_deref()
                .or(fallback_reg.as_ref())
                .expect("resource registry available");
            for fp in dirty_resource_paths {
                if let Some(proj) = res_reg.project_file(next, &fp, store.as_ref(), &codecs)? {
                    let dest =
                        crate::files::write_output_file(out_dir, &proj.file_path, &proj.bytes)?;
                    written.push(dest.to_string_lossy().to_string());
                }
            }
        }
        for lang in touched_langs {
            if !self.factories.contains_key(lang.as_str()) {
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            for m in adapter.project_modules(next, &dirty_mods)? {
                let dest = crate::files::write_output_file(
                    out_dir,
                    m.file_path.as_deref().unwrap_or(&m.file_name),
                    &m.code,
                )?;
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
        self.verify_polyglot_graph_with_sandbox(graph, witnesses, &crate::SandboxPolicy::default())
    }

    /// Run language verifiers across all languages present in `graph` under `policy`.
    pub fn verify_polyglot_graph_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let _verify_profile = ket_core::startup_profile_guard("verify.run", || {
            format!("mode=direct nodes={} witnesses={}", graph.nodes.len(), witnesses.len())
        });
        let _workers = crate::official::Scope::enter(self, graph)?;
        let _verify_span = tracing::info_span!(
            "ket.verify",
            mode = "direct",
            nodes = graph.nodes.len(),
            witnesses = witnesses.len(),
        )
        .entered();
        let mut present_langs = BTreeSet::new();
        for node in graph.nodes.values() {
            if node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
                && !node.kind.is_resource_semantic()
            {
                present_langs.insert(node.language.clone());
            }
        }
        let mut all_ok = true;
        let mut type_errors = Vec::new();
        let mut witness_results = Vec::new();
        let mut adapter_sandbox = None;
        let mut proj_ms = 0.0;
        let mut type_ms = 0.0;
        let mut wit_ms = 0.0;
        let mut total_ms = 0.0;

        for lang in present_langs {
            if !self.factories.contains_key(lang.as_str()) {
                all_ok = false;
                type_errors.push(format!(
                    "Incomplete verification (fail-closed): no language adapter available for \"{lang}\""
                ));
                continue;
            }
            let adapter = self.get_adapter(&lang)?;
            let res = adapter.verify_with_sandbox(graph, witnesses, policy)?;
            all_ok &= res.ok;
            let has_diag = !res.type_errors.is_empty()
                || res.witness_results.iter().any(|w| !w.passed);
            if !res.ok && !has_diag {
                type_errors.push(format!(
                    "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                ));
            }
            type_errors.extend(res.type_errors);
            witness_results.extend(res.witness_results);
            adapter_sandbox = crate::merge_sandbox_telemetry(adapter_sandbox, res.sandbox);
            proj_ms += res.timings.projection_ms;
            type_ms += res.timings.typecheck_ms;
            wit_ms += res.timings.witnesses_ms;
            total_ms += res.timings.total_ms;
        }

        let resource_witnesses = if let Some(ref res_reg) = self.resource_registry {
            res_reg.verify_resources(graph)
        } else {
            crate::resource::evaluate_resource_witnesses(graph)
        };
        for w in resource_witnesses {
            if !w.passed {
                all_ok = false;
            }
            witness_results.push(w);
        }

        let sandbox = crate::merge_sandbox_telemetry(
            adapter_sandbox,
            crate::aggregate_sandbox_telemetry(&witness_results),
        );
        let ok = all_ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
        emit_verification_telemetry(total_ms, type_ms, wit_ms, proj_ms, 0, 1, ok, sandbox.as_ref());
        let mut result = VerificationResult {
            ok,
            type_errors,
            witness_results,
            timings: ket_core::VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
                ..ket_core::VerificationTimings::default()
            },
            sandbox,
        };
        if policy.has_redactions() {
            let mut reg = policy.redaction_registry();
            reg.register_graph_opaque_nodes(graph);
            crate::secrets::scrub_verification_result_with_registry(&mut result, &reg);
        }
        Ok(result)
    }

    /// Incrementally verify `graph` and `witnesses` using a pooled [`crate::WarmVerifier`],
    /// syncing only dirty modules/assets and reusing warm compiler state across calls.
    pub fn verify_polyglot_graph_warm(
        &self,
        pool: &crate::WarmVerificationPool,
        scope: &str,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_polyglot_graph_warm_with_sandbox(
            pool,
            scope,
            graph,
            witnesses,
            &crate::SandboxPolicy::default(),
        )
    }

    /// Incrementally verify `graph` and `witnesses` under `policy` using a pooled [`crate::WarmVerifier`].
    pub fn verify_polyglot_graph_warm_with_sandbox(
        &self,
        pool: &crate::WarmVerificationPool,
        scope: &str,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let _verify_profile = ket_core::startup_profile_guard("verify.run", || {
            format!("mode=warm nodes={} witnesses={}", graph.nodes.len(), witnesses.len())
        });
        pool.verify_with_sandbox(self, scope, graph, witnesses, policy)
    }

    /// Verify `graph` and `witnesses` using both the content-addressed [`crate::VerificationCache`]
    /// and a pooled [`crate::WarmVerifier`], returning cached positive/negative verdicts on exact
    /// hits and falling back to warm incremental verification on misses.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_polyglot_graph_cached(
        &self,
        pool: &crate::WarmVerificationPool,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &crate::VerificationCache,
    ) -> Result<VerificationResult, String> {
        self.verify_polyglot_graph_cached_with_sandbox(
            pool,
            scope,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            &crate::SandboxPolicy::default(),
        )
    }

    /// Verify `graph` and `witnesses` under `policy` using both [`crate::VerificationCache`]
    /// and a pooled [`crate::WarmVerifier`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_polyglot_graph_cached_with_sandbox(
        &self,
        pool: &crate::WarmVerificationPool,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &crate::VerificationCache,
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        self.verify_polyglot_graph_cached_with_sandbox_options(
            pool,
            scope,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            policy,
            false,
        )
    }

    /// Verify `graph` and `witnesses` under `policy` using both [`crate::VerificationCache`]
    /// and a pooled [`crate::WarmVerifier`], optionally skipping static typechecking when
    /// `skip_typecheck` is `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_polyglot_graph_cached_with_sandbox_options(
        &self,
        pool: &crate::WarmVerificationPool,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &crate::VerificationCache,
        policy: &crate::SandboxPolicy,
        skip_typecheck: bool,
    ) -> Result<VerificationResult, String> {
        let _verify_profile = ket_core::startup_profile_guard("verify.run", || {
            let mode = if skip_typecheck {
                "cached_tests_only"
            } else {
                "cached"
            };
            format!("mode={mode} nodes={} witnesses={}", graph.nodes.len(), witnesses.len())
        });
        let _verify_span = tracing::info_span!(
            "ket.verify",
            mode = if skip_typecheck { "cached_tests_only" } else { "cached" },
            scope = scope,
            nodes = graph.nodes.len(),
            witnesses = witnesses.len(),
        )
        .entered();
        let res = pool.verify_cached_with_sandbox_options(
            self,
            scope,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            policy,
            skip_typecheck,
        )?;
        emit_verification_telemetry(
            res.timings.total_ms,
            res.timings.typecheck_ms,
            res.timings.witnesses_ms,
            res.timings.projection_ms,
            u64::from(res.timings.cache_hits),
            u64::from(res.timings.cache_misses),
            res.ok,
            res.sandbox.as_ref(),
        );
        Ok(res)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_verification_telemetry(
    total_ms: f64,
    typecheck_ms: f64,
    witnesses_ms: f64,
    projection_ms: f64,
    cache_hits: u64,
    cache_misses: u64,
    ok: bool,
    sandbox: Option<&ket_core::SandboxTelemetry>,
) {
    tracing::info!(
        target: "ket.telemetry",
        event = "witness_verify",
        total_ms = total_ms,
        typecheck_ms = typecheck_ms,
        witnesses_ms = witnesses_ms,
        projection_ms = projection_ms,
        cache_hits = cache_hits,
        cache_misses = cache_misses,
        ok = ok,
    );
    if let Some(sb) = sandbox {
        for violation in &sb.violations {
            tracing::warn!(
                target: "ket.telemetry",
                event = "security_denial",
                category = "sandbox_violation",
                actor = "witness-runner",
                reason = ?violation,
            );
        }
    }
}

fn unrepresented_files<'a>(
    root: &Path,
    files: Vec<PathBuf>,
    nodes: impl Iterator<Item = &'a SemanticNode>,
    chunk_store: Option<&crate::chunk_store::ChunkStore>,
    codec_registry: &crate::storage_codec::StorageCodecRegistry,
    resource_registry: Option<&crate::resource::ResourceRegistry>,
    opaque: &BTreeSet<String>,
) -> Result<Vec<SemanticNode>, String> {
    unrepresented_files_with_options(
        root,
        files,
        nodes,
        chunk_store,
        codec_registry,
        resource_registry,
        opaque,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn unrepresented_files_with_options<'a>(
    root: &Path,
    files: Vec<PathBuf>,
    nodes: impl Iterator<Item = &'a SemanticNode>,
    chunk_store: Option<&crate::chunk_store::ChunkStore>,
    codec_registry: &crate::storage_codec::StorageCodecRegistry,
    resource_registry: Option<&crate::resource::ResourceRegistry>,
    opaque: &BTreeSet<String>,
    check_derived_sidecars: bool,
) -> Result<Vec<SemanticNode>, String> {
    let represented: HashSet<&str> = nodes.filter_map(|n| n.file_path.as_deref()).collect();
    let mut pending: Vec<(PathBuf, String)> = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if !represented.contains(rel.as_str()) {
            pending.push((path, rel));
        }
    }
    if pending.is_empty() {
        return Ok(Vec::new());
    }

    let batched_store = chunk_store.map(crate::chunk_store::ChunkStore::with_write_batch);
    let effective_store = batched_store.as_ref();

    let ingest_one = |path: &Path, rel: &str| -> Result<Vec<SemanticNode>, String> {
        if let Some(res_reg) = resource_registry.filter(|_| {
            !opaque.contains(rel) && (!check_derived_sidecars || !crate::derived::has_sidecar(path))
        }) {
            if !res_reg.claims_file(path, rel)? {
                return Ok(vec![crate::assets::try_asset_node_from_file_checked(
                    path,
                    rel,
                    effective_store,
                    None,
                    codec_registry,
                    check_derived_sidecars,
                )?]);
            }
            let out = res_reg.ingest_path(path, rel, effective_store, codec_registry)?;
            Ok(out.nodes)
        } else {
            Ok(vec![crate::assets::try_asset_node_from_file_checked(
                path,
                rel,
                effective_store,
                None,
                codec_registry,
                check_derived_sidecars,
            )?])
        }
    };

    let assets = if pending.len() >= 64 {
        type IndexedNodes = Vec<(usize, Vec<SemanticNode>)>;
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(6)
            .min(pending.len());
        let batch_size = 32usize;
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let pending_slice = pending.as_slice();
        let worker_outputs: Vec<Result<IndexedNodes, String>> = std::thread::scope(|scope| {
            let next_ref = &next_idx;
            let ingest_ref = &ingest_one;
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(move || {
                    let mut part = Vec::new();
                    loop {
                        let start =
                            next_ref.fetch_add(batch_size, std::sync::atomic::Ordering::Relaxed);
                        if start >= pending_slice.len() {
                            break;
                        }
                        let end = (start + batch_size).min(pending_slice.len());
                        for (idx, (path, rel)) in pending_slice[start..end].iter().enumerate() {
                            part.push((start + idx, ingest_ref(path, rel)?));
                        }
                    }
                    Ok::<_, String>(part)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("unrepresented_files asset worker"))
                .collect()
        });
        let mut ordered: Vec<Vec<SemanticNode>> = vec![Vec::new(); pending.len()];
        let mut total_nodes = 0usize;
        for part in worker_outputs {
            for (idx, nodes_for_file) in part? {
                total_nodes += nodes_for_file.len();
                ordered[idx] = nodes_for_file;
            }
        }
        let mut out = Vec::with_capacity(total_nodes);
        for nodes_for_file in ordered {
            out.extend(nodes_for_file);
        }
        out
    } else {
        let mut out = Vec::with_capacity(pending.len());
        for (path, rel) in &pending {
            out.extend(ingest_one(path, rel)?);
        }
        out
    };
    if let Some(ref store) = batched_store {
        store.flush_batch()?;
    }
    Ok(assets)
}

struct QueuedAssetResult {
    nodes: Vec<SemanticNode>,
    est_bytes: usize,
    out_permit: ket_core::ByteBudgetPermit,
}

struct AssetStreamState {
    next_dispatch_idx: usize,
    next_emit_idx: usize,
    pending_bytes: usize,
    waiting_output_bytes: usize,
    ready: BTreeMap<usize, QueuedAssetResult>,
    finished_workers: usize,
    first_error: Option<String>,
    aborted: bool,
}

struct AssetStreamShared {
    state: std::sync::Mutex<AssetStreamState>,
    cv: std::sync::Condvar,
    abort_flag: std::sync::atomic::AtomicBool,
}

impl AssetStreamShared {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(AssetStreamState {
                next_dispatch_idx: 0,
                next_emit_idx: 0,
                pending_bytes: 0,
                waiting_output_bytes: 0,
                ready: BTreeMap::new(),
                finished_workers: 0,
                first_error: None,
                aborted: false,
            }),
            cv: std::sync::Condvar::new(),
            abort_flag: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn abort_with(&self, gate: &ket_core::ByteBudgetGate, err: Option<String>) {
        self.abort_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let dropped_ready = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.aborted = true;
            if guard.first_error.is_none() {
                guard.first_error = err;
            }
            guard.pending_bytes = 0;
            std::mem::take(&mut guard.ready)
        };
        drop(dropped_ready);
        gate.notify_all();
        self.cv.notify_all();
    }
}

struct WaitingBytesGuard<'a> {
    shared: &'a AssetStreamShared,
    bytes: usize,
}

impl<'a> WaitingBytesGuard<'a> {
    fn new(shared: &'a AssetStreamShared, bytes: usize) -> Self {
        {
            let mut guard = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.waiting_output_bytes = guard.waiting_output_bytes.saturating_add(bytes);
        }
        Self { shared, bytes }
    }

    const fn disarm_under_lock(&mut self, state: &mut AssetStreamState) {
        if self.bytes > 0 {
            state.waiting_output_bytes = state.waiting_output_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
        }
    }
}

impl Drop for WaitingBytesGuard<'_> {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.waiting_output_bytes = guard.waiting_output_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
            self.shared.cv.notify_all();
        }
    }
}

struct AssetWorkerGuard<'a> {
    shared: &'a AssetStreamShared,
    gate: &'a ket_core::ByteBudgetGate,
    completed: bool,
}

impl Drop for AssetWorkerGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.shared.abort_with(
                self.gate,
                Some("Streaming asset worker terminated unexpectedly".into()),
            );
        }
        {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.finished_workers = guard.finished_workers.saturating_add(1);
        }
        self.shared.cv.notify_all();
    }
}

fn estimate_nodes_bytes(nodes: &[SemanticNode]) -> usize {
    nodes
        .iter()
        .map(SemanticNode::approx_heap_bytes)
        .fold(0usize, usize::saturating_add)
        .max(1)
}

fn asset_input_reservation(
    file_len: u64,
    budget: &ket_core::IngestBudgetConfig,
    input_cap: usize,
) -> usize {
    let raw = usize::try_from(file_len).unwrap_or(usize::MAX);
    if file_len >= budget.oversized_source_file_bytes as u64 || raw > input_cap {
        raw.max(input_cap.saturating_add(1))
    } else {
        raw.max(1)
    }
}

fn is_ingest_cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
}

#[allow(clippy::too_many_arguments)]
fn unrepresented_files_streaming(
    root: &Path,
    files: Vec<PathBuf>,
    represented: Option<&HashSet<String>>,
    chunk_store: Option<&crate::chunk_store::ChunkStore>,
    codec_registry: &crate::storage_codec::StorageCodecRegistry,
    resource_registry: Option<&crate::resource::ResourceRegistry>,
    opaque: &BTreeSet<String>,
    check_derived_sidecars: bool,
    budget: &ket_core::IngestBudgetConfig,
    gate: &ket_core::ByteBudgetGate,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    on_node: &mut dyn FnMut(SemanticNode) -> Result<(), String>,
) -> Result<usize, String> {
    let mut pending: Vec<(PathBuf, String)> = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if represented.is_none_or(|rep| !rep.contains(rel.as_str())) {
            pending.push((path, rel));
        }
    }
    if pending.is_empty() {
        return Ok(0);
    }

    let batched_store = chunk_store
        .map(|store| store.with_write_batch_budget(budget.chunk_batch_max_bytes));
    let effective_store = batched_store.as_ref();
    let input_cap = gate.input_max_bytes().max(1);
    let output_cap = gate.output_max_bytes().max(1);

    let ingest_one = |path: &Path,
                      rel: &str,
                      abort: Option<&std::sync::atomic::AtomicBool>|
     -> Result<Vec<SemanticNode>, String> {
        let file_len = fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        let input_bytes = asset_input_reservation(file_len, budget, input_cap);
        let input_permit = gate.acquire_with_abort(input_bytes, cancel, abort)?;
        let nodes = if let Some(res_reg) = resource_registry.filter(|_| {
            !opaque.contains(rel) && (!check_derived_sidecars || !crate::derived::has_sidecar(path))
        }) {
            if res_reg.claims_file(path, rel)? {
                res_reg
                    .ingest_path(path, rel, effective_store, codec_registry)?
                    .nodes
            } else {
                vec![crate::assets::try_asset_node_from_file_checked(
                    path,
                    rel,
                    effective_store,
                    None,
                    codec_registry,
                    check_derived_sidecars,
                )?]
            }
        } else {
            vec![crate::assets::try_asset_node_from_file_checked(
                path,
                rel,
                effective_store,
                None,
                codec_registry,
                check_derived_sidecars,
            )?]
        };
        drop(input_permit);
        Ok(nodes)
    };

    let mut emitted = 0usize;
    let workers = budget.effective_workers(pending.len());
    if pending.len() >= 2 && workers > 1 {
        let non_head_cap = (output_cap / 2).max(1);
        let max_reorder_gap = (workers.saturating_mul(8)).clamp(8, 64);
        let shared = AssetStreamShared::new();
        let shared_ref = &shared;
        let pending_ref = pending.as_slice();
        let ingest_ref = &ingest_one;

        let stream_res: Result<(), String> = std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(move || {
                    let mut worker_guard = AssetWorkerGuard {
                        shared: shared_ref,
                        gate,
                        completed: false,
                    };
                    loop {
                        let idx = {
                            let mut guard = shared_ref
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let mut counted_wait = false;
                            loop {
                                if guard.aborted {
                                    worker_guard.completed = true;
                                    return;
                                }
                                if is_ingest_cancelled(cancel) {
                                    drop(guard);
                                    shared_ref.abort_with(
                                        gate,
                                        Some("Ingestion cancelled during asset scan".into()),
                                    );
                                    worker_guard.completed = true;
                                    return;
                                }
                                if guard.next_dispatch_idx >= pending_ref.len() {
                                    worker_guard.completed = true;
                                    return;
                                }
                                let is_head = guard.next_dispatch_idx == guard.next_emit_idx;
                                let total_out = guard
                                    .pending_bytes
                                    .saturating_add(guard.waiting_output_bytes);
                                let reorder_gap =
                                    guard.next_dispatch_idx.saturating_sub(guard.next_emit_idx);
                                if is_head
                                    || (total_out < non_head_cap && reorder_gap < max_reorder_gap)
                                {
                                    let claimed = guard.next_dispatch_idx;
                                    guard.next_dispatch_idx += 1;
                                    if guard.next_dispatch_idx >= pending_ref.len() {
                                        shared_ref.cv.notify_all();
                                    }
                                    break claimed;
                                }
                                if !counted_wait {
                                    gate.record_output_backpressure_wait();
                                    counted_wait = true;
                                }
                                let (next_guard, _) = shared_ref
                                    .cv
                                    .wait_timeout(guard, std::time::Duration::from_millis(20))
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard = next_guard;
                            }
                        };

                        let (ref path, ref rel) = pending_ref[idx];
                        let nodes = match ingest_ref(path, rel, Some(&shared_ref.abort_flag)) {
                            Ok(n) => n,
                            Err(e) => {
                                shared_ref.abort_with(gate, Some(e));
                                worker_guard.completed = true;
                                return;
                            }
                        };
                        let est_bytes = estimate_nodes_bytes(&nodes);
                        let mut waiting = WaitingBytesGuard::new(shared_ref, est_bytes);

                        let queued = {
                            let mut guard = shared_ref
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let mut counted_wait = false;
                            loop {
                                if guard.aborted {
                                    waiting.disarm_under_lock(&mut guard);
                                    break false;
                                }
                                if is_ingest_cancelled(cancel) {
                                    waiting.disarm_under_lock(&mut guard);
                                    drop(guard);
                                    shared_ref.abort_with(
                                        gate,
                                        Some("Ingestion cancelled during asset scan".into()),
                                    );
                                    break false;
                                }
                                let is_head = idx == guard.next_emit_idx;
                                let fits_non_head =
                                    guard.pending_bytes.saturating_add(est_bytes) <= non_head_cap;
                                let permit_opt = if is_head {
                                    Some(
                                        gate.try_acquire_output(est_bytes)
                                            .unwrap_or_else(|| {
                                                gate.acquire_output_head_of_line(est_bytes)
                                            }),
                                    )
                                } else if fits_non_head {
                                    gate.try_acquire_output(est_bytes)
                                } else {
                                    None
                                };
                                if let Some(out_permit) = permit_opt {
                                    waiting.disarm_under_lock(&mut guard);
                                    guard.pending_bytes =
                                        guard.pending_bytes.saturating_add(est_bytes);
                                    guard.ready.insert(
                                        idx,
                                        QueuedAssetResult {
                                            nodes,
                                            est_bytes,
                                            out_permit,
                                        },
                                    );
                                    shared_ref.cv.notify_all();
                                    break true;
                                }
                                if !counted_wait {
                                    gate.record_output_backpressure_wait();
                                    counted_wait = true;
                                }
                                let (next_guard, _) = shared_ref
                                    .cv
                                    .wait_timeout(guard, std::time::Duration::from_millis(20))
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard = next_guard;
                            }
                        };
                        if !queued {
                            worker_guard.completed = true;
                            return;
                        }
                    }
                });
            }

            for _ in 0..pending_ref.len() {
                let item = {
                    let mut guard = shared_ref
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    loop {
                        if let Some(err) = guard.first_error.clone() {
                            drop(guard);
                            shared_ref.abort_with(gate, None);
                            return Err(err);
                        }
                        if is_ingest_cancelled(cancel) {
                            drop(guard);
                            let err = "Ingestion cancelled during asset scan".to_string();
                            shared_ref.abort_with(gate, Some(err.clone()));
                            return Err(err);
                        }
                        let emit_idx = guard.next_emit_idx;
                        if let Some(ready_item) = guard.ready.remove(&emit_idx) {
                            break ready_item;
                        }
                        if guard.finished_workers >= workers {
                            drop(guard);
                            let err = "Asset worker pool terminated before emitting all files"
                                .to_string();
                            shared_ref.abort_with(gate, Some(err.clone()));
                            return Err(err);
                        }
                        let (next_guard, _) = shared_ref
                            .cv
                            .wait_timeout(guard, std::time::Duration::from_millis(20))
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard = next_guard;
                    }
                };

                let mut emit_err: Option<String> = None;
                for node in item.nodes {
                    emitted += 1;
                    if let Err(e) = on_node(node) {
                        emit_err = Some(e);
                        break;
                    }
                }
                drop(item.out_permit);

                if let Some(e) = emit_err {
                    shared_ref.abort_with(gate, Some(e.clone()));
                    return Err(e);
                }
                {
                    let mut guard = shared_ref
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.pending_bytes = guard.pending_bytes.saturating_sub(item.est_bytes);
                    guard.next_emit_idx += 1;
                }
                shared_ref.cv.notify_all();
            }

            Ok(())
        });
        stream_res?;
    } else {
        for (path, rel) in &pending {
            if is_ingest_cancelled(cancel) {
                return Err("Ingestion cancelled during asset scan".into());
            }
            let nodes = ingest_one(path, rel, None)?;
            let est_bytes = estimate_nodes_bytes(&nodes);
            let out_permit = gate.acquire_output_with_abort(est_bytes, cancel, None)?;
            for node in nodes {
                emitted += 1;
                on_node(node)?;
            }
            drop(out_permit);
        }
    }

    if let Some(ref store) = batched_store {
        store.flush_batch()?;
    }
    Ok(emitted)
}

pub(crate) fn ingest_adapter(
    adapter: &dyn LanguageAdapter,
    source_dir: &Path,
) -> Result<LanguageIngestOutput, String> {
    let files = crate::project_files(source_dir)?;
    let mut sources = Vec::new();
    for path in &files {
        if crate::files::source_extension(path).is_some_and(|ext| {
            adapter
                .extensions()
                .iter()
                .any(|e| e.trim_start_matches('.') == ext)
        }) && crate::files::is_text(path)?
        {
            sources.push(path.clone());
        }
    }
    let mut result = adapter.ingest_files(source_dir, &sources)?;
    let default_codecs = crate::storage_codec::StorageCodecRegistry::default();
    let assets = unrepresented_files(
        source_dir,
        files,
        result.graph.nodes.values(),
        None,
        &default_codecs,
        None,
        &BTreeSet::new(),
    )?;
    result.assets_ingested = assets.len();
    for asset in assets {
        result.graph.upsert_node(asset);
    }
    result.nodes_extracted = result.graph.nodes.len();
    Ok(result)
}
