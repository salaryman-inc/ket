//! Pluggable, lazy-loading [`ResourceAdapter`] and [`ResourceRegistry`] architecture
//! for non-code files (structured data, Markdown/prose, and opaque binary assets).

use crate::assets::{asset_bytes_with_store, try_asset_node, try_asset_node_with_store};
use crate::chunk_store::ChunkStore;
use crate::registry::PolyglotResourceLinkResult;
use crate::storage_codec::{infer_media_type, StorageCodec, StorageCodecRegistry};
use ket_core::{
    Assumption, BlobRef, Edge, GraphOp, NodeId, NodeKind, SemanticGraph, SemanticNode,
    WitnessResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// Adapter identifier for the built-in opaque `BlobRef` fallback adapter.
pub const RESOURCE_ADAPTER_OPAQUE: &str = "opaque";
/// Adapter identifier for the built-in Tier-1 structured data adapter.
pub const RESOURCE_ADAPTER_STRUCTURED: &str = "structured";
/// Adapter identifier for the built-in Tier-1 Markdown/prose adapter.
pub const RESOURCE_ADAPTER_MARKDOWN: &str = "markdown";

/// Prefix used in `SemanticNode.language` for resource-adapter-owned semantic nodes.
pub const RESOURCE_LANGUAGE_PREFIX: &str = "resource:";

/// Build the `SemanticNode.language` tag for a resource adapter ID.
pub fn resource_language_for_adapter(adapter_id: &str) -> String {
    format!("{RESOURCE_LANGUAGE_PREFIX}{adapter_id}")
}

/// Extract the resource adapter ID from a `SemanticNode.language` tag, if present.
pub fn adapter_id_from_language(language: &str) -> Option<&str> {
    language.strip_prefix(RESOURCE_LANGUAGE_PREFIX)
}

/// Compute a deterministic lowercase hex prefix (`12` hex chars) from domain-separated `SHA-512`.
pub(crate) fn short_hash(domain: &str, input: &str) -> String {
    let mut h = Sha512::new();
    h.update(domain.as_bytes());
    h.update(b":");
    h.update((input.len() as u64).to_be_bytes());
    h.update(input.as_bytes());
    hex::encode(h.finalize())[..12].to_string()
}

/// Schema migrations preserve an Asset root while retaining the layout's child identities.
pub(crate) fn document_id(
    graph: &SemanticGraph,
    path: &str,
    adapter: &str,
    default: NodeId,
) -> NodeId {
    if graph.get_node(&default).is_some() {
        return default;
    }
    graph
        .find_by_name(path)
        .into_iter()
        .find(|n| {
            n.kind == NodeKind::ResourceDocument
                && n.id.starts_with("asset_")
                && n.file_path.as_deref() == Some(path)
                && adapter_id_from_language(&n.language) == Some(adapter)
        })
        .map_or(default, |n| n.id.clone())
}

/// Normalize a media type by lowercasing and stripping any `; charset=...` parameters.
pub fn normalize_media_type(media_type: &str) -> String {
    media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase()
}

/// Input payload passed to [`ResourceAdapter::ingest`].
pub struct ResourceIngestInput<'a> {
    pub relative_path: &'a str,
    pub bytes: &'a [u8],
    pub media_type: &'a str,
    pub chunk_store: Option<&'a ChunkStore>,
    pub codec_registry: &'a StorageCodecRegistry,
}

impl fmt::Debug for ResourceIngestInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceIngestInput")
            .field("relative_path", &self.relative_path)
            .field("byte_len", &self.bytes.len())
            .field("media_type", &self.media_type)
            .field("has_chunk_store", &self.chunk_store.is_some())
            .finish()
    }
}

/// Semantic graph artifacts emitted by [`ResourceAdapter::ingest`].
#[derive(Debug, Clone, Default)]
pub struct ResourceIngestOutput {
    pub adapter_id: String,
    pub nodes: Vec<SemanticNode>,
    pub edges: Vec<(NodeId, Edge)>,
    pub contracts: PolyglotResourceLinkResult,
    pub blob_ref: Option<BlobRef>,
}

/// Human-readable and machine-parseable semantic diff summary for a resource file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDiffSummary {
    pub file_path: String,
    pub adapter_id: String,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
    pub summary: String,
}

impl ResourceDiffSummary {
    /// Returns `true` when no semantic entries were added, modified, or removed.
    pub const fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }
}

/// Patch operations and assumptions synthesized by [`ResourceAdapter::bind_edit`].
#[derive(Debug, Clone)]
pub struct ResourceBindResult {
    pub ops: Vec<GraphOp>,
    pub assumes: Vec<Assumption>,
    pub diff_summary: ResourceDiffSummary,
}

/// Losslessly projected resource file bytes emitted by [`ResourceAdapter::project`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedResource {
    pub file_path: String,
    pub bytes: Vec<u8>,
    pub blob_ref: Option<BlobRef>,
    pub media_type: String,
}

/// Pluggable adapter trait for ingesting, editing, projecting, diffing, and verifying
/// non-code resources inside `SemanticGraph`.
pub trait ResourceAdapter: Send + Sync + fmt::Debug {
    /// Stable adapter identifier (e.g., `"structured"`, `"markdown"`, `"opaque"`).
    fn id(&self) -> &str;

    /// RFC 6838 media types handled by this adapter.
    fn media_types(&self) -> Vec<&str>;

    /// Lowercase dot-prefixed file extensions handled by this adapter (e.g., `".json"`).
    fn extensions(&self) -> Vec<&str>;

    /// Optional magic-byte sniff predicate for content-based routing.
    fn matches_magic(&self, _bytes: &[u8]) -> bool {
        false
    }

    /// Ingest a resource file into semantic nodes, edges, contracts, and optional [`BlobRef`].
    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String>;

    /// Bind an updated file payload against `graph`, returning minimal commuting `GraphOp`s
    /// and causal `Assumption`s.
    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        new_bytes: &[u8],
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String>;

    /// Project the current graph state for `file_path` back to lossless bytes, preserving
    /// formatting, key order, and comments on untouched subtrees.
    fn project(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String>;

    /// Extract cross-file resource contracts, edges, and assumptions from `graph`.
    fn extract_contracts(&self, graph: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String>;

    /// Summarize semantic changes to `file_path` between `before` and `after`.
    fn diff_summary(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        file_path: &str,
    ) -> Result<ResourceDiffSummary, String>;

    /// Optional format-specific [`StorageCodec`] hook integrated with #160's chunk pipeline.
    fn storage_codec(&self) -> Option<Arc<dyn StorageCodec>> {
        None
    }

    /// Optional deterministic verification witnesses for resources owned by this adapter.
    fn verify(&self, _graph: &SemanticGraph) -> Vec<WitnessResult> {
        Vec::new()
    }

    /// Supply bounded, resource-specific relationship candidates for `view` during asset
    /// context reads. Core enforces traversal limits, visibility, and redaction on every
    /// returned candidate.
    fn context_relationships(
        &self,
        graph: &SemanticGraph,
        view: &ket_core::AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ket_core::ResourceRelationCandidate> {
        ket_core::FallbackAssetRelationshipProvider::collect_indexed_candidates(
            graph,
            view,
            max_candidates,
        )
    }
}

/// Built-in opaque fallback adapter preserving untouched/unknown files byte-for-byte
/// using pointer-only [`BlobRef`] storage for binary or large payloads (#160).
#[derive(Debug, Default, Clone, Copy)]
pub struct OpaqueBlobResourceAdapter;

impl ResourceAdapter for OpaqueBlobResourceAdapter {
    fn id(&self) -> &'static str {
        RESOURCE_ADAPTER_OPAQUE
    }

    fn media_types(&self) -> Vec<&str> {
        vec!["application/octet-stream"]
    }

    fn extensions(&self) -> Vec<&str> {
        Vec::new()
    }

    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        let node = if let Some(store) = input.chunk_store {
            try_asset_node_with_store(
                input.relative_path,
                input.bytes,
                store,
                None,
                input.codec_registry,
            )?
        } else {
            try_asset_node(input.relative_path, input.bytes)?
        };
        let blob_ref = node.blob_ref.as_deref().cloned();
        Ok(ResourceIngestOutput {
            adapter_id: RESOURCE_ADAPTER_OPAQUE.to_string(),
            nodes: vec![node],
            edges: Vec::new(),
            contracts: PolyglotResourceLinkResult::default(),
            blob_ref,
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        new_bytes: &[u8],
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        let existing = graph.find_asset_by_path(file_path);
        let updated = if let Some(store) = chunk_store {
            try_asset_node_with_store(
                file_path,
                new_bytes,
                store,
                existing.and_then(|n| n.blob_ref.as_deref()),
                codecs,
            )?
        } else {
            try_asset_node(file_path, new_bytes)?
        };

        let (ops, diff_summary) = if let Some(old) = existing {
            if old.body == updated.body && old.blob_ref == updated.blob_ref {
                (
                    Vec::new(),
                    ResourceDiffSummary {
                        file_path: file_path.to_string(),
                        adapter_id: RESOURCE_ADAPTER_OPAQUE.to_string(),
                        added: Vec::new(),
                        modified: Vec::new(),
                        removed: Vec::new(),
                        summary: format!("unchanged opaque resource {file_path}"),
                    },
                )
            } else {
                (
                    vec![GraphOp::MutateBody {
                        node_id: old.id.clone(),
                        new_body: updated.body,
                        new_edges: old.edges.clone(),
                        new_symbol_spans: Some(old.symbol_spans.clone()),
                        new_blob_ref: updated.blob_ref.map(|b| *b),
                    }],
                    ResourceDiffSummary {
                        file_path: file_path.to_string(),
                        adapter_id: RESOURCE_ADAPTER_OPAQUE.to_string(),
                        added: Vec::new(),
                        modified: vec![file_path.to_string()],
                        removed: Vec::new(),
                        summary: format!(
                            "updated opaque resource {file_path} ({} bytes)",
                            new_bytes.len()
                        ),
                    },
                )
            }
        } else {
            let mut node = updated;
            if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
                node.id = graph.allocate_deterministic_id("asset", &node.module, file_path);
            }
            (
                vec![GraphOp::AddNode { node }],
                ResourceDiffSummary {
                    file_path: file_path.to_string(),
                    adapter_id: RESOURCE_ADAPTER_OPAQUE.to_string(),
                    added: vec![file_path.to_string()],
                    modified: Vec::new(),
                    removed: Vec::new(),
                    summary: format!(
                        "added opaque resource {file_path} ({} bytes)",
                        new_bytes.len()
                    ),
                },
            )
        };

        Ok(ResourceBindResult {
            ops,
            assumes: Vec::new(),
            diff_summary,
        })
    }

    fn project(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        let Some(node) = graph.find_asset_by_path(file_path) else {
            return Ok(None);
        };
        let bytes = asset_bytes_with_store(node, chunk_store, codecs)?;
        let media_type = node
            .blob_ref
            .as_ref()
            .map_or_else(|| infer_media_type(file_path, &bytes), |br| br.media_type.clone());
        Ok(Some(ProjectedResource {
            file_path: file_path.to_string(),
            bytes,
            blob_ref: node.blob_ref.as_deref().cloned(),
            media_type,
        }))
    }

    fn extract_contracts(&self, _graph: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        Ok(PolyglotResourceLinkResult::default())
    }

    fn diff_summary(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        file_path: &str,
    ) -> Result<ResourceDiffSummary, String> {
        let old = before.find_asset_by_path(file_path);
        let new = after.find_asset_by_path(file_path);
        let (added, modified, removed, summary) = match (old, new) {
            (None, None) => (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                format!("absent opaque resource {file_path}"),
            ),
            (None, Some(_)) => (
                vec![file_path.to_string()],
                Vec::new(),
                Vec::new(),
                format!("added opaque resource {file_path}"),
            ),
            (Some(_), None) => (
                Vec::new(),
                Vec::new(),
                vec![file_path.to_string()],
                format!("removed opaque resource {file_path}"),
            ),
            (Some(a), Some(b)) => {
                if a.body == b.body && a.blob_ref == b.blob_ref {
                    (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        format!("unchanged opaque resource {file_path}"),
                    )
                } else {
                    (
                        Vec::new(),
                        vec![file_path.to_string()],
                        Vec::new(),
                        format!("modified opaque resource {file_path}"),
                    )
                }
            }
        };
        Ok(ResourceDiffSummary {
            file_path: file_path.to_string(),
            adapter_id: RESOURCE_ADAPTER_OPAQUE.to_string(),
            added,
            modified,
            removed,
            summary,
        })
    }
}

type ResourceAdapterFactory = Box<dyn Fn() -> Arc<dyn ResourceAdapter> + Send + Sync>;
type LoadPlugin =
    Box<dyn Fn() -> Result<Arc<crate::plugin::resource::Handler>, String> + Send + Sync>;
type MatchPlugin = Box<dyn Fn(&str, &[u8]) -> bool + Send + Sync>;

struct PluginRoute {
    matches: MatchPlugin,
    load: LoadPlugin,
    author: bool,
}

type MagicByteMatcher = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Lazy, pluggable registry of [`ResourceAdapter`]s keyed by media type, file extension,
/// and magic bytes with zero instantiation overhead for unused resource classes.
pub struct ResourceRegistry {
    plugins: BTreeMap<String, PluginRoute>,
    codec_only: std::collections::BTreeSet<String>,
    factories: BTreeMap<String, ResourceAdapterFactory>,
    ext_to_adapter: BTreeMap<String, String>,
    media_to_adapter: BTreeMap<String, String>,
    magic_matchers: Vec<(String, MagicByteMatcher)>,
    loaded: RwLock<BTreeMap<String, Arc<dyn ResourceAdapter>>>,
    opaque_fallback: Arc<OpaqueBlobResourceAdapter>,
}

impl fmt::Debug for ResourceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loaded_ids: Vec<String> = self
            .loaded
            .read()
            .map_or_else(|_| Vec::new(), |g| g.keys().cloned().collect());
        f.debug_struct("ResourceRegistry")
            .field("registered", &self.factories.keys().collect::<Vec<_>>())
            .field("loaded", &loaded_ids)
            .finish_non_exhaustive()
    }
}

impl Default for ResourceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceRegistry {
    /// Create an empty lazy [`ResourceRegistry`] with built-in opaque `BlobRef` fallback.
    pub fn new() -> Self {
        Self {
            plugins: BTreeMap::new(),
            codec_only: std::collections::BTreeSet::new(),
            factories: BTreeMap::new(),
            ext_to_adapter: BTreeMap::new(),
            media_to_adapter: BTreeMap::new(),
            magic_matchers: Vec::new(),
            loaded: RwLock::new(BTreeMap::new()),
            opaque_fallback: Arc::new(OpaqueBlobResourceAdapter),
        }
    }

    /// Register a signed handler without acquiring executable bytes until the first use.
    pub fn register_plugin(
        &mut self,
        id: String,
        author: bool,
        matches: impl Fn(&str, &[u8]) -> bool + Send + Sync + 'static,
        load: impl Fn() -> Result<Arc<crate::plugin::resource::Handler>, String> + Send + Sync + 'static,
    ) {
        self.plugins.insert(
            id,
            PluginRoute {
                matches: Box::new(matches),
                load: Box::new(load),
                author,
            },
        );
    }

    fn route(&self, path: &str, bytes: &[u8], author: bool) -> Result<Option<&str>, String> {
        let mut matches = self.plugins.iter().filter(|(_, p)| {
            (!author || p.author) && (p.matches)(path, &bytes[..bytes.len().min(4096)])
        });
        let id = matches.next().map(|(id, _)| id.as_str());
        if matches.next().is_some() {
            return Err(format!("Ambiguous resource handlers for {path}"));
        }
        Ok(id)
    }

    /// Select a viewer using just a bounded prefix, without activating semantic authoring.
    pub fn viewer(
        &self,
        path: &str,
        prefix: &[u8],
    ) -> Option<Arc<crate::plugin::resource::Handler>> {
        let id = self.route(path, prefix, false).ok()??;
        (self.plugins[id].load)().ok()
    }

    /// Optional enrichments never gate the ordinary byte or text view.
    pub fn summarize_bytes(&self, path: &str, before: &[u8], after: &[u8]) -> Option<String> {
        self.viewer(path, if after.is_empty() { before } else { after })?
            .summarize(path, before, after)
            .ok()
    }

    /// Lazily register a [`ResourceAdapter`] factory keyed by `media_types` and `extensions`.
    pub fn register_lazy<F>(
        &mut self,
        id: &str,
        media_types: &[&str],
        extensions: &[&str],
        factory: F,
    ) where
        F: Fn() -> Arc<dyn ResourceAdapter> + Send + Sync + 'static,
    {
        self.factories.insert(id.to_string(), Box::new(factory));
        for ext in extensions {
            let normalized = if ext.starts_with('.') {
                ext.to_ascii_lowercase()
            } else {
                format!(".{}", ext.to_ascii_lowercase())
            };
            self.ext_to_adapter.insert(normalized, id.to_string());
        }
        for mt in media_types {
            self.media_to_adapter
                .insert(normalize_media_type(mt), id.to_string());
        }
    }

    /// Lazily register a [`ResourceAdapter`] factory with an additional magic-byte sniff matcher.
    pub fn register_lazy_with_magic<F, M>(
        &mut self,
        id: &str,
        media_types: &[&str],
        extensions: &[&str],
        magic_matcher: M,
        factory: F,
    ) where
        F: Fn() -> Arc<dyn ResourceAdapter> + Send + Sync + 'static,
        M: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_lazy(id, media_types, extensions, factory);
        self.magic_matchers
            .push((id.to_string(), Box::new(magic_matcher)));
    }

    /// Returns `true` if adapter `id` has already been instantiated.
    pub fn is_loaded(&self, id: &str) -> bool {
        self.loaded
            .read()
            .is_ok_and(|guard| guard.contains_key(id))
    }

    /// Returns `true` if a factory is registered for adapter `id`.
    pub fn has_adapter(&self, id: &str) -> bool {
        self.factories.contains_key(id) || self.plugins.contains_key(id)
    }

    /// Return the built-in opaque `BlobRef` fallback adapter.
    pub fn opaque_fallback(&self) -> Arc<dyn ResourceAdapter> {
        self.opaque_fallback.clone()
    }

    /// Lazily instantiate and return adapter `id`.
    pub fn get_adapter(&self, id: &str) -> Result<Arc<dyn ResourceAdapter>, String> {
        if let Some(plugin) = self.plugins.get(id) {
            return (plugin.load)().map(|h| h as Arc<dyn ResourceAdapter>)
                .map_err(|e| format!("Required resource handler {id}: {e}. Run ket plugin sync or restore the trusted pin"));
        }
        if id == RESOURCE_ADAPTER_OPAQUE {
            return Ok(self.opaque_fallback.clone());
        }
        self.local_adapter(id)
    }

    fn local_adapter(&self, id: &str) -> Result<Arc<dyn ResourceAdapter>, String> {
        if let Some(existing) = self
            .loaded
            .read()
            .map_err(|_| "ResourceRegistry lock poisoned".to_string())?
            .get(id)
            .cloned()
        {
            return Ok(existing);
        }
        let factory = self
            .factories
            .get(id)
            .ok_or_else(|| format!("No ResourceAdapter registered for \"{id}\". Restore the pinned package with ket plugin sync or migrate explicitly"))?;
        let instance = factory();
        self.loaded
            .write()
            .map_err(|_| "ResourceRegistry lock poisoned".to_string())?
            .insert(id.to_string(), instance.clone());
        Ok(instance)
    }

    /// Resolve the registered adapter ID matching `(relative_path, media_type, bytes)`.
    ///
    /// Priority: magic bytes -> file extension -> media type -> `None` (opaque fallback).
    pub fn resolve_adapter_id(
        &self,
        relative_path: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Option<String> {
        if let Ok(Some(id)) = self.route(relative_path, bytes, true) {
            return Some(id.into());
        }
        self.local_adapter_id(relative_path, media_type, bytes)
    }

    fn local_adapter_id(
        &self,
        relative_path: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Option<String> {
        let id = self.registered_id(relative_path, media_type, bytes)?;
        if matches!(
            id.as_str(),
            RESOURCE_ADAPTER_MARKDOWN | RESOURCE_ADAPTER_STRUCTURED
        ) && (self.plugins.contains_key(RESOURCE_ADAPTER_MARKDOWN)
            || self.plugins.contains_key(RESOURCE_ADAPTER_STRUCTURED))
        {
            return None;
        }
        Some(id)
    }

    fn registered_id(
        &self,
        relative_path: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Option<String> {
        if !bytes.is_empty() {
            for (id, matcher) in &self.magic_matchers {
                if matcher(bytes) {
                    return Some(id.clone());
                }
            }
        }
        if let Some(ext) = Path::new(relative_path)
            .extension()
            .and_then(|e| e.to_str())
        {
            let key = format!(".{}", ext.to_ascii_lowercase());
            if let Some(id) = self.ext_to_adapter.get(&key) {
                return Some(id.clone());
            }
        }
        let norm_mt = normalize_media_type(media_type);
        if let Some(id) = self.media_to_adapter.get(&norm_mt) {
            return Some(id.clone());
        }
        None
    }

    pub fn mark_codec_only(&mut self, id: &str) {
        self.codec_only.insert(id.into());
    }

    pub fn asset_codecs(
        &self,
        path: &str,
        bytes: &[u8],
        base: &StorageCodecRegistry,
    ) -> Result<StorageCodecRegistry, String> {
        if let Some(id) = self
            .route(path, bytes, true)?
            .filter(|id| self.codec_only.contains(*id))
        {
            return Ok(Self::effective_codecs_for_adapter(
                self.get_adapter(id)?.as_ref(),
                base,
            ));
        }
        Ok(base.clone())
    }

    /// Probe an unrepresented file without buffering a large opaque asset.
    pub fn claims_file(&self, path: &Path, relative: &str) -> Result<bool, String> {
        use std::io::Read;
        let mut prefix = Vec::new();
        fs::File::open(path)
            .and_then(|file| file.take(4096).read_to_end(&mut prefix))
            .map_err(|e| e.to_string())?;
        if self
            .route(relative, &prefix, true)?
            .is_some_and(|id| self.codec_only.contains(id))
            && path.metadata().map_err(|e| e.to_string())?.len()
                > crate::BINARY_INLINE_THRESHOLD as u64
        {
            return Ok(false);
        }
        self.claims_input(relative, &prefix)
    }

    pub fn claims_input(&self, relative: &str, bytes: &[u8]) -> Result<bool, String> {
        Ok(self.route(relative, bytes, true)?.is_some()
            || self
                .local_adapter_id(relative, &infer_media_type(relative, bytes), bytes)
                .is_some())
    }

    /// Resolve the owning [`ResourceAdapter`] (falling back to [`OpaqueBlobResourceAdapter`])
    /// without loading any unrelated adapters.
    pub fn resolve_adapter(
        &self,
        relative_path: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<Arc<dyn ResourceAdapter>, String> {
        if let Some(id) = self.route(relative_path, bytes, true)? {
            return self.get_adapter(id);
        }
        match self.local_adapter_id(relative_path, media_type, bytes) {
            Some(id) => self.get_adapter(&id),
            None => Ok(self.opaque_fallback.clone()),
        }
    }

    /// Build a [`StorageCodecRegistry`] augmented with any optional [`ResourceAdapter::storage_codec`]
    /// hooks from loaded adapters (or an explicit `adapter_id` if provided).
    pub fn build_storage_codec_registry(&self, adapter_id: Option<&str>) -> StorageCodecRegistry {
        let mut codecs = StorageCodecRegistry::new();
        let mut seen = BTreeSet::new();
        if let Some(id) = adapter_id {
            if let Ok(adapter) = self.get_adapter(id) {
                if let Some(codec) = adapter.storage_codec() {
                    if seen.insert(codec.codec_id().to_string()) {
                        codecs.register_codec(codec);
                    }
                }
            }
        }
        if let Ok(guard) = self.loaded.read() {
            for adapter in guard.values() {
                if let Some(codec) = adapter.storage_codec() {
                    if seen.insert(codec.codec_id().to_string()) {
                        codecs.register_codec(codec);
                    }
                }
            }
        }
        codecs
    }

    fn effective_codecs_for_adapter(
        adapter: &dyn ResourceAdapter,
        base_codecs: &StorageCodecRegistry,
    ) -> StorageCodecRegistry {
        let mut merged = base_codecs.clone();
        if let Some(codec) = adapter.storage_codec() {
            merged.register_codec(codec);
        }
        merged
    }

    pub(crate) fn ingest_path(
        &self,
        path: &Path,
        rel: &str,
        store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceIngestOutput, String> {
        use std::io::Read as _;
        let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
        let mut bytes = vec![];
        file.by_ref()
            .take(4096)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if let (Some(id), Some(store)) = (self.route(rel, &bytes, true)?, store) {
            let handler = (self.plugins[id].load)()?;
            if handler.supports("storageHints")
                && handler.supports("ingest")
                && !handler.supports("contracts")
            {
                return handler.ingest_open_file(rel, file, &infer_media_type(rel, &bytes), store);
            }
        }
        file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        self.ingest_file(rel, &bytes, store, codecs)
    }

    /// Ingest a single resource file lazily through the matching [`ResourceAdapter`],
    /// falling back to pointer-only [`BlobRef`] opaque assets for unknown files.
    pub fn ingest_file(
        &self,
        relative_path: &str,
        bytes: &[u8],
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceIngestOutput, String> {
        ket_core::validate_relative_path(relative_path)
            .map_err(|e| format!("Unsafe resource path {relative_path}: {e}"))?;
        let media_type = infer_media_type(relative_path, bytes);
        let adapter = self.resolve_adapter(relative_path, &media_type, bytes)?;
        let effective_codecs = Self::effective_codecs_for_adapter(adapter.as_ref(), codecs);
        let input = ResourceIngestInput {
            relative_path,
            bytes,
            media_type: &media_type,
            chunk_store,
            codec_registry: &effective_codecs,
        };
        adapter.ingest(&input)
    }

    /// Ingest all files in `root_dir` via this registry and link cross-file resource contracts.
    pub fn ingest_directory(
        &self,
        root_dir: &Path,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<SemanticGraph, String> {
        let files = crate::project_files(root_dir)?;
        let mut all_nodes = Vec::new();
        let mut deferred_edges = Vec::new();
        for path in files {
            let rel = path
                .strip_prefix(root_dir)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if crate::derived::has_sidecar(&path) {
                all_nodes.push(crate::try_asset_node_from_file(
                    &path, &rel, chunk_store, None, codecs,
                )?);
                continue;
            }
            let out = self.ingest_path(&path, &rel, chunk_store, codecs)?;
            all_nodes.extend(out.nodes);
            deferred_edges.extend(out.edges);
        }
        let mut graph = SemanticGraph::new(all_nodes).with_project_root(root_dir);
        for (from, edge) in deferred_edges {
            graph.add_edge(&from, edge);
        }
        let contracts = self.extract_contracts(&graph)?;
        apply_resource_link_result(&mut graph, contracts);
        crate::derived::relink(&mut graph)?;
        Ok(graph)
    }

    fn adapter_for_existing_path(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
    ) -> Result<Option<Arc<dyn ResourceAdapter>>, String> {
        for node in graph.nodes.values() {
            if node.file_path.as_deref() != Some(file_path) {
                continue;
            }
            if let Some(id) = adapter_id_from_language(&node.language) {
                return Ok(Some(self.get_adapter(id)?));
            }
            if node.kind == NodeKind::Asset {
                return Ok(Some(self.opaque_fallback.clone()));
            }
        }
        Ok(None)
    }

    /// Bind an edit to `file_path` using its owning [`ResourceAdapter`].
    pub fn bind_edit(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        new_bytes: &[u8],
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        ket_core::validate_relative_path(file_path)
            .map_err(|e| format!("Unsafe resource path {file_path}: {e}"))?;
        let adapter = if let Some(a) = self.adapter_for_existing_path(graph, file_path)? {
            a
        } else {
            let media_type = infer_media_type(file_path, new_bytes);
            self.resolve_adapter(file_path, &media_type, new_bytes)?
        };
        let effective_codecs = if adapter.id() == RESOURCE_ADAPTER_OPAQUE {
            self.asset_codecs(file_path, new_bytes, codecs)?
        } else {
            Self::effective_codecs_for_adapter(adapter.as_ref(), codecs)
        };
        adapter.bind_edit(graph, file_path, new_bytes, chunk_store, &effective_codecs)
    }

    /// Project a single resource `file_path` from `graph` losslessly.
    pub fn project_file(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        if let Some(id) = graph
            .nodes
            .values()
            .filter(|n| n.file_path.as_deref() == Some(file_path))
            .find_map(|n| adapter_id_from_language(&n.language))
        {
            if self.plugins.contains_key(id) && self.factories.contains_key(id) {
                return self
                    .local_adapter(id)?
                    .project(graph, file_path, chunk_store, codecs);
            }
            if id.starts_with("plugin/") && !self.has_adapter(id) {
                return crate::plugin::resource::restore(graph, id, file_path, chunk_store, codecs)
                    .map(Some);
            }
        }
        let Some(adapter) = self.adapter_for_existing_path(graph, file_path)? else {
            return Ok(None);
        };
        let effective_codecs = Self::effective_codecs_for_adapter(adapter.as_ref(), codecs);
        adapter.project(graph, file_path, chunk_store, &effective_codecs)
    }

    /// Project every resource-semantic file (`ResourceDocument`, `ResourceEntry`, `Heading`,
    /// `Section`, `CodeBlock`) and opaque `Asset` file in `graph`.
    pub fn project_all(
        &self,
        graph: &SemanticGraph,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Vec<ProjectedResource>, String> {
        let mut paths = BTreeSet::new();
        for node in graph.nodes.values() {
            if node.kind.is_resource_semantic() || node.kind == NodeKind::Asset {
                if let Some(ref fp) = node.file_path {
                    paths.insert(fp.clone());
                }
            }
        }
        let mut out = Vec::new();
        for path in paths {
            if let Some(proj) = self.project_file(graph, &path, chunk_store, codecs)? {
                out.push(proj);
            }
        }
        Ok(out)
    }

    /// Project only resource-semantic files (`NodeKind::is_resource_semantic()`) in `graph`.
    pub fn project_semantic_resources(
        &self,
        graph: &SemanticGraph,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Vec<ProjectedResource>, String> {
        let mut paths = BTreeSet::new();
        for node in graph.nodes.values() {
            if node.kind.is_resource_semantic() {
                if let Some(ref fp) = node.file_path {
                    paths.insert(fp.clone());
                }
            }
        }
        let mut out = Vec::new();
        for path in paths {
            if let Some(proj) = self.project_file(graph, &path, chunk_store, codecs)? {
                out.push(proj);
            }
        }
        Ok(out)
    }

    /// Legacy assets participate in built-in checks without being adopted by a plugin.
    fn graph_adapter_ids<'a>(
        &'a self,
        graph: &'a SemanticGraph,
    ) -> impl Iterator<Item = String> + 'a {
        graph.nodes.values().filter_map(|node| {
            if let Some(id) = adapter_id_from_language(&node.language) {
                return Some(id.to_owned());
            }
            if node.kind != NodeKind::Asset {
                return None;
            }
            let path = node.file_path.as_deref()?;
            let media = node.blob_ref.as_ref().map_or_else(
                || infer_media_type(path, node.body.as_bytes()),
                |b| b.media_type.clone(),
            );
            self.registered_id(path, &media, node.body.as_bytes())
        })
    }

    /// Contract extraction handles plugins separately, so only local factories matter here.
    fn local_contract_adapters(&self, graph: &SemanticGraph) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if !self.factories.is_empty() {
            for id in self.graph_adapter_ids(graph) {
                if self.factories.contains_key(&id) {
                    out.insert(id);
                    if out.len() == self.factories.len() {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Extract cross-file contracts from all adapters relevant to nodes present in `graph`.
    pub fn extract_contracts(
        &self,
        graph: &SemanticGraph,
    ) -> Result<PolyglotResourceLinkResult, String> {
        let t_ga = std::time::Instant::now();
        let adapter_ids = self.local_contract_adapters(graph);
        ket_core::startup_profile_span("resource.graph_adapters", t_ga, "");
        let t_pc = std::time::Instant::now();
        let mut combined = crate::plugin::resource::contracts(graph, None)?;
        ket_core::startup_profile_span("resource.plugin_contracts", t_pc, "");
        if adapter_ids.len() <= 1 {
            for id in &adapter_ids {
                let t_ad = std::time::Instant::now();
                let adapter = self.local_adapter(id)?;
                let res = adapter.extract_contracts(graph)?;
                ket_core::startup_profile_span(&format!("resource.adapter.{id}"), t_ad, "");
                combined.added_nodes.extend(res.added_nodes);
                combined.added_edges.extend(res.added_edges);
                combined.added_assumptions.extend(res.added_assumptions);
            }
        } else {
            let adapters: Vec<(&str, Arc<dyn ResourceAdapter>)> = adapter_ids
                .iter()
                .map(|id| Ok((id.as_str(), self.local_adapter(id)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let results: Vec<Result<PolyglotResourceLinkResult, String>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(adapters.len());
                    for (id, adapter) in &adapters {
                        let id = *id;
                        let adapter = Arc::clone(adapter);
                        handles.push(scope.spawn(move || {
                            let t_ad = std::time::Instant::now();
                            let res = adapter.extract_contracts(graph)?;
                            ket_core::startup_profile_span(
                                &format!("resource.adapter.{id}"),
                                t_ad,
                                "",
                            );
                            Ok(res)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("resource contract worker panicked"))
                        .collect()
                });
            for res in results {
                let res = res?;
                combined.added_nodes.extend(res.added_nodes);
                combined.added_edges.extend(res.added_edges);
                combined.added_assumptions.extend(res.added_assumptions);
            }
        }
        Ok(combined)
    }

    /// Compute a semantic diff summary for `file_path` between `before` and `after`.
    pub fn diff_summary(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        file_path: &str,
    ) -> Result<ResourceDiffSummary, String> {
        if let Ok(Some(id)) = self.route(file_path, &[], false) {
            if let Ok(summary) = self
                .get_adapter(id)
                .and_then(|a| a.diff_summary(before, after, file_path))
            {
                return Ok(summary);
            }
        }
        let owned = |node: &&SemanticNode| {
            node.file_path.as_deref() == Some(file_path)
                && node.language.starts_with(crate::plugin::resource::PREFIX)
        };
        let old: Vec<_> = before.nodes.values().filter(owned).collect();
        let new: Vec<_> = after.nodes.values().filter(owned).collect();
        if !old.is_empty() || !new.is_empty() {
            let mut result = ResourceDiffSummary {
                file_path: file_path.into(),
                adapter_id: RESOURCE_ADAPTER_OPAQUE.into(),
                ..Default::default()
            };
            let change = if old.is_empty() {
                result.added.push(file_path.into());
                "added"
            } else if new.is_empty() {
                result.removed.push(file_path.into());
                "removed"
            } else if old != new {
                result.modified.push(file_path.into());
                "modified"
            } else {
                "unchanged"
            };
            result.summary = format!("{change} resource {file_path}");
            return Ok(result);
        }
        let adapter = self.adapter_for_existing_path(after, file_path)?
            .or(self.adapter_for_existing_path(before, file_path)?)
            .unwrap_or_else(|| self.opaque_fallback.clone());
        adapter.diff_summary(before, after, file_path)
    }

    /// Return a core [`ket_core::ResourceRelationshipProvider`] backed by this registry.
    ///
    /// Never spawns external worker processes or decodes binary blobs during read-time context
    /// assembly; unsupported or opaque assets safely fall back to indexed graph relationships.
    pub const fn relationship_provider(&self) -> ResourceRegistryRelationshipProvider<'_> {
        ResourceRegistryRelationshipProvider {
            registry: Some(self),
        }
    }

    /// Execute deterministic verification witnesses for every resource class present in `graph`.
    pub fn verify_resources(&self, graph: &SemanticGraph) -> Vec<WitnessResult> {
        let adapter_ids: BTreeSet<_> = self.graph_adapter_ids(graph).collect();
        let mut results = Vec::new();
        for id in &adapter_ids {
            let assigned = graph.nodes.values().any(|n| {
                adapter_id_from_language(&n.language) == Some(id.as_str())
            });
            let adapter = if assigned {
                self.get_adapter(id)
            } else {
                self.local_adapter(id)
            };
            match adapter {
                Ok(adapter) => results.extend(adapter.verify(graph)),
                Err(e) => results.push(crate::plugin::resource::witness(id, Err(e))),
            }
        }
        results
    }
}

/// Apply a [`PolyglotResourceLinkResult`] onto `graph`.
pub fn apply_resource_link_result(
    graph: &mut SemanticGraph,
    res: PolyglotResourceLinkResult,
) {
    for node in res.added_nodes {
        graph.upsert_node(node);
    }
    for (from, edge) in res.added_edges {
        graph.add_edge(&from, edge);
    }
    for (node_id, assumption) in res.added_assumptions {
        graph.add_assumption(&node_id, assumption);
    }
}

/// Create the default lazy-loading [`ResourceRegistry`] with Tier-1 structured data
/// (JSON/YAML/TOML/CSV) and Markdown/prose (`.md`/`.mdx`/`.txt`) adapters.
pub fn create_default_resource_registry() -> ResourceRegistry {
    let mut registry = ResourceRegistry::new();
    registry.register_lazy(
        RESOURCE_ADAPTER_STRUCTURED,
        &[
            "application/json",
            "application/yaml",
            "text/yaml",
            "application/x-yaml",
            "application/toml",
            "text/toml",
            "text/csv",
        ],
        &[".json", ".yaml", ".yml", ".toml", ".csv"],
        || Arc::new(crate::resource_structured::StructuredDataResourceAdapter::default()),
    );
    registry.register_lazy(
        RESOURCE_ADAPTER_MARKDOWN,
        &["text/markdown", "text/mdx", "text/plain"],
        &[".md", ".mdx", ".txt"],
        || Arc::new(crate::resource_markdown::MarkdownProseResourceAdapter),
    );
    registry
}

/// Link structured-data and Markdown/prose cross-file contracts into `graph`.
pub fn link_resource_contracts(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let registry = create_default_resource_registry();
    registry.extract_contracts(graph).unwrap_or_default()
}

/// Evaluate all built-in deterministic resource witnesses (locale key parity, JSON schema
/// contracts, and Markdown/MDX documentation link integrity) against `graph`.
pub fn evaluate_resource_witnesses(graph: &SemanticGraph) -> Vec<WitnessResult> {
    let registry = create_default_resource_registry();
    registry.verify_resources(graph)
}

/// Core [`ket_core::ResourceRelationshipProvider`] bridging `ResourceRegistry` adapters,
/// built-in prose/structured/media handlers, and the safe opaque fallback without spawning
/// external workers on read paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResourceRegistryRelationshipProvider<'a> {
    registry: Option<&'a ResourceRegistry>,
}

impl ResourceRegistryRelationshipProvider<'_> {
    /// Create a provider using built-in adapters (`markdown`, `structured`, `media`/`vector`)
    /// and the safe fallback for unsupported/opaque assets.
    pub const fn builtin() -> Self {
        Self { registry: None }
    }
}

fn is_media_extension(path: &str) -> bool {
    ket_core::is_image_asset_path(path)
        || Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                ["mp4", "wav", "flac", "mkv", "woff2"]
                    .iter()
                    .any(|cand| ext.eq_ignore_ascii_case(cand))
            })
}

fn is_vector_extension(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("svg")
                || ext.eq_ignore_ascii_case("gltf")
                || ext.eq_ignore_ascii_case("glb")
        })
}

fn collect_media_vector_candidates(
    graph: &SemanticGraph,
    view: &ket_core::AssetNodeView<'_>,
    max_candidates: usize,
) -> Vec<ket_core::ResourceRelationCandidate> {
    let mut out = ket_core::FallbackAssetRelationshipProvider::collect_indexed_candidates(
        graph,
        view,
        max_candidates,
    );
    if view.meta.kind == NodeKind::ResourceEntry && out.len() < max_candidates {
        if let Some(fp) = view.meta.file_path.as_deref() {
            for id in graph.get_node_ids_by_file(fp) {
                if out.len() >= max_candidates {
                    break;
                }
                if id != view.meta.id
                    && !out.iter().any(|c| {
                        matches!(
                            c,
                            ket_core::ResourceRelationCandidate::Node { node_id, .. }
                                if node_id == &id
                        )
                    })
                {
                    out.push(ket_core::ResourceRelationCandidate::Node {
                        node_id: id,
                        direction: ket_core::ResourceRelationDirection::Outgoing,
                        relation: ket_core::ResourceRelationKind::ResourceLink,
                        edge_kind: "uses_resource".to_string(),
                        via_resource: None,
                    });
                }
            }
        }
    }
    out
}

impl ket_core::ResourceRelationshipProvider for ResourceRegistryRelationshipProvider<'_> {
    fn provider_id(&self, focal: &ket_core::SemanticNodeMeta) -> String {
        if focal.kind == NodeKind::ResourceSchema {
            return RESOURCE_ADAPTER_STRUCTURED.to_string();
        }
        if let Some(id) = adapter_id_from_language(&focal.language) {
            return match id {
                RESOURCE_ADAPTER_MARKDOWN => RESOURCE_ADAPTER_MARKDOWN.to_string(),
                RESOURCE_ADAPTER_STRUCTURED => RESOURCE_ADAPTER_STRUCTURED.to_string(),
                "plugin/media/1" => "media".to_string(),
                "plugin/vector/1" => "vector".to_string(),
                other => other.to_string(),
            };
        }
        let path = focal
            .effective_file_path()
            .unwrap_or_else(|| focal.name.clone());
        if let Some(fmt) = crate::resource_markdown::ProseFormat::detect(&path, "") {
            if fmt.is_markdown() {
                return RESOURCE_ADAPTER_MARKDOWN.to_string();
            }
        }
        if crate::resource_structured::StructuredFormat::detect(&path, "").is_some() {
            return RESOURCE_ADAPTER_STRUCTURED.to_string();
        }
        if is_vector_extension(&path) {
            return "vector".to_string();
        }
        if is_media_extension(&path) {
            return "media".to_string();
        }
        if let Some(reg) = self.registry {
            let media = focal
                .blob_ref
                .as_ref()
                .map_or_else(|| infer_media_type(&path, &[]), |b| b.media_type.clone());
            if let Some(id) = reg.registered_id(&path, &media, &[]) {
                if reg.factories.contains_key(&id) {
                    return id;
                }
            }
        }
        "fallback".to_string()
    }

    fn collect_candidates(
        &self,
        graph: &SemanticGraph,
        view: &ket_core::AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ket_core::ResourceRelationCandidate> {
        static STRUCTURED: crate::resource_structured::StructuredDataResourceAdapter =
            crate::resource_structured::StructuredDataResourceAdapter::with_blob_offload_threshold(
                crate::resource_structured::STRUCTURED_BLOB_OFFLOAD_THRESHOLD,
            );
        static MARKDOWN: crate::resource_markdown::MarkdownProseResourceAdapter =
            crate::resource_markdown::MarkdownProseResourceAdapter;

        if view.meta.kind == NodeKind::ResourceSchema {
            return STRUCTURED.context_relationships(graph, view, max_candidates);
        }
        if let Some(id) = adapter_id_from_language(&view.meta.language) {
            return match id {
                RESOURCE_ADAPTER_MARKDOWN => {
                    MARKDOWN.context_relationships(graph, view, max_candidates)
                }
                RESOURCE_ADAPTER_STRUCTURED => {
                    STRUCTURED.context_relationships(graph, view, max_candidates)
                }
                "plugin/media/1" | "plugin/vector/1" => {
                    collect_media_vector_candidates(graph, view, max_candidates)
                }
                other => {
                    if let Some(reg) = self.registry {
                        if reg.factories.contains_key(other) {
                            if let Ok(adapter) = reg.local_adapter(other) {
                                return adapter.context_relationships(graph, view, max_candidates);
                            }
                        }
                    }
                    collect_media_vector_candidates(graph, view, max_candidates)
                }
            };
        }

        let path = view
            .meta
            .effective_file_path()
            .unwrap_or_else(|| view.meta.name.clone());
        if let Some(fmt) = crate::resource_markdown::ProseFormat::detect(&path, "") {
            if fmt.is_markdown() {
                return MARKDOWN.context_relationships(graph, view, max_candidates);
            }
        }
        if crate::resource_structured::StructuredFormat::detect(&path, "").is_some() {
            return STRUCTURED.context_relationships(graph, view, max_candidates);
        }
        if is_vector_extension(&path) || is_media_extension(&path) {
            return collect_media_vector_candidates(graph, view, max_candidates);
        }
        if let Some(reg) = self.registry {
            let media = view
                .meta
                .blob_ref
                .as_ref()
                .map_or_else(|| infer_media_type(&path, &[]), |b| b.media_type.clone());
            if let Some(id) = reg.registered_id(&path, &media, &[]) {
                if reg.factories.contains_key(&id) {
                    if let Ok(adapter) = reg.local_adapter(&id) {
                        return adapter.context_relationships(graph, view, max_candidates);
                    }
                }
            }
        }
        ket_core::FallbackAssetRelationshipProvider::collect_indexed_candidates(
            graph,
            view,
            max_candidates,
        )
    }
}
