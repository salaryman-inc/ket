//! Bounded, visibility-enforcing asset and resource relationship context traversal.
//!
//! Core owns traversal limits (depth, reference count, byte budget, metadata blocks/lookups),
//! cycle detection, visibility enforcement, and redaction. Resource plugins and adapters supply
//! resource-specific candidate relationships (such as Markdown links, image references, schema
//! references, schema consumers, and locale siblings), while unsupported or opaque assets use
//! [`FallbackAssetRelationshipProvider`] over indexed graph edges only.
//!
//! Denied targets are strictly excluded from returned relationships, names, counts, and
//! reference/byte/depth truncation flags so authorization boundaries never leak existence.

use crate::graph::{extract_contract_refs, SemanticGraph};
use crate::merkle::GraphReadTelemetry;
use crate::types::{EdgeKind, NodeId, NodeKind, SemanticNodeMeta};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Default maximum hop depth for asset context traversal (depth 1 = direct links/consumers,
/// depth 2 = transitive links and `ResourceSchema` bridges).
pub const DEFAULT_ASSET_CONTEXT_MAX_DEPTH: usize = 2;
/// Hard ceiling on asset context traversal depth.
pub const MAX_ASSET_CONTEXT_DEPTH: usize = 3;
/// Default maximum number of visible relationships returned in one asset context response.
pub const DEFAULT_ASSET_CONTEXT_MAX_REFS: usize = 32;
/// Hard ceiling on visible relationships returned in one asset context response.
pub const MAX_ASSET_CONTEXT_REFS: usize = 128;
/// Default serialized byte budget for asset context relationship entries.
pub const DEFAULT_ASSET_CONTEXT_MAX_BYTES: usize = 32 * 1024;
/// Hard ceiling on serialized byte budget for asset context relationship entries.
pub const MAX_ASSET_CONTEXT_BYTES: usize = 128 * 1024;
/// Default maximum number of distinct metadata blocks visited during one asset context build.
pub const DEFAULT_ASSET_CONTEXT_MAX_METADATA_BLOCKS: usize = 64;
/// Hard ceiling on distinct metadata blocks visited during one asset context build.
pub const MAX_ASSET_CONTEXT_METADATA_BLOCKS: usize = 256;

const MAX_FILE_CANDIDATE_NODES: usize = 4;

/// Core-owned resource traversal bounds for asset/resource context reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetContextLimits {
    pub max_depth: usize,
    pub max_references: usize,
    pub max_bytes: usize,
    pub max_metadata_blocks: usize,
}

impl Default for AssetContextLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_ASSET_CONTEXT_MAX_DEPTH,
            max_references: DEFAULT_ASSET_CONTEXT_MAX_REFS,
            max_bytes: DEFAULT_ASSET_CONTEXT_MAX_BYTES,
            max_metadata_blocks: DEFAULT_ASSET_CONTEXT_MAX_METADATA_BLOCKS,
        }
    }
}

impl AssetContextLimits {
    /// Clamp all limits to safe hard ceilings.
    pub const fn clamped(self) -> Self {
        Self {
            max_depth: if self.max_depth > MAX_ASSET_CONTEXT_DEPTH {
                MAX_ASSET_CONTEXT_DEPTH
            } else {
                self.max_depth
            },
            max_references: if self.max_references > MAX_ASSET_CONTEXT_REFS {
                MAX_ASSET_CONTEXT_REFS
            } else {
                self.max_references
            },
            max_bytes: if self.max_bytes > MAX_ASSET_CONTEXT_BYTES {
                MAX_ASSET_CONTEXT_BYTES
            } else {
                self.max_bytes
            },
            max_metadata_blocks: if self.max_metadata_blocks > MAX_ASSET_CONTEXT_METADATA_BLOCKS {
                MAX_ASSET_CONTEXT_METADATA_BLOCKS
            } else {
                self.max_metadata_blocks
            },
        }
    }

    const fn max_metadata_lookups(self) -> usize {
        let by_blocks = self.max_metadata_blocks.saturating_mul(4);
        let by_refs = self.max_references.saturating_mul(4);
        if by_blocks >= by_refs {
            by_blocks
        } else {
            by_refs
        }
    }
}

/// Core visibility classification for a node visited during asset context traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetAccessLevel {
    Full,
    ContractStub,
    RedactedSecret,
    Denied,
}

impl AssetAccessLevel {
    /// Returns `true` when the caller may observe the node's existence (possibly redacted).
    pub const fn is_visible(self) -> bool {
        !matches!(self, Self::Denied)
    }

    /// Returns `true` when the caller sees a redacted/stub representation instead of full body.
    pub const fn is_redacted(self) -> bool {
        matches!(self, Self::ContractStub | Self::RedactedSecret)
    }
}

/// Policy callback enforced by core on every node visited during asset context traversal.
pub trait AssetVisibilityPolicy {
    fn classify(&self, meta: &SemanticNodeMeta) -> AssetAccessLevel;
}

/// Unrestricted visibility policy used when no caller capability policy is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAssetVisibility;

impl AssetVisibilityPolicy for AllowAllAssetVisibility {
    fn classify(&self, meta: &SemanticNodeMeta) -> AssetAccessLevel {
        if meta.is_opaque_scope() || meta.is_body_only() {
            AssetAccessLevel::ContractStub
        } else if meta.kind.is_secret() {
            AssetAccessLevel::RedactedSecret
        } else {
            AssetAccessLevel::Full
        }
    }
}

/// Direction of a resource relationship relative to the focal asset/resource node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceRelationDirection {
    Outgoing,
    Incoming,
}

impl ResourceRelationDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outgoing => "outgoing",
            Self::Incoming => "incoming",
        }
    }
}

/// Semantic category of a resource relationship supplied by a plugin or fallback provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceRelationKind {
    MarkdownLink,
    ImageReference,
    SymbolReference,
    SchemaReference,
    SchemaConsumer,
    LocaleSibling,
    Consumer,
    DerivedFrom,
    DerivedOutput,
    ResourceLink,
}

impl ResourceRelationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MarkdownLink => "markdown_link",
            Self::ImageReference => "image_reference",
            Self::SymbolReference => "symbol_reference",
            Self::SchemaReference => "schema_reference",
            Self::SchemaConsumer => "schema_consumer",
            Self::LocaleSibling => "locale_sibling",
            Self::Consumer => "consumer",
            Self::DerivedFrom => "derived_from",
            Self::DerivedOutput => "derived_output",
            Self::ResourceLink => "resource_link",
        }
    }

    /// Higher specificity wins when merging duplicate edges to the same target node.
    const fn specificity(self) -> u8 {
        match self {
            Self::ResourceLink => 0,
            Self::Consumer => 1,
            Self::SymbolReference => 2,
            Self::DerivedFrom | Self::DerivedOutput => 3,
            Self::MarkdownLink => 4,
            Self::ImageReference => 5,
            Self::LocaleSibling => 6,
            Self::SchemaReference | Self::SchemaConsumer => 7,
        }
    }
}

/// Candidate relationship proposed by a resource plugin/adapter for a visited node.
///
/// Core resolves targets through indexed graph lookups and enforces traversal budgets,
/// visibility, and redaction on every candidate before emitting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceRelationCandidate {
    Node {
        node_id: NodeId,
        direction: ResourceRelationDirection,
        relation: ResourceRelationKind,
        edge_kind: String,
        via_resource: Option<NodeId>,
    },
    FilePath {
        resolved_path: String,
        direction: ResourceRelationDirection,
        relation: ResourceRelationKind,
        edge_kind: String,
        via_resource: Option<NodeId>,
    },
}

impl ResourceRelationCandidate {
    pub const fn direction(&self) -> ResourceRelationDirection {
        match self {
            Self::Node { direction, .. } | Self::FilePath { direction, .. } => *direction,
        }
    }
}

/// Read-only view of a node passed to a [`ResourceRelationshipProvider`] during bounded traversal.
#[derive(Debug, Clone, Copy)]
pub struct AssetNodeView<'a> {
    pub meta: &'a SemanticNodeMeta,
    pub access: AssetAccessLevel,
    pub depth: usize,
    pub include_outgoing: bool,
    pub include_incoming: bool,
    /// Already-loaded safe inline text for the focal node (`depth == 0`, `access == Full`,
    /// non-`BlobRef` only). `None` for deeper hops, redacted/stub nodes, and binary blobs.
    pub inline_body: Option<&'a str>,
}

/// Plugin/adapter hook that supplies resource-specific candidate relationships for a node.
///
/// Providers must only inspect the focal node's metadata/already-loaded safe text and indexed
/// graph lookups. Core enforces hard limits, visibility, and redaction on all returned candidates.
pub trait ResourceRelationshipProvider {
    /// Stable identifier of the provider handling `focal` (e.g. `"markdown"`, `"structured"`,
    /// `"media"`, `"fallback"`).
    fn provider_id(&self, focal: &SemanticNodeMeta) -> String;

    /// Supply bounded candidate relationships for `view`.
    fn collect_candidates(
        &self,
        graph: &SemanticGraph,
        view: &AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ResourceRelationCandidate>;
}

/// Safe fallback provider for unsupported, unknown, or opaque assets.
///
/// Never enumerates `__assets__` siblings and never decodes binary `BlobRef` payloads; uses
/// only indexed direct graph edges and reverse referrers.
#[derive(Debug, Default, Clone, Copy)]
pub struct FallbackAssetRelationshipProvider;

impl FallbackAssetRelationshipProvider {
    /// Collect standard indexed outgoing and incoming relationship candidates for `view`.
    pub fn collect_indexed_candidates(
        graph: &SemanticGraph,
        view: &AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ResourceRelationCandidate> {
        let mut out = Vec::new();
        let meta = view.meta;
        if max_candidates == 0 {
            return out;
        }

        if view.include_outgoing {
            if view.access == AssetAccessLevel::ContractStub {
                for ref_id in extract_contract_refs(&meta.contract, meta.is_span_indexed()) {
                    if out.len() >= max_candidates {
                        break;
                    }
                    if ref_id == meta.id {
                        continue;
                    }
                    out.push(ResourceRelationCandidate::Node {
                        node_id: ref_id,
                        direction: ResourceRelationDirection::Outgoing,
                        relation: ResourceRelationKind::ResourceLink,
                        edge_kind: "uses_type".to_string(),
                        via_resource: None,
                    });
                }
            } else if view.access == AssetAccessLevel::Full {
                for edge in &meta.edges {
                    if out.len() >= max_candidates {
                        break;
                    }
                    if edge.kind == EdgeKind::OrderedAfter || edge.to == meta.id {
                        continue;
                    }
                    let relation = match edge.kind {
                        EdgeKind::DerivedFrom => ResourceRelationKind::DerivedFrom,
                        EdgeKind::References => ResourceRelationKind::SymbolReference,
                        _ => ResourceRelationKind::ResourceLink,
                    };
                    out.push(ResourceRelationCandidate::Node {
                        node_id: edge.to.to_string(),
                        direction: ResourceRelationDirection::Outgoing,
                        relation,
                        edge_kind: edge_kind_label(&edge.kind).to_string(),
                        via_resource: None,
                    });
                }
                for ref_id in meta
                    .body_refs
                    .iter()
                    .map(|s| s.as_str().to_owned())
                    .chain(extract_contract_refs(&meta.contract, meta.is_span_indexed()))
                {
                    if out.len() >= max_candidates {
                        break;
                    }
                    if ref_id == meta.id {
                        continue;
                    }
                    out.push(ResourceRelationCandidate::Node {
                        node_id: ref_id,
                        direction: ResourceRelationDirection::Outgoing,
                        relation: ResourceRelationKind::SymbolReference,
                        edge_kind: "references".to_string(),
                        via_resource: None,
                    });
                }
            }
        }

        if view.include_incoming && out.len() < max_candidates {
            let remaining = max_candidates - out.len();
            for caller_id in graph.incoming_referrers(&meta.id).into_iter().take(remaining) {
                if caller_id == meta.id {
                    continue;
                }
                out.push(ResourceRelationCandidate::Node {
                    node_id: caller_id,
                    direction: ResourceRelationDirection::Incoming,
                    relation: ResourceRelationKind::Consumer,
                    edge_kind: "references".to_string(),
                    via_resource: None,
                });
            }
        }

        out
    }
}

impl ResourceRelationshipProvider for FallbackAssetRelationshipProvider {
    fn provider_id(&self, _focal: &SemanticNodeMeta) -> String {
        "fallback".to_string()
    }

    fn collect_candidates(
        &self,
        graph: &SemanticGraph,
        view: &AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ResourceRelationCandidate> {
        Self::collect_indexed_candidates(graph, view, max_candidates)
    }
}

/// Reason why bounded asset context traversal truncated results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AssetContextTruncationReason {
    MaxDepth,
    MaxReferences,
    MaxBytes,
    MaxMetadataBlocks,
}

impl AssetContextTruncationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxDepth => "maxDepth",
            Self::MaxReferences => "maxReferences",
            Self::MaxBytes => "maxBytes",
            Self::MaxMetadataBlocks => "maxMetadataBlocks",
        }
    }
}

/// Visible, caller-safe related resource or symbol returned by [`build_asset_context`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetContextEntry {
    pub node_id: NodeId,
    pub symbol: String,
    pub module: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub kind: NodeKind,
    pub language: String,
    pub signature: String,
    pub direction: ResourceRelationDirection,
    pub relation: ResourceRelationKind,
    pub edge_kinds: Vec<String>,
    pub depth: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_resource: Option<NodeId>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidentiality_mode: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

/// Internal work counters recorded during [`build_asset_context`] for regression assertions and
/// operator diagnostics. Never exposed to unprivileged callers to avoid side-channel leaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetContextCounters {
    pub depth_reached: usize,
    pub references_returned: usize,
    pub bytes_used: usize,
    pub metadata_blocks_visited: usize,
    pub metadata_lookups: usize,
    pub nodes_visited: usize,
    pub cycles_detected: usize,
    pub graph_telemetry_delta: GraphReadTelemetry,
}

/// Complete bounded asset context output returned by [`build_asset_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetContextResult {
    pub provider: String,
    pub limits: AssetContextLimits,
    pub relationships: Vec<AssetContextEntry>,
    pub truncated: bool,
    pub truncation_reason: Option<AssetContextTruncationReason>,
    pub outgoing_truncated: bool,
    pub incoming_truncated: bool,
    pub counters: AssetContextCounters,
}

/// Returns `true` when `meta` is an asset or resource node whose context should be built via
/// [`build_asset_context`] instead of enumerating module siblings.
pub fn is_asset_or_resource_meta(meta: &SemanticNodeMeta) -> bool {
    meta.kind == NodeKind::Asset
        || meta.module.as_str() == "__assets__"
        || meta.kind.is_resource_semantic()
        || meta.kind == NodeKind::ResourceSchema
}

/// Returns `true` when `path` has a recognized image file extension.
pub fn is_image_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif", ".ico", ".bmp", ".tif", ".tiff",
        ".heic", ".heif", ".exr", ".tga",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

const fn edge_kind_label(kind: &EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Calls => "calls",
        EdgeKind::UsesType => "uses_type",
        EdgeKind::Reads => "reads",
        EdgeKind::Implements => "implements",
        EdgeKind::UsesResource => "uses_resource",
        EdgeKind::OrderedAfter => "ordered_after",
        EdgeKind::EffectNet => "effect_net",
        EdgeKind::EffectDb => "effect_db",
        EdgeKind::EffectFs => "effect_fs",
        EdgeKind::EffectEnv => "effect_env",
        EdgeKind::References => "references",
        EdgeKind::DerivedFrom => "derived_from",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum MetaBlockKey {
    Backing(usize),
    Synthetic(NodeId),
}

enum MetaLoadOutcome {
    Found(Arc<SemanticNodeMeta>),
    Missing,
    BudgetExhausted,
}

struct MetaBudgetTracker<'a> {
    graph: &'a SemanticGraph,
    max_blocks: usize,
    max_lookups: usize,
    visited_blocks: BTreeSet<MetaBlockKey>,
    lookups: usize,
    cache: HashMap<NodeId, Arc<SemanticNodeMeta>>,
}

impl<'a> MetaBudgetTracker<'a> {
    fn new(graph: &'a SemanticGraph, limits: AssetContextLimits) -> Self {
        Self {
            graph,
            max_blocks: limits.max_metadata_blocks,
            max_lookups: limits.max_metadata_lookups(),
            visited_blocks: BTreeSet::new(),
            lookups: 0,
            cache: HashMap::new(),
        }
    }

    fn load(&mut self, node_id: &str) -> Result<MetaLoadOutcome, String> {
        if let Some(hit) = self.cache.get(node_id) {
            return Ok(MetaLoadOutcome::Found(Arc::clone(hit)));
        }
        let block_key = self.graph.meta_block_id(node_id).map_or_else(
            || MetaBlockKey::Synthetic(node_id.to_owned()),
            MetaBlockKey::Backing,
        );
        if !self.visited_blocks.contains(&block_key) && self.visited_blocks.len() >= self.max_blocks
        {
            return Ok(MetaLoadOutcome::BudgetExhausted);
        }
        if self.lookups >= self.max_lookups {
            return Ok(MetaLoadOutcome::BudgetExhausted);
        }
        self.visited_blocks.insert(block_key);
        self.lookups = self.lookups.saturating_add(1);
        match self.graph.try_get_node_meta(node_id)? {
            Some(meta) => {
                self.cache.insert(node_id.to_owned(), Arc::clone(&meta));
                Ok(MetaLoadOutcome::Found(meta))
            }
            None => Ok(MetaLoadOutcome::Missing),
        }
    }
}

struct PendingEntry {
    entry: AssetContextEntry,
    edge_kind_set: BTreeSet<String>,
}

fn estimate_entry_bytes(entry: &AssetContextEntry) -> usize {
    let base = 160usize;
    let file_len = entry.file.as_ref().map_or(0, String::len);
    let via_len = entry.via_resource.as_ref().map_or(0, String::len);
    let conf_len = entry.confidentiality_mode.as_ref().map_or(0, String::len);
    let edges_len: usize = entry.edge_kinds.iter().map(|s| s.len() + 3).sum();
    base.saturating_add(entry.node_id.len())
        .saturating_add(entry.symbol.len())
        .saturating_add(entry.module.len())
        .saturating_add(entry.name.len())
        .saturating_add(file_len)
        .saturating_add(entry.language.len())
        .saturating_add(entry.signature.len())
        .saturating_add(via_len)
        .saturating_add(conf_len)
        .saturating_add(edges_len)
}

fn build_entry(
    target: &SemanticNodeMeta,
    access: AssetAccessLevel,
    direction: ResourceRelationDirection,
    relation: ResourceRelationKind,
    edge_kinds: &BTreeSet<String>,
    depth: usize,
    via_resource: Option<NodeId>,
) -> AssetContextEntry {
    let redacted = access.is_redacted();
    let confidentiality_mode = (access == AssetAccessLevel::ContractStub)
        .then(|| target.confidentiality_mode().as_str().to_string());
    AssetContextEntry {
        node_id: target.id.clone(),
        symbol: format!("{}::{}", target.module, target.name),
        module: target.module.to_string(),
        name: target.name.clone(),
        file: target.effective_file_path(),
        kind: target.kind.clone(),
        language: target.language.to_string(),
        signature: target.contract.signature.clone(),
        direction,
        relation,
        edge_kinds: edge_kinds.iter().cloned().collect(),
        depth,
        via_resource,
        redacted,
        confidentiality_mode,
    }
}

fn verify_and_refine_incoming(
    source_meta: &SemanticNodeMeta,
    referrer_meta: &SemanticNodeMeta,
    referrer_access: AssetAccessLevel,
    default_relation: ResourceRelationKind,
    default_edge_kind: &str,
) -> Option<(ResourceRelationKind, BTreeSet<String>)> {
    let mut kinds = BTreeSet::new();
    let mut saw_derived_from = false;
    let mut saw_implements = false;
    let mut saw_uses_resource = false;

    if referrer_access == AssetAccessLevel::ContractStub {
        if extract_contract_refs(&referrer_meta.contract, referrer_meta.is_span_indexed())
            .iter()
            .any(|id| id == &source_meta.id)
        {
            kinds.insert("uses_type".to_string());
        } else {
            for edge in &referrer_meta.edges {
                if edge.to == source_meta.id && edge.kind == EdgeKind::UsesType {
                    kinds.insert(edge_kind_label(&edge.kind).to_string());
                }
            }
        }
    } else {
        for edge in &referrer_meta.edges {
            if edge.to == source_meta.id && edge.kind != EdgeKind::OrderedAfter {
                if edge.kind == EdgeKind::DerivedFrom {
                    saw_derived_from = true;
                } else if edge.kind == EdgeKind::Implements {
                    saw_implements = true;
                } else if edge.kind == EdgeKind::UsesResource {
                    saw_uses_resource = true;
                }
                kinds.insert(edge_kind_label(&edge.kind).to_string());
            }
        }
        if kinds.is_empty()
            && (referrer_meta.body_refs.iter().any(|id| id == &source_meta.id)
                || extract_contract_refs(
                    &referrer_meta.contract,
                    referrer_meta.is_span_indexed(),
                )
                .iter()
                .any(|id| id == &source_meta.id))
        {
            kinds.insert("references".to_string());
        }
    }

    if kinds.is_empty() {
        return None;
    }

    let source_path = source_meta
        .effective_file_path()
        .unwrap_or_else(|| source_meta.name.clone());
    let referrer_path = referrer_meta
        .effective_file_path()
        .unwrap_or_else(|| referrer_meta.name.clone());
    let referrer_is_md = referrer_path.to_ascii_lowercase().ends_with(".md")
        || referrer_path.to_ascii_lowercase().ends_with(".mdx")
        || referrer_meta.language.as_str() == "resource:markdown";

    let refined = if saw_derived_from {
        ResourceRelationKind::DerivedOutput
    } else if source_meta.kind == NodeKind::ResourceSchema {
        if source_meta.name.starts_with("locale_parity:") {
            ResourceRelationKind::LocaleSibling
        } else if saw_implements {
            ResourceRelationKind::SchemaReference
        } else if saw_uses_resource {
            ResourceRelationKind::SchemaConsumer
        } else {
            default_relation
        }
    } else if saw_uses_resource && is_image_asset_path(&source_path) {
        ResourceRelationKind::ImageReference
    } else if saw_uses_resource && referrer_is_md {
        ResourceRelationKind::MarkdownLink
    } else {
        let _ = default_edge_kind;
        default_relation
    };

    Some((refined, kinds))
}

fn refine_outgoing_relation(
    target_meta: &SemanticNodeMeta,
    candidate_relation: ResourceRelationKind,
    edge_kind: &str,
) -> ResourceRelationKind {
    if candidate_relation != ResourceRelationKind::ResourceLink {
        return candidate_relation;
    }
    if edge_kind == "derived_from" {
        return ResourceRelationKind::DerivedFrom;
    }
    if target_meta.kind == NodeKind::ResourceSchema {
        if target_meta.name.starts_with("locale_parity:") {
            return ResourceRelationKind::LocaleSibling;
        }
        return ResourceRelationKind::SchemaReference;
    }
    if let Some(fp) = target_meta.effective_file_path() {
        if is_image_asset_path(&fp) {
            return ResourceRelationKind::ImageReference;
        }
        if fp.to_ascii_lowercase().ends_with(".schema.json") {
            return ResourceRelationKind::SchemaReference;
        }
    }
    candidate_relation
}

#[derive(Clone)]
struct QueueNode {
    meta: Arc<SemanticNodeMeta>,
    access: AssetAccessLevel,
    direction_from_focal: ResourceRelationDirection,
    via_resource: Option<NodeId>,
}

/// Build bounded, visibility-enforced relationship context for an asset or resource node.
///
/// Guarantees:
/// - Never enumerates `__assets__` module siblings.
/// - Strictly bounds traversal depth, emitted references, serialized bytes, and metadata blocks
///   visited (using a pre-load metadata block guard).
/// - Handles cycles and missing targets deterministically without errors.
/// - Excludes denied targets from results, counts, names, and reference/byte/depth truncation.
pub fn build_asset_context(
    graph: &SemanticGraph,
    focal: &SemanticNodeMeta,
    focal_access: AssetAccessLevel,
    focal_inline_body: Option<&str>,
    visibility: &dyn AssetVisibilityPolicy,
    provider: &dyn ResourceRelationshipProvider,
    raw_limits: AssetContextLimits,
) -> Result<AssetContextResult, String> {
    let limits = raw_limits.clamped();
    let provider_id = provider.provider_id(focal);
    let telemetry_before = graph.read_telemetry();

    if focal_access == AssetAccessLevel::Denied {
        return Ok(AssetContextResult {
            provider: provider_id,
            limits,
            relationships: Vec::new(),
            truncated: false,
            truncation_reason: None,
            outgoing_truncated: false,
            incoming_truncated: false,
            counters: AssetContextCounters {
                graph_telemetry_delta: graph.read_telemetry().delta_since(&telemetry_before),
                ..AssetContextCounters::default()
            },
        });
    }

    let mut tracker = MetaBudgetTracker::new(graph, limits);
    let mut seen_ids: BTreeSet<NodeId> = BTreeSet::new();
    seen_ids.insert(focal.id.clone());

    let mut entries: BTreeMap<NodeId, PendingEntry> = BTreeMap::new();
    let mut bytes_used = 0usize;
    let mut depth_reached = 0usize;
    let mut cycles_detected = 0usize;
    let mut nodes_visited = 1usize;

    let mut truncated = false;
    let mut truncation_reason: Option<AssetContextTruncationReason> = None;
    let mut outgoing_truncated = false;
    let mut incoming_truncated = false;

    let record_truncation = |reason: AssetContextTruncationReason,
                             dir: ResourceRelationDirection,
                             truncated: &mut bool,
                             truncation_reason: &mut Option<AssetContextTruncationReason>,
                             outgoing_truncated: &mut bool,
                             incoming_truncated: &mut bool| {
        *truncated = true;
        if truncation_reason.is_none() {
            *truncation_reason = Some(reason);
        }
        match dir {
            ResourceRelationDirection::Outgoing => *outgoing_truncated = true,
            ResourceRelationDirection::Incoming => *incoming_truncated = true,
        }
    };

    let per_node_cap = limits
        .max_references
        .saturating_mul(4)
        .max(limits.max_metadata_blocks.saturating_mul(2))
        .max(64);

    let safe_focal_body = if focal_access == AssetAccessLevel::Full && focal.blob_ref.is_none() {
        focal_inline_body
    } else {
        None
    };

    let mut current_layer: Vec<QueueNode> = vec![QueueNode {
        meta: Arc::new(focal.clone()),
        access: focal_access,
        direction_from_focal: ResourceRelationDirection::Outgoing,
        via_resource: None,
    }];

    for current_depth in 0..=limits.max_depth {
        let mut next_layer: Vec<QueueNode> = Vec::new();
        let mut next_layer_ids: BTreeSet<NodeId> = BTreeSet::new();
        let mut stop_all = false;

        for qnode in &current_layer {
            if stop_all {
                break;
            }
            if !qnode.access.is_visible() {
                continue;
            }
            let is_bridge =
                qnode.meta.kind == NodeKind::ResourceSchema || qnode.meta.kind.is_polyglot_resource();
            let (include_outgoing, include_incoming) = if current_depth == 0 || is_bridge {
                (true, true)
            } else {
                match qnode.direction_from_focal {
                    ResourceRelationDirection::Outgoing => (true, false),
                    ResourceRelationDirection::Incoming => (false, true),
                }
            };

            let view = AssetNodeView {
                meta: qnode.meta.as_ref(),
                access: qnode.access,
                depth: current_depth,
                include_outgoing,
                include_incoming,
                inline_body: if current_depth == 0 {
                    safe_focal_body
                } else {
                    None
                },
            };

            let candidates = provider.collect_candidates(graph, &view, per_node_cap);

            for cand in candidates {
                if stop_all {
                    break;
                }
                let cand_dir = cand.direction();
                let mut effective_dir = if current_depth == 0 {
                    cand_dir
                } else {
                    qnode.direction_from_focal
                };

                let (resolved_ids, raw_relation, raw_edge_kind, cand_via) = match cand {
                    ResourceRelationCandidate::Node {
                        node_id,
                        relation,
                        edge_kind,
                        via_resource,
                        ..
                    } => (vec![node_id], relation, edge_kind, via_resource),
                    ResourceRelationCandidate::FilePath {
                        resolved_path,
                        relation,
                        edge_kind,
                        via_resource,
                        ..
                    } => {
                        let ids = graph.get_node_ids_by_file(&resolved_path);
                        let limited: Vec<NodeId> =
                            ids.into_iter().take(MAX_FILE_CANDIDATE_NODES).collect();
                        (limited, relation, edge_kind, via_resource)
                    }
                };

                let effective_via = cand_via.or_else(|| {
                    if is_bridge && current_depth > 0 {
                        Some(qnode.meta.id.clone())
                    } else {
                        qnode.via_resource.clone()
                    }
                });

                if let Some(ref bridge_id) = effective_via {
                    match tracker.load(bridge_id)? {
                        MetaLoadOutcome::Found(bridge_meta) => {
                            if !visibility.classify(&bridge_meta).is_visible() {
                                continue;
                            }
                        }
                        MetaLoadOutcome::Missing => continue,
                        MetaLoadOutcome::BudgetExhausted => {
                            record_truncation(
                                AssetContextTruncationReason::MaxMetadataBlocks,
                                effective_dir,
                                &mut truncated,
                                &mut truncation_reason,
                                &mut outgoing_truncated,
                                &mut incoming_truncated,
                            );
                            stop_all = true;
                            break;
                        }
                    }
                }

                for target_id in resolved_ids {
                    if target_id == qnode.meta.id {
                        continue;
                    }
                    if target_id == focal.id {
                        cycles_detected = cycles_detected.saturating_add(1);
                        continue;
                    }

                    if seen_ids.contains(&target_id) {
                        if let Some(existing) = entries.get_mut(&target_id) {
                            cycles_detected = cycles_detected.saturating_add(1);
                            if existing.entry.depth == current_depth + 1
                                || (current_depth == 0 && existing.entry.depth == 1)
                            {
                                let added_kind = existing.edge_kind_set.insert(raw_edge_kind.clone());
                                if raw_relation.specificity() > existing.entry.relation.specificity()
                                {
                                    existing.entry.relation = raw_relation;
                                }
                                if existing.entry.via_resource.is_none() && effective_via.is_some()
                                {
                                    existing.entry.via_resource.clone_from(&effective_via);
                                }
                                if added_kind {
                                    existing.entry.edge_kinds =
                                        existing.edge_kind_set.iter().cloned().collect();
                                }
                            }
                        }
                        continue;
                    }

                    let target_meta = match tracker.load(&target_id)? {
                        MetaLoadOutcome::Found(m) => m,
                        MetaLoadOutcome::Missing => continue,
                        MetaLoadOutcome::BudgetExhausted => {
                            record_truncation(
                                AssetContextTruncationReason::MaxMetadataBlocks,
                                effective_dir,
                                &mut truncated,
                                &mut truncation_reason,
                                &mut outgoing_truncated,
                                &mut incoming_truncated,
                            );
                            stop_all = true;
                            break;
                        }
                    };

                    let target_access = visibility.classify(&target_meta);
                    if !target_access.is_visible() {
                        continue;
                    }

                    let (final_relation, final_edge_kinds) = if cand_dir
                        == ResourceRelationDirection::Incoming
                    {
                        let Some((rel, kinds)) = verify_and_refine_incoming(
                            qnode.meta.as_ref(),
                            target_meta.as_ref(),
                            target_access,
                            raw_relation,
                            &raw_edge_kind,
                        ) else {
                            continue;
                        };
                        (rel, kinds)
                    } else {
                        let rel = refine_outgoing_relation(
                            target_meta.as_ref(),
                            raw_relation,
                            &raw_edge_kind,
                        );
                        let mut kinds = BTreeSet::new();
                        kinds.insert(raw_edge_kind.clone());
                        (rel, kinds)
                    };

                    if is_bridge && current_depth > 0 {
                        match final_relation {
                            ResourceRelationKind::SchemaConsumer => {
                                effective_dir = ResourceRelationDirection::Incoming;
                            }
                            ResourceRelationKind::SchemaReference => {
                                effective_dir = ResourceRelationDirection::Outgoing;
                            }
                            _ => {}
                        }
                    }

                    if current_depth == limits.max_depth {
                        record_truncation(
                            AssetContextTruncationReason::MaxDepth,
                            effective_dir,
                            &mut truncated,
                            &mut truncation_reason,
                            &mut outgoing_truncated,
                            &mut incoming_truncated,
                        );
                        continue;
                    }

                    let next_depth = current_depth + 1;

                    if entries.len() >= limits.max_references {
                        record_truncation(
                            AssetContextTruncationReason::MaxReferences,
                            effective_dir,
                            &mut truncated,
                            &mut truncation_reason,
                            &mut outgoing_truncated,
                            &mut incoming_truncated,
                        );
                        continue;
                    }

                    let entry = build_entry(
                        target_meta.as_ref(),
                        target_access,
                        effective_dir,
                        final_relation,
                        &final_edge_kinds,
                        next_depth,
                        effective_via.clone(),
                    );
                    let entry_bytes = estimate_entry_bytes(&entry);
                    if bytes_used.saturating_add(entry_bytes) > limits.max_bytes {
                        record_truncation(
                            AssetContextTruncationReason::MaxBytes,
                            effective_dir,
                            &mut truncated,
                            &mut truncation_reason,
                            &mut outgoing_truncated,
                            &mut incoming_truncated,
                        );
                        continue;
                    }

                    bytes_used = bytes_used.saturating_add(entry_bytes);
                    depth_reached = depth_reached.max(next_depth);
                    nodes_visited = nodes_visited.saturating_add(1);
                    seen_ids.insert(target_meta.id.clone());

                    let should_expand = target_access == AssetAccessLevel::Full
                        && next_depth <= limits.max_depth
                        && next_layer_ids.insert(target_meta.id.clone());

                    entries.insert(
                        target_meta.id.clone(),
                        PendingEntry {
                            entry,
                            edge_kind_set: final_edge_kinds,
                        },
                    );

                    if should_expand {
                        next_layer.push(QueueNode {
                            meta: target_meta,
                            access: target_access,
                            direction_from_focal: effective_dir,
                            via_resource: effective_via.clone(),
                        });
                    }
                }
            }
        }

        if stop_all || next_layer.is_empty() {
            break;
        }
        next_layer.sort_by(|a, b| {
            a.meta
                .module
                .cmp(&b.meta.module)
                .then_with(|| a.meta.name.cmp(&b.meta.name))
                .then_with(|| a.meta.id.cmp(&b.meta.id))
        });
        current_layer = next_layer;
    }

    let mut relationships: Vec<AssetContextEntry> =
        entries.into_values().map(|p| p.entry).collect();
    relationships.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| a.direction.cmp(&b.direction))
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let total_bytes: usize = relationships.iter().map(estimate_entry_bytes).sum();
    let counters = AssetContextCounters {
        depth_reached,
        references_returned: relationships.len(),
        bytes_used: total_bytes.max(bytes_used),
        metadata_blocks_visited: tracker.visited_blocks.len(),
        metadata_lookups: tracker.lookups,
        nodes_visited,
        cycles_detected,
        graph_telemetry_delta: graph.read_telemetry().delta_since(&telemetry_before),
    };

    Ok(AssetContextResult {
        provider: provider_id,
        limits,
        relationships,
        truncated,
        truncation_reason,
        outgoing_truncated,
        incoming_truncated,
        counters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::{ConfidentialityEnvelope, ConfidentialityMode};
    use crate::types::{BlobRef, Contract, Edge, SemanticNode};
    use crate::SharedExternalImports;

    fn make_asset(id: &str, path: &str, edges: Vec<Edge>) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: "__assets__".into(),
            kind: NodeKind::Asset,
            name: path.to_string(),
            language: "asset".into(),
            file_path: Some(path.into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: "asset".into(),
                behavior_tags: vec!["opaque_asset".into()],
                signature_spans: vec![],
            },
            body: String::new(),
            edges,
            external_imports: SharedExternalImports::empty(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn make_opaque_binary_asset(id: &str, path: &str) -> SemanticNode {
        let mut node = make_asset(id, path, vec![]);
        node.blob_ref = Some(Box::new(BlobRef {
            sha512: "a".repeat(128),
            byte_len: 4096,
            media_type: "application/octet-stream".into(),
            tree_root: "a".repeat(128),
            codec_id: "raw".into(),
            chunk_manifest: None,
        }));
        node
    }

    struct DenyIdsPolicy(BTreeSet<String>);

    impl AssetVisibilityPolicy for DenyIdsPolicy {
        fn classify(&self, meta: &SemanticNodeMeta) -> AssetAccessLevel {
            if self.0.contains(&meta.id) {
                AssetAccessLevel::Denied
            } else {
                AllowAllAssetVisibility.classify(meta)
            }
        }
    }

    #[test]
    fn bounded_work_stays_constant_as_unrelated_assets_grow() {
        let mut counts = Vec::new();
        for unrelated in [10usize, 200, 1500] {
            let mut nodes = Vec::with_capacity(unrelated + 3);
            nodes.push(make_asset(
                "asset_focal",
                "docs/guide.md",
                vec![Edge {
                    to: "asset_target".into(),
                    kind: EdgeKind::UsesResource,
                }],
            ));
            nodes.push(make_asset("asset_target", "docs/install.md", vec![]));
            nodes.push(make_asset(
                "asset_caller",
                "docs/index.md",
                vec![Edge {
                    to: "asset_focal".into(),
                    kind: EdgeKind::UsesResource,
                }],
            ));
            for i in 0..unrelated {
                nodes.push(make_asset(
                    &format!("asset_unrelated_{i:04}"),
                    &format!("unrelated/file_{i:04}.txt"),
                    vec![],
                ));
            }
            let graph = SemanticGraph::new(nodes);
            let focal = graph.get_node_meta("asset_focal").unwrap();
            let res = build_asset_context(
                &graph,
                &focal,
                AssetAccessLevel::Full,
                None,
                &AllowAllAssetVisibility,
                &FallbackAssetRelationshipProvider,
                AssetContextLimits::default(),
            )
            .unwrap();
            assert_eq!(res.relationships.len(), 2);
            assert!(!res.truncated);
            counts.push((
                res.counters.metadata_blocks_visited,
                res.counters.metadata_lookups,
                res.counters.nodes_visited,
            ));
        }
        assert_eq!(counts[0], counts[1]);
        assert_eq!(counts[1], counts[2]);
    }

    #[test]
    fn handles_cycles_and_missing_targets_deterministically() {
        let a = make_asset(
            "asset_a",
            "docs/a.md",
            vec![
                Edge {
                    to: "asset_b".into(),
                    kind: EdgeKind::UsesResource,
                },
                Edge {
                    to: "asset_missing".into(),
                    kind: EdgeKind::UsesResource,
                },
            ],
        );
        let b = make_asset(
            "asset_b",
            "docs/b.md",
            vec![Edge {
                to: "asset_a".into(),
                kind: EdgeKind::UsesResource,
            }],
        );
        let graph = SemanticGraph::new(vec![a, b]);
        let focal = graph.get_node_meta("asset_a").unwrap();
        let res = build_asset_context(
            &graph,
            &focal,
            AssetAccessLevel::Full,
            None,
            &AllowAllAssetVisibility,
            &FallbackAssetRelationshipProvider,
            AssetContextLimits::default(),
        )
        .unwrap();
        assert_eq!(res.relationships.len(), 1);
        assert_eq!(res.relationships[0].node_id, "asset_b");
        assert!(!res.truncated);
        assert!(res.counters.cycles_detected >= 1);
    }

    #[test]
    fn denied_targets_do_not_leak_through_names_counts_or_truncation() {
        let mut edges = Vec::new();
        let mut nodes = Vec::new();
        for i in 0..3 {
            let id = format!("asset_pub_{i}");
            edges.push(Edge {
                to: id.as_str().into(),
                kind: EdgeKind::UsesResource,
            });
            nodes.push(make_asset(&id, &format!("docs/pub_{i}.md"), vec![]));
        }
        for i in 0..5 {
            let id = format!("asset_secret_{i}");
            edges.push(Edge {
                to: id.as_str().into(),
                kind: EdgeKind::UsesResource,
            });
            nodes.push(make_asset(&id, &format!("secret/doc_{i}.md"), vec![]));
        }
        nodes.push(make_asset("asset_focal", "docs/focal.md", edges));
        let graph = SemanticGraph::new(nodes);
        let focal = graph.get_node_meta("asset_focal").unwrap();
        let denied: BTreeSet<String> = (0..5).map(|i| format!("asset_secret_{i}")).collect();
        let policy = DenyIdsPolicy(denied);

        let limits = AssetContextLimits {
            max_depth: 2,
            max_references: 3,
            max_bytes: 32 * 1024,
            max_metadata_blocks: 64,
        };
        let res = build_asset_context(
            &graph,
            &focal,
            AssetAccessLevel::Full,
            None,
            &policy,
            &FallbackAssetRelationshipProvider,
            limits,
        )
        .unwrap();

        assert_eq!(res.relationships.len(), 3);
        assert!(
            !res.truncated,
            "5 denied targets must not trigger maxReferences truncation when only 3 visible refs exist"
        );
        assert_eq!(res.truncation_reason, None);
        for entry in &res.relationships {
            assert!(!entry.name.contains("secret"));
            assert!(!entry.node_id.contains("secret"));
        }
    }

    #[test]
    fn enforces_depth_reference_byte_and_metadata_block_bounds() {
        let n0 = make_asset(
            "a0",
            "docs/0.md",
            vec![Edge {
                to: "a1".into(),
                kind: EdgeKind::UsesResource,
            }],
        );
        let n1 = make_asset(
            "a1",
            "docs/1.md",
            vec![Edge {
                to: "a2".into(),
                kind: EdgeKind::UsesResource,
            }],
        );
        let n2 = make_asset(
            "a2",
            "docs/2.md",
            vec![Edge {
                to: "a3".into(),
                kind: EdgeKind::UsesResource,
            }],
        );
        let n3 = make_asset("a3", "docs/3.md", vec![]);
        let graph = SemanticGraph::new(vec![n0, n1, n2, n3]);
        let focal = graph.get_node_meta("a0").unwrap();

        let d1 = build_asset_context(
            &graph,
            &focal,
            AssetAccessLevel::Full,
            None,
            &AllowAllAssetVisibility,
            &FallbackAssetRelationshipProvider,
            AssetContextLimits {
                max_depth: 1,
                ..AssetContextLimits::default()
            },
        )
        .unwrap();
        assert_eq!(d1.relationships.len(), 1);
        assert!(d1.truncated);
        assert_eq!(d1.truncation_reason, Some(AssetContextTruncationReason::MaxDepth));

        let mb1 = build_asset_context(
            &graph,
            &focal,
            AssetAccessLevel::Full,
            None,
            &AllowAllAssetVisibility,
            &FallbackAssetRelationshipProvider,
            AssetContextLimits {
                max_metadata_blocks: 1,
                ..AssetContextLimits::default()
            },
        )
        .unwrap();
        assert_eq!(mb1.counters.metadata_blocks_visited, 1);
        assert!(mb1.truncated);
        assert_eq!(
            mb1.truncation_reason,
            Some(AssetContextTruncationReason::MaxMetadataBlocks)
        );

        let b_lim = build_asset_context(
            &graph,
            &focal,
            AssetAccessLevel::Full,
            None,
            &AllowAllAssetVisibility,
            &FallbackAssetRelationshipProvider,
            AssetContextLimits {
                max_bytes: 300,
                ..AssetContextLimits::default()
            },
        )
        .unwrap();
        assert!(b_lim.relationships.len() <= 1);
        assert!(b_lim.truncated);
        assert_eq!(
            b_lim.truncation_reason,
            Some(AssetContextTruncationReason::MaxBytes)
        );
    }

    #[test]
    fn opaque_binary_and_confidential_assets_respect_fallback_and_redaction() {
        let mut bin = make_opaque_binary_asset("asset_bin", "assets/model.bin");
        let consumer = make_asset(
            "asset_doc",
            "docs/readme.md",
            vec![Edge {
                to: "asset_bin".into(),
                kind: EdgeKind::UsesResource,
            }],
        );
        bin.confidentiality = Some(Box::new(ConfidentialityEnvelope {
            scope_id: "scope-alpha".into(),
            mode: ConfidentialityMode::BodyOnly,
            envelope: crate::secrets::EncryptedEnvValue {
                version: 1,
                algorithm: crate::secrets::SECRET_ENVELOPE_ALGORITHM.into(),
                workspace_id: "ws-test".into(),
                node_id: "asset_bin".into(),
                patch_id: "p1".into(),
                scope_id: "scope-alpha".into(),
                dek_epoch: 1,
                contract_hash: "c".repeat(96),
                author: "alice".into(),
                nonce_b64: String::new(),
                ciphertext_b64: String::new(),
                envelope_sha512: "b".repeat(128),
                signature: None,
                updated_at_unix: 0,
            },
        }));
        let graph = SemanticGraph::new(vec![bin, consumer]);
        let doc_meta = graph.get_node_meta("asset_doc").unwrap();
        let res = build_asset_context(
            &graph,
            &doc_meta,
            AssetAccessLevel::Full,
            None,
            &AllowAllAssetVisibility,
            &FallbackAssetRelationshipProvider,
            AssetContextLimits::default(),
        )
        .unwrap();
        assert_eq!(res.provider, "fallback");
        assert_eq!(res.relationships.len(), 1);
        assert!(res.relationships[0].redacted);
        assert_eq!(
            res.relationships[0].confidentiality_mode.as_deref(),
            Some("body_only")
        );
    }
}
