//! Tier-1 Prose & Documentation [`ResourceAdapter`] for Markdown (`.md`), MDX (`.mdx`),
//! and plain text (`.txt`) files.
//!
//! Represents documents as a lossless tree of [`NodeKind::Heading`], [`NodeKind::Section`],
//! and [`NodeKind::CodeBlock`] nodes so concurrent edits to disjoint sections commute
//! algebraically while colliding edits to the same section form typed superpositions (`A ⊕ B`).
//! Extracts relative file links, image references, and code-symbol references as typed
//! [`EdgeKind::UsesResource`] and [`EdgeKind::References`] edges, detects broken references
//! fail-closed in `ket_check`, and updates links automatically when referenced files move.

use crate::assets::asset_bytes_with_store;
use crate::chunk_store::ChunkStore;
use crate::registry::PolyglotResourceLinkResult;
use crate::resource::{
    resource_language_for_adapter, short_hash, ProjectedResource, ResourceAdapter,
    ResourceBindResult, ResourceDiffSummary, ResourceIngestInput, ResourceIngestOutput,
    RESOURCE_ADAPTER_MARKDOWN,
};
use crate::resource_structured::resolve_relative_resource_path;
use crate::storage_codec::StorageCodecRegistry;
use ket_core::{
    hash_key_merkle_with, Contract, Edge, EdgeKind, GraphOp, NodeId, NodeKind, SemanticGraph,
    SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef, WitnessResult,
};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Built-in deterministic witness ID for Markdown/MDX documentation link integrity.
pub const DOC_LINKS_WITNESS_ID: &str = "ket_resource_doc_links";

/// Prose document format handled by [`MarkdownProseResourceAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProseFormat {
    Markdown,
    Mdx,
    PlainText,
}

impl ProseFormat {
    /// Detect prose format from file extension or media type.
    pub fn detect(file_path: &str, media_type: &str) -> Option<Self> {
        let ext = Path::new(file_path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("md") => return Some(Self::Markdown),
            Some("mdx") => return Some(Self::Mdx),
            Some("txt") => return Some(Self::PlainText),
            _ => {}
        }
        let mt = crate::resource::normalize_media_type(media_type);
        match mt.as_str() {
            "text/markdown" => Some(Self::Markdown),
            "text/mdx" => Some(Self::Mdx),
            "text/plain" => Some(Self::PlainText),
            _ => None,
        }
    }

    /// Return the short format label persisted in node directives.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Mdx => "mdx",
            Self::PlainText => "txt",
        }
    }

    /// Return the canonical media type for this format.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Markdown => "text/markdown",
            Self::Mdx => "text/mdx",
            Self::PlainText => "text/plain",
        }
    }

    /// Returns `true` for Markdown / MDX formats that support headings, fences, and links.
    pub const fn is_markdown(self) -> bool {
        matches!(self, Self::Markdown | Self::Mdx)
    }
}

/// Deterministic module name for prose resource nodes belonging to `file_path`.
pub fn markdown_module_name(file_path: &str) -> String {
    format!("__res_markdown__::{file_path}")
}

/// Deterministic `NodeId` for the [`NodeKind::ResourceDocument`] root of a prose file.
pub fn markdown_doc_id(file_path: &str) -> NodeId {
    format!("res_mdoc_{}", short_hash("res-md-doc-v1", file_path))
}

/// Deterministic `NodeId` for a [`NodeKind::Heading`], [`NodeKind::Section`], or
/// [`NodeKind::CodeBlock`] node within `file_path`.
pub fn markdown_block_id(file_path: &str, block_key: &str) -> NodeId {
    format!(
        "res_mblk_{}_{}",
        short_hash("res-md-doc-v1", file_path),
        short_hash("res-md-blk-v1", block_key)
    )
}

/// Kind of outgoing documentation link extracted from Markdown/MDX content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocLinkKind {
    File,
    Image,
}

/// Extracted relative file or image link with exact byte span of its path component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedDocLink {
    pub kind: DocLinkKind,
    pub raw_target: String,
    pub path_only: String,
    pub fragment: Option<String>,
    pub path_start: usize,
    pub path_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParsedBlock {
    kind: NodeKind,
    key: String,
    signature: String,
    body: String,
    order_rank: i64,
}

/// Tier-1 Prose & Documentation adapter supporting `.md`, `.mdx`, and `.txt`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MarkdownProseResourceAdapter;

impl MarkdownProseResourceAdapter {
    fn make_doc_node(file_path: &str, format: ProseFormat, block_count: usize) -> SemanticNode {
        SemanticNode {
            id: markdown_doc_id(file_path),
            module: markdown_module_name(file_path).into(),
            kind: NodeKind::ResourceDocument,
            name: file_path.to_string(),
            language: resource_language_for_adapter(RESOURCE_ADAPTER_MARKDOWN).into(),
            file_path: Some(file_path.into()),
            directive: Some(format.as_str().into()),
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: format!("prose:{}:doc:{block_count}", format.as_str()),
                behavior_tags: vec![format!("prose:{}", format.as_str())],
                signature_spans: Vec::new(),
            },
            body: String::new(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn make_block_node(
        file_path: &str,
        format: ProseFormat,
        block: &ParsedBlock,
    ) -> SemanticNode {
        SemanticNode {
            id: markdown_block_id(file_path, &block.key),
            module: markdown_module_name(file_path).into(),
            kind: block.kind.clone(),
            name: block.key.clone(),
            language: resource_language_for_adapter(RESOURCE_ADAPTER_MARKDOWN).into(),
            file_path: Some(file_path.into()),
            directive: Some(format.as_str().into()),
            order_rank: Some(block.order_rank),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: block.signature.clone(),
                behavior_tags: vec![format!("prose:{}", format.as_str())],
                signature_spans: Vec::new(),
            },
            body: block.body.clone(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn format_from_doc_node(doc: &SemanticNode, file_path: &str) -> Option<ProseFormat> {
        if let Some(dir) = doc.directive.as_deref() {
            match dir {
                "md" => return Some(ProseFormat::Markdown),
                "mdx" => return Some(ProseFormat::Mdx),
                "txt" => return Some(ProseFormat::PlainText),
                _ => {}
            }
        }
        ProseFormat::detect(file_path, "")
    }
}

/// Encode prose v1 records for a resource/ingest or resource/bind response.
pub fn prose_records(path: &str, text: &str) -> Result<serde_json::Value, String> {
    let format = ProseFormat::detect(path, "").ok_or("Unknown prose format")?;
    serde_json::to_value(parse_prose_blocks(format, text)).map_err(|e| e.to_string())
}

fn blocks_for(
    worker: Option<&crate::plugin::resource::Handler>,
    op: &str,
    path: &str,
    format: ProseFormat,
    text: &str,
) -> Result<Vec<ParsedBlock>, String> {
    let Some(worker) = worker else {
        return Ok(parse_prose_blocks(format, text));
    };
    let blocks: Vec<ParsedBlock> = worker.records(op, path, text)?;
    let mut keys = BTreeSet::new();
    let mut remaining = text;
    for (index, block) in blocks.iter().enumerate() {
        if !matches!(
            block.kind,
            NodeKind::Section | NodeKind::Heading | NodeKind::CodeBlock
        ) || block.body.is_empty()
            || block.order_rank != (index + 1) as i64 * 100
            || !crate::plugin::resource::valid_key(&block.key)
            || !keys.insert(&block.key)
            || block.signature.is_empty()
        {
            return Err("Invalid prose record".into());
        }
        remaining = remaining
            .strip_prefix(&block.body)
            .ok_or("Invalid prose partition")?;
    }
    if !remaining.is_empty() {
        return Err("Incomplete prose partition".into());
    }
    Ok(blocks)
}

impl MarkdownProseResourceAdapter {
    pub(crate) fn ingest_with(
        worker: Option<&crate::plugin::resource::Handler>,
        input: &ResourceIngestInput<'_>,
    ) -> Result<ResourceIngestOutput, String> {
        let format = ProseFormat::detect(input.relative_path, input.media_type)
            .ok_or_else(|| format!("Unsupported prose resource '{}'", input.relative_path))?;
        let text = std::str::from_utf8(input.bytes).map_err(|e| {
            format!(
                "Invalid UTF-8 in prose resource '{}': {e}",
                input.relative_path
            )
        })?;
        let blocks = blocks_for(worker, "ingest", input.relative_path, format, text)?;
        let mut nodes = Vec::with_capacity(blocks.len() + 1);
        nodes.push(Self::make_doc_node(input.relative_path, format, blocks.len()));
        for block in &blocks {
            nodes.push(Self::make_block_node(input.relative_path, format, block));
        }
        Ok(ResourceIngestOutput {
            adapter_id: RESOURCE_ADAPTER_MARKDOWN.to_string(),
            nodes,
            edges: Vec::new(),
            contracts: PolyglotResourceLinkResult::default(),
            blob_ref: None,
        })
    }

    pub(crate) fn bind_with(
        worker: Option<&crate::plugin::resource::Handler>,
        graph: &SemanticGraph,
        file_path: &str,
        new_bytes: &[u8],
        _chunk_store: Option<&ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        let format = ProseFormat::detect(file_path, "")
            .ok_or_else(|| format!("Unsupported prose resource '{file_path}'"))?;
        let text = std::str::from_utf8(new_bytes)
            .map_err(|e| format!("Invalid UTF-8 in prose resource '{file_path}': {e}"))?;
        let new_blocks = blocks_for(worker, "bind", file_path, format, text)?;
        let doc_id = crate::resource::document_id(
            graph,
            file_path,
            RESOURCE_ADAPTER_MARKDOWN,
            markdown_doc_id(file_path),
        );

        let mut ops = Vec::new();
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        if graph.get_node(&doc_id).is_none() {
            ops.push(GraphOp::AddNode {
                node: Self::make_doc_node(file_path, format, new_blocks.len()),
            });
            for block in &new_blocks {
                added.push(block.key.clone());
                let mut node = Self::make_block_node(file_path, format, block);
                populate_block_links_and_edges(graph, file_path, format, &mut node);
                ops.push(GraphOp::AddNode { node });
            }
            let summary = format!(
                "added {} resource {} ({} blocks)",
                format.as_str(),
                file_path,
                added.len()
            );
            return Ok(ResourceBindResult {
                ops,
                assumes: Vec::new(),
                diff_summary: ResourceDiffSummary {
                    file_path: file_path.to_string(),
                    adapter_id: RESOURCE_ADAPTER_MARKDOWN.to_string(),
                    added,
                    modified,
                    removed,
                    summary,
                },
            });
        }

        let mut existing_blocks: BTreeMap<String, &SemanticNode> = BTreeMap::new();
        for node in graph.nodes.values() {
            if matches!(
                node.kind,
                NodeKind::Heading | NodeKind::Section | NodeKind::CodeBlock
            ) && node.file_path.as_deref() == Some(file_path)
            {
                existing_blocks.insert(node.name.clone(), node);
            }
        }

        let mut new_by_key: BTreeMap<String, &ParsedBlock> = BTreeMap::new();
        for block in &new_blocks {
            new_by_key.insert(block.key.clone(), block);
        }

        for (key, block) in &new_by_key {
            match existing_blocks.get(key) {
                None => {
                    added.push(key.clone());
                    let mut node = Self::make_block_node(file_path, format, block);
                    populate_block_links_and_edges(graph, file_path, format, &mut node);
                    ops.push(GraphOp::AddNode { node });
                }
                Some(old_node) => {
                    let mut fresh = Self::make_block_node(file_path, format, block);
                    populate_block_links_and_edges(graph, file_path, format, &mut fresh);
                    let body_changed = old_node.body != fresh.body;
                    let contract_changed = old_node.contract != fresh.contract;
                    if body_changed || contract_changed {
                        modified.push(key.clone());
                        if contract_changed {
                            ops.push(GraphOp::ChangeContract {
                                node_id: old_node.id.clone(),
                                new_contract: fresh.contract,
                                new_body: fresh.body,
                                new_edges: fresh.edges,
                                new_symbol_spans: Some(fresh.symbol_spans),
                                new_blob_ref: None,
                            });
                        } else {
                            ops.push(GraphOp::MutateBody {
                                node_id: old_node.id.clone(),
                                new_body: fresh.body,
                                new_edges: fresh.edges,
                                new_symbol_spans: Some(fresh.symbol_spans),
                                new_blob_ref: None,
                            });
                        }
                    }
                    if old_node.order_rank != Some(block.order_rank) && !added.is_empty() {
                        let mut proj = old_node.projection();
                        proj.order_rank = Some(block.order_rank);
                        ops.push(GraphOp::SetProjection {
                            node_id: old_node.id.clone(),
                            projection: proj,
                        });
                    }
                }
            }
        }

        for (old_key, old_node) in &existing_blocks {
            if !new_by_key.contains_key(old_key) {
                removed.push(old_key.clone());
                ops.push(GraphOp::RemoveNode {
                    node_id: old_node.id.clone(),
                });
            }
        }

        let summary = format_prose_diff_summary(file_path, format.as_str(), &added, &modified, &removed);
        Ok(ResourceBindResult {
            ops,
            assumes: Vec::new(),
            diff_summary: ResourceDiffSummary {
                file_path: file_path.to_string(),
                adapter_id: RESOURCE_ADAPTER_MARKDOWN.to_string(),
                added,
                modified,
                removed,
                summary,
            },
        })
    }
}

impl ResourceAdapter for MarkdownProseResourceAdapter {
    fn id(&self) -> &'static str {
        RESOURCE_ADAPTER_MARKDOWN
    }

    fn media_types(&self) -> Vec<&str> {
        vec!["text/markdown", "text/mdx", "text/plain"]
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".md", ".mdx", ".txt"]
    }

    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        Self::ingest_with(None, input)
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        path: &str,
        bytes: &[u8],
        store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        Self::bind_with(None, graph, path, bytes, store, codecs)
    }

    fn project(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        _chunk_store: Option<&ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        let doc_id = crate::resource::document_id(
            graph,
            file_path,
            RESOURCE_ADAPTER_MARKDOWN,
            markdown_doc_id(file_path),
        );
        let Some(doc) = graph.get_node(&doc_id) else {
            return Ok(None);
        };
        let format = Self::format_from_doc_node(doc, file_path)
            .ok_or_else(|| format!("Cannot infer prose format for '{file_path}'"))?;

        let mut blocks: Vec<&SemanticNode> = graph
            .nodes
            .values()
            .filter(|n| {
                matches!(
                    n.kind,
                    NodeKind::Heading | NodeKind::Section | NodeKind::CodeBlock
                ) && n.file_path.as_deref() == Some(file_path)
            })
            .collect();
        blocks.sort_by(|a, b| {
            a.order_rank
                .unwrap_or(i64::MAX)
                .cmp(&b.order_rank.unwrap_or(i64::MAX))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut out = String::new();
        for block in blocks {
            if format.is_markdown() && !matches!(block.kind, NodeKind::CodeBlock) {
                let rewritten = render_markdown_body_with_moved_links(graph, file_path, block);
                out.push_str(&rewritten);
            } else {
                out.push_str(&block.body);
            }
        }

        Ok(Some(ProjectedResource {
            file_path: file_path.to_string(),
            bytes: out.into_bytes(),
            blob_ref: None,
            media_type: format.media_type().to_string(),
        }))
    }

    fn extract_contracts(&self, graph: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        Ok(extract_markdown_link_edges(graph))
    }

    fn diff_summary(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        file_path: &str,
    ) -> Result<ResourceDiffSummary, String> {
        let collect = |g: &SemanticGraph| -> BTreeMap<String, String> {
            let mut m = BTreeMap::new();
            for node in g.nodes.values() {
                if matches!(
                    node.kind,
                    NodeKind::Heading | NodeKind::Section | NodeKind::CodeBlock
                ) && node.file_path.as_deref() == Some(file_path)
                {
                    m.insert(node.name.clone(), node.body.clone());
                }
            }
            m
        };
        let old_map = collect(before);
        let new_map = collect(after);
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();
        for (k, v) in &new_map {
            match old_map.get(k) {
                None => added.push(k.clone()),
                Some(old_v) if old_v != v => modified.push(k.clone()),
                Some(_) => {}
            }
        }
        for k in old_map.keys() {
            if !new_map.contains_key(k) {
                removed.push(k.clone());
            }
        }
        let fmt = ProseFormat::detect(file_path, "").map_or("prose", ProseFormat::as_str);
        let summary = format_prose_diff_summary(file_path, fmt, &added, &modified, &removed);
        Ok(ResourceDiffSummary {
            file_path: file_path.to_string(),
            adapter_id: RESOURCE_ADAPTER_MARKDOWN.to_string(),
            added,
            modified,
            removed,
            summary,
        })
    }

    fn verify(&self, graph: &SemanticGraph) -> Vec<WitnessResult> {
        verify_markdown_references(graph)
    }

    fn context_relationships(
        &self,
        graph: &SemanticGraph,
        view: &ket_core::AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ket_core::ResourceRelationCandidate> {
        const MAX_INLINE_INSPECT_BYTES: usize = 256 * 1024;
        let mut out = Vec::new();
        if max_candidates == 0 {
            return out;
        }
        let meta = view.meta;
        let file_path = meta
            .effective_file_path()
            .unwrap_or_else(|| meta.name.clone());
        let is_md = ProseFormat::detect(&file_path, "").is_some_and(ProseFormat::is_markdown);

        if view.include_outgoing {
            if view.access == ket_core::AssetAccessLevel::ContractStub {
                for ref_id in ket_core::extract_contract_refs(&meta.contract, meta.is_span_indexed())
                {
                    if out.len() >= max_candidates {
                        break;
                    }
                    if ref_id != meta.id {
                        out.push(ket_core::ResourceRelationCandidate::Node {
                            node_id: ref_id,
                            direction: ket_core::ResourceRelationDirection::Outgoing,
                            relation: ket_core::ResourceRelationKind::ResourceLink,
                            edge_kind: "uses_type".to_string(),
                            via_resource: None,
                        });
                    }
                }
            } else if view.access == ket_core::AssetAccessLevel::Full {
                if view.depth == 0 && is_md {
                    if let Some(body) = view
                        .inline_body
                        .filter(|b| b.len() <= MAX_INLINE_INSPECT_BYTES)
                    {
                        for link in extract_markdown_links(body) {
                            if out.len() >= max_candidates {
                                break;
                            }
                            let Some(resolved) =
                                resolve_relative_resource_path(&file_path, &link.path_only)
                            else {
                                continue;
                            };
                            if resolved == file_path {
                                continue;
                            }
                            let relation = match link.kind {
                                DocLinkKind::Image => ket_core::ResourceRelationKind::ImageReference,
                                DocLinkKind::File => {
                                    if ket_core::is_image_asset_path(&resolved) {
                                        ket_core::ResourceRelationKind::ImageReference
                                    } else {
                                        ket_core::ResourceRelationKind::MarkdownLink
                                    }
                                }
                            };
                            out.push(ket_core::ResourceRelationCandidate::FilePath {
                                resolved_path: resolved,
                                direction: ket_core::ResourceRelationDirection::Outgoing,
                                relation,
                                edge_kind: "uses_resource".to_string(),
                                via_resource: None,
                            });
                        }
                    }
                }

                for edge in &meta.edges {
                    if out.len() >= max_candidates {
                        break;
                    }
                    if edge.kind == EdgeKind::OrderedAfter || edge.to == meta.id {
                        continue;
                    }
                    let (relation, edge_kind) = match edge.kind {
                        EdgeKind::UsesResource => {
                            (ket_core::ResourceRelationKind::ResourceLink, "uses_resource")
                        }
                        EdgeKind::References => (
                            ket_core::ResourceRelationKind::SymbolReference,
                            "references",
                        ),
                        EdgeKind::DerivedFrom => {
                            (ket_core::ResourceRelationKind::DerivedFrom, "derived_from")
                        }
                        EdgeKind::Implements => {
                            (ket_core::ResourceRelationKind::ResourceLink, "implements")
                        }
                        _ => (ket_core::ResourceRelationKind::ResourceLink, "references"),
                    };
                    out.push(ket_core::ResourceRelationCandidate::Node {
                        node_id: edge.to.to_string(),
                        direction: ket_core::ResourceRelationDirection::Outgoing,
                        relation,
                        edge_kind: edge_kind.to_string(),
                        via_resource: None,
                    });
                }

                if meta.kind == NodeKind::ResourceDocument && out.len() < max_candidates {
                    for child_id in graph.get_node_ids_by_file(&file_path) {
                        if out.len() >= max_candidates {
                            break;
                        }
                        if child_id != meta.id {
                            out.push(ket_core::ResourceRelationCandidate::Node {
                                node_id: child_id,
                                direction: ket_core::ResourceRelationDirection::Outgoing,
                                relation: ket_core::ResourceRelationKind::ResourceLink,
                                edge_kind: "uses_resource".to_string(),
                                via_resource: None,
                            });
                        }
                    }
                }
            }
        }

        if view.include_incoming && out.len() < max_candidates {
            let remaining = max_candidates - out.len();
            for caller_id in graph.incoming_referrers(&meta.id).into_iter().take(remaining) {
                if caller_id == meta.id {
                    continue;
                }
                out.push(ket_core::ResourceRelationCandidate::Node {
                    node_id: caller_id,
                    direction: ket_core::ResourceRelationDirection::Incoming,
                    relation: ket_core::ResourceRelationKind::Consumer,
                    edge_kind: "references".to_string(),
                    via_resource: None,
                });
            }
        }

        out
    }
}

fn format_prose_diff_summary(
    file_path: &str,
    format: &str,
    added: &[String],
    modified: &[String],
    removed: &[String],
) -> String {
    if added.is_empty() && modified.is_empty() && removed.is_empty() {
        return format!("unchanged {format} resource {file_path}");
    }
    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(format!("+{} sections ({})", added.len(), added.join(", ")));
    }
    if !modified.is_empty() {
        parts.push(format!(
            "~{} sections ({})",
            modified.len(),
            modified.join(", ")
        ));
    }
    if !removed.is_empty() {
        parts.push(format!(
            "-{} sections ({})",
            removed.len(),
            removed.join(", ")
        ));
    }
    format!("{format} {file_path}: {}", parts.join("; "))
}

fn heading_slug(title: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in title.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "untitled".to_string()
    } else {
        out
    }
}

fn parse_atx_heading(line: &str) -> Option<(usize, String)> {
    let trimmed_end = line.trim_end_matches(['\r', '\n']);
    let leading_spaces = trimmed_end.bytes().take_while(|b| *b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &trimmed_end[leading_spaces..];
    let level = rest.bytes().take_while(|b| *b == b'#').count();
    if level == 0 || level > 6 {
        return None;
    }
    let after_hashes = &rest[level..];
    if !after_hashes.is_empty() && !after_hashes.starts_with([' ', '\t']) {
        return None;
    }
    let title = after_hashes
        .trim()
        .trim_end_matches('#')
        .trim()
        .to_string();
    Some((level, title))
}

fn parse_fence_open(line: &str) -> Option<(u8, usize, String)> {
    let trimmed_end = line.trim_end_matches(['\r', '\n']);
    let leading_spaces = trimmed_end.bytes().take_while(|b| *b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &trimmed_end[leading_spaces..];
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = rest.bytes().take_while(|b| *b == first).count();
    if count < 3 {
        return None;
    }
    let info = rest[count..].trim();
    if first == b'`' && info.contains('`') {
        return None;
    }
    let lang = info
        .split_whitespace()
        .next()
        .unwrap_or("text")
        .to_ascii_lowercase();
    Some((first, count, lang))
}

fn is_fence_close(line: &str, fence_char: u8, fence_len: usize) -> bool {
    let trimmed_end = line.trim_end_matches(['\r', '\n']);
    let leading_spaces = trimmed_end.bytes().take_while(|b| *b == b' ').count();
    if leading_spaces > 3 {
        return false;
    }
    let rest = &trimmed_end[leading_spaces..];
    let count = rest.bytes().take_while(|b| *b == fence_char).count();
    count >= fence_len && rest[count..].trim().is_empty()
}

fn parse_prose_blocks(format: ProseFormat, text: &str) -> Vec<ParsedBlock> {
    if text.is_empty() {
        return Vec::new();
    }
    if !format.is_markdown() {
        return parse_plain_text_blocks(text);
    }

    let mut blocks = Vec::new();
    let mut heading_stack: Vec<(usize, String)> = Vec::new();
    let mut used_heading_paths: BTreeMap<String, usize> = BTreeMap::new();
    let mut current_section_path = "__preamble__".to_string();
    let mut section_part_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut code_block_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut prose_buf = String::new();
    let mut next_rank = 100i64;

    let flush_prose = |buf: &mut String,
                       sec_path: &str,
                       part_counts: &mut BTreeMap<String, usize>,
                       out: &mut Vec<ParsedBlock>,
                       rank: &mut i64| {
        if buf.is_empty() {
            return;
        }
        let part_idx = part_counts.entry(sec_path.to_string()).or_insert(0);
        let key = if *part_idx == 0 {
            format!("section:{sec_path}")
        } else {
            format!("section:{sec_path}:part_{}", *part_idx)
        };
        *part_idx += 1;
        out.push(ParsedBlock {
            kind: NodeKind::Section,
            signature: format!("md:section:{key}"),
            key,
            body: std::mem::take(buf),
            order_rank: *rank,
        });
        *rank += 100;
    };

    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        if let Some((fence_char, fence_len, lang)) = parse_fence_open(line) {
            flush_prose(
                &mut prose_buf,
                &current_section_path,
                &mut section_part_counts,
                &mut blocks,
                &mut next_rank,
            );
            let mut code_buf = String::from(line);
            idx += 1;
            while idx < lines.len() {
                let l = lines[idx];
                code_buf.push_str(l);
                idx += 1;
                if is_fence_close(l, fence_char, fence_len) {
                    break;
                }
            }
            let cb_idx = code_block_counts
                .entry(current_section_path.clone())
                .or_insert(0);
            let key = format!("code:{current_section_path}:{}", *cb_idx);
            *cb_idx += 1;
            blocks.push(ParsedBlock {
                kind: NodeKind::CodeBlock,
                signature: format!("md:codeblock:{lang}"),
                key,
                body: code_buf,
                order_rank: next_rank,
            });
            next_rank += 100;
            continue;
        }

        if let Some((level, title)) = parse_atx_heading(line) {
            flush_prose(
                &mut prose_buf,
                &current_section_path,
                &mut section_part_counts,
                &mut blocks,
                &mut next_rank,
            );
            while heading_stack
                .last()
                .is_some_and(|(top_lvl, _)| *top_lvl >= level)
            {
                heading_stack.pop();
            }
            let slug = heading_slug(&title);
            let base_path = if heading_stack.is_empty() {
                slug
            } else {
                let prefix = heading_stack
                    .iter()
                    .map(|(_, s)| s.as_str())
                    .collect::<Vec<_>>()
                    .join("/");
                format!("{prefix}/{slug}")
            };
            let count = used_heading_paths.entry(base_path.clone()).or_insert(0);
            let unique_path = if *count == 0 {
                base_path
            } else {
                format!("{base_path}_{}", *count + 1)
            };
            *count += 1;
            let leaf_seg = unique_path
                .rsplit('/')
                .next()
                .unwrap_or(&unique_path)
                .to_string();
            heading_stack.push((level, leaf_seg));
            current_section_path.clone_from(&unique_path);

            let key = format!("heading:{unique_path}");
            blocks.push(ParsedBlock {
                kind: NodeKind::Heading,
                signature: format!("md:heading:h{level}:{unique_path}"),
                key,
                body: line.to_string(),
                order_rank: next_rank,
            });
            next_rank += 100;
            idx += 1;
            continue;
        }

        prose_buf.push_str(line);
        idx += 1;
    }

    flush_prose(
        &mut prose_buf,
        &current_section_path,
        &mut section_part_counts,
        &mut blocks,
        &mut next_rank,
    );
    blocks
}

fn parse_plain_text_blocks(text: &str) -> Vec<ParsedBlock> {
    let mut blocks = Vec::new();
    let mut buf = String::new();
    let mut saw_content = false;
    let mut para_idx = 0usize;
    let mut next_rank = 100i64;

    for line in text.split_inclusive('\n') {
        let is_blank = line.trim().is_empty();
        if !is_blank && saw_content && (buf.ends_with("\n\n") || buf.ends_with("\r\n\r\n")) {
            let key = format!("section:para_{para_idx}");
            blocks.push(ParsedBlock {
                kind: NodeKind::Section,
                signature: format!("txt:paragraph:{para_idx}"),
                key,
                body: std::mem::take(&mut buf),
                order_rank: next_rank,
            });
            para_idx += 1;
            next_rank += 100;
        }
        buf.push_str(line);
        if !is_blank {
            saw_content = true;
        }
    }
    if !buf.is_empty() {
        let key = format!("section:para_{para_idx}");
        blocks.push(ParsedBlock {
            kind: NodeKind::Section,
            signature: format!("txt:paragraph:{para_idx}"),
            key,
            body: buf,
            order_rank: next_rank,
        });
    }
    blocks
}

/// Extract all relative Markdown links (`[label](./foo.md)`), image references
/// (`![arch](./diagram.png)`), and MDX/HTML `<img src="...">` references from `text`.
pub fn extract_markdown_links(text: &str) -> Vec<ExtractedDocLink> {
    let mut links = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'`' {
            let tick_count = bytes[i..].iter().take_while(|b| **b == b'`').count();
            i += tick_count;
            while i < len {
                if bytes[i] == b'`' {
                    let close_count = bytes[i..].iter().take_while(|b| **b == b'`').count();
                    i += close_count;
                    if close_count == tick_count {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if bytes[i] == b'<' && text[i..].to_ascii_lowercase().starts_with("<img") {
            if let Some(gt_rel) = text[i..].find('>') {
                let tag = &text[i..=i + gt_rel];
                if let Some(link) = extract_html_img_src(tag, i) {
                    links.push(link);
                }
                i += gt_rel + 1;
                continue;
            }
        }

        let is_image = bytes[i] == b'!' && i + 1 < len && bytes[i + 1] == b'[';
        let is_link = bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'\\');
        if is_image || is_link {
            let bracket_start = if is_image { i + 1 } else { i };
            if let Some(close_bracket) = find_matching_bracket(bytes, bracket_start) {
                if close_bracket + 1 < len && bytes[close_bracket + 1] == b'(' {
                    if let Some(close_paren) = find_closing_paren(bytes, close_bracket + 1) {
                        let inner_start = close_bracket + 2;
                        let inner = &text[inner_start..close_paren];
                        if let Some(link) = parse_link_destination(
                            inner,
                            inner_start,
                            if is_image {
                                DocLinkKind::Image
                            } else {
                                DocLinkKind::File
                            },
                        ) {
                            links.push(link);
                        }
                        i = close_paren + 1;
                        continue;
                    }
                }
            }
        }

        i += 1;
    }

    links
}

const fn find_matching_bracket(bytes: &[u8], open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_pos;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            b'\n' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    return None;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

const fn find_closing_paren(bytes: &[u8], open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_pos;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

fn parse_link_destination(
    inner: &str,
    base_offset: usize,
    kind: DocLinkKind,
) -> Option<ExtractedDocLink> {
    let trimmed_start = inner.trim_start();
    let lead_ws = inner.len() - trimmed_start.len();
    if trimmed_start.is_empty() {
        return None;
    }
    let (target_slice, slice_start) = if let Some(after_lt) = trimmed_start.strip_prefix('<') {
        let end = after_lt.find('>')?;
        (&after_lt[..end], base_offset + lead_ws + 1)
    } else {
        let end = trimmed_start
            .find(char::is_whitespace)
            .unwrap_or(trimmed_start.len());
        (&trimmed_start[..end], base_offset + lead_ws)
    };
    if target_slice.is_empty()
        || target_slice.starts_with("http://")
        || target_slice.starts_with("https://")
        || target_slice.starts_with("mailto:")
        || target_slice.starts_with("tel:")
        || target_slice.starts_with("data:")
        || target_slice.starts_with('#')
    {
        return None;
    }
    let (path_only, fragment) = match target_slice.find(['#', '?']) {
        Some(idx) => (&target_slice[..idx], Some(target_slice[idx..].to_string())),
        None => (target_slice, None),
    };
    if path_only.is_empty() {
        return None;
    }
    Some(ExtractedDocLink {
        kind,
        raw_target: target_slice.to_string(),
        path_only: path_only.to_string(),
        fragment,
        path_start: slice_start,
        path_end: slice_start + path_only.len(),
    })
}

fn extract_html_img_src(tag: &str, tag_offset: usize) -> Option<ExtractedDocLink> {
    let lower = tag.to_ascii_lowercase();
    let src_idx = lower.find("src=")?;
    let after_eq = &tag[src_idx + 4..];
    let quote = *after_eq.as_bytes().first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let val_start = tag_offset + src_idx + 5;
    let rest = &after_eq[1..];
    let close = rest.find(quote as char)?;
    let target = &rest[..close];
    if target.is_empty()
        || target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("data:")
    {
        return None;
    }
    let (path_only, fragment) = match target.find(['#', '?']) {
        Some(idx) => (&target[..idx], Some(target[idx..].to_string())),
        None => (target, None),
    };
    if path_only.is_empty() {
        return None;
    }
    Some(ExtractedDocLink {
        kind: DocLinkKind::Image,
        raw_target: target.to_string(),
        path_only: path_only.to_string(),
        fragment,
        path_start: val_start,
        path_end: val_start + path_only.len(),
    })
}

/// Extract inline code-symbol mentions (`` `symbol` ``, `` `mod::symbol` ``, `` `fn()` ``)
/// from Markdown prose.
pub fn extract_markdown_code_symbol_mentions(text: &str) -> Vec<String> {
    let mut mentions = BTreeSet::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'`' {
            let tick_count = bytes[i..].iter().take_while(|b| **b == b'`').count();
            let content_start = i + tick_count;
            let mut j = content_start;
            let mut closed = None;
            while j < len {
                if bytes[j] == b'`' {
                    let close_count = bytes[j..].iter().take_while(|b| **b == b'`').count();
                    if close_count == tick_count {
                        closed = Some((j, j + close_count));
                        break;
                    }
                    j += close_count;
                } else {
                    j += 1;
                }
            }
            if let Some((content_end, next_i)) = closed {
                let raw = text[content_start..content_end].trim();
                if let Some(candidate) = normalize_code_symbol_candidate(raw) {
                    mentions.insert(candidate);
                }
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
    mentions.into_iter().collect()
}

fn normalize_code_symbol_candidate(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_end_matches("()")
        .trim_end_matches(';')
        .trim();
    if trimmed.len() < 3 || trimmed.len() > 128 || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Compute a POSIX relative link path from `from_file` to `to_file` (e.g. `./foo.md`, `../assets/a.png`).
pub fn relative_link_path(from_file: &str, to_file: &str) -> String {
    let from_dir: Vec<&str> = Path::new(from_file)
        .parent()
        .and_then(Path::to_str)
        .map_or_default(|s| s.split('/').filter(|seg| !seg.is_empty()).collect());
    let to_parts: Vec<&str> = to_file.split('/').filter(|seg| !seg.is_empty()).collect();
    if to_parts.is_empty() {
        return format!("./{to_file}");
    }
    let (to_dir, to_name) = (&to_parts[..to_parts.len() - 1], to_parts[to_parts.len() - 1]);
    let mut common = 0usize;
    while common < from_dir.len() && common < to_dir.len() && from_dir[common] == to_dir[common] {
        common += 1;
    }
    let ups = from_dir.len() - common;
    let mut rel = Vec::new();
    if ups == 0 {
        rel.push(".");
    } else {
        rel.resize(ups, "..");
    }
    for seg in &to_dir[common..] {
        rel.push(seg);
    }
    rel.push(to_name);
    rel.join("/")
}

fn collect_qualified_module_hints<'a>(
    mentions: impl IntoIterator<Item = &'a str>,
) -> HashSet<&'a str> {
    let mut modules = HashSet::new();
    for mention in mentions {
        for (pos, _) in mention.match_indices("::") {
            if pos > 0 {
                modules.insert(&mention[..pos]);
            }
        }
        for (pos, _) in mention.match_indices('.') {
            if pos > 0 {
                modules.insert(&mention[..pos]);
            }
        }
    }
    modules
}

struct GraphLookupIndex<'a> {
    file_to_target: HashMap<&'a str, &'a NodeId>,
    qualified_symbols: HashMap<String, &'a NodeId>,
    unique_symbols: HashMap<&'a str, Option<&'a NodeId>>,
}

impl<'a> GraphLookupIndex<'a> {
    fn build_from_meta<I>(iter: I, hint_len: usize, qualified_modules: &HashSet<&str>) -> Self
    where
        I: IntoIterator<Item = (&'a NodeId, Option<&'a str>, &'a NodeKind, &'a str, &'a str)>,
    {
        let merkle_key_hash = |id: &str| -> [u8; 64] {
            hash_key_merkle_with(id, |bytes| Sha512::digest(bytes).into())
        };
        let mut file_to_target: HashMap<&'a str, (u8, &'a NodeId, Option<[u8; 64]>)> =
            HashMap::with_capacity(hint_len / 4);
        let mut qualified_symbols: HashMap<String, (&'a NodeId, Option<[u8; 64]>)> = HashMap::new();
        let mut unique_symbols: HashMap<&'a str, Option<&'a NodeId>> =
            HashMap::with_capacity(hint_len / 2);
        let check_qualified = !qualified_modules.is_empty();

        for (id, file_path, kind, module, name) in iter {
            if let Some(fp) = file_path {
                let prio = match kind {
                    NodeKind::ResourceDocument => 0,
                    NodeKind::Asset => 1,
                    NodeKind::Function | NodeKind::Type | NodeKind::Class | NodeKind::Const => 2,
                    _ => 3,
                };
                match file_to_target.get_mut(fp) {
                    Some((cur_prio, cur_id, cur_hash)) => {
                        if prio < *cur_prio {
                            *cur_prio = prio;
                            *cur_id = id;
                            *cur_hash = None;
                        } else if prio == *cur_prio && *cur_id != id {
                            let existing_hash = *cur_hash.get_or_insert_with(|| merkle_key_hash(cur_id));
                            let new_hash = merkle_key_hash(id);
                            if (new_hash, id.as_str()) < (existing_hash, cur_id.as_str()) {
                                *cur_id = id;
                                *cur_hash = Some(new_hash);
                            }
                        }
                    }
                    None => {
                        file_to_target.insert(fp, (prio, id, None));
                    }
                }
            }

            if matches!(
                kind,
                NodeKind::Function
                    | NodeKind::Type
                    | NodeKind::Const
                    | NodeKind::Class
                    | NodeKind::TauriCommand
                    | NodeKind::HttpRoute
                    | NodeKind::GraphQlType
                    | NodeKind::GraphQlOperation
            ) {
                if check_qualified && qualified_modules.contains(module) {
                    for qual in [format!("{module}::{name}"), format!("{module}.{name}")] {
                        match qualified_symbols.get_mut(&qual) {
                            Some((cur_id, cur_hash)) => {
                                if *cur_id != id {
                                    let existing_hash =
                                        *cur_hash.get_or_insert_with(|| merkle_key_hash(cur_id));
                                    let new_hash = merkle_key_hash(id);
                                    if (new_hash, id.as_str()) > (existing_hash, cur_id.as_str()) {
                                        *cur_id = id;
                                        *cur_hash = Some(new_hash);
                                    }
                                }
                            }
                            None => {
                                qualified_symbols.insert(qual, (id, None));
                            }
                        }
                    }
                }
                match unique_symbols.get(name) {
                    None => {
                        unique_symbols.insert(name, Some(id));
                    }
                    Some(Some(existing)) if *existing != id => {
                        unique_symbols.insert(name, None);
                    }
                    Some(_) => {}
                }
            }
        }

        Self {
            file_to_target: file_to_target
                .into_iter()
                .map(|(k, (_, id, _))| (k, id))
                .collect(),
            qualified_symbols: qualified_symbols
                .into_iter()
                .map(|(k, (id, _))| (k, id))
                .collect(),
            unique_symbols,
        }
    }

    fn build(graph: &'a SemanticGraph, qualified_modules: &HashSet<&str>) -> Self {
        Self::build_from_meta(
            graph.nodes.values().map(|n| {
                (
                    &n.id,
                    n.file_path.as_deref(),
                    &n.kind,
                    n.module.as_str(),
                    n.name.as_str(),
                )
            }),
            graph.nodes.len(),
            qualified_modules,
        )
    }

    fn resolve_file(&self, resolved_path: &str) -> Option<&'a NodeId> {
        self.file_to_target.get(resolved_path).copied()
    }

    fn resolve_symbol(&self, mention: &str) -> Option<&'a NodeId> {
        if let Some(id) = self.qualified_symbols.get(mention) {
            return Some(*id);
        }
        self.unique_symbols
            .get(mention)
            .and_then(|opt| *opt)
    }
}

fn populate_block_links_and_edges(
    graph: &SemanticGraph,
    file_path: &str,
    format: ProseFormat,
    node: &mut SemanticNode,
) {
    if !format.is_markdown() {
        return;
    }
    let mentions = if matches!(node.kind, NodeKind::CodeBlock) {
        Vec::new()
    } else {
        extract_markdown_code_symbol_mentions(&node.body)
    };
    let qualified_modules = collect_qualified_module_hints(mentions.iter().map(String::as_str));
    let idx = GraphLookupIndex::build(graph, &qualified_modules);
    let mut seen_edges = BTreeSet::new();
    let mut spans = Vec::new();

    if matches!(node.kind, NodeKind::CodeBlock) {
        for token in extract_codeblock_identifiers(&node.body) {
            if let Some(sym_id) = idx.resolve_symbol(&token) {
                if sym_id != &node.id && seen_edges.insert((sym_id.clone(), EdgeKind::References)) {
                    node.edges.push(Edge {
                        to: sym_id.as_str().into(),
                        kind: EdgeKind::References,
                    });
                }
            }
        }
    } else {
        for link in extract_markdown_links(&node.body) {
            if let Some(resolved) = resolve_relative_resource_path(file_path, &link.path_only) {
                if let Some(target_id) = idx.resolve_file(&resolved) {
                    if target_id != &node.id
                        && seen_edges.insert((target_id.clone(), EdgeKind::UsesResource))
                    {
                        node.edges.push(Edge {
                            to: target_id.as_str().into(),
                            kind: EdgeKind::UsesResource,
                        });
                    }
                    spans.push(SymbolSpanRef {
                        start: link.path_start,
                        end: link.path_end,
                        target: SymbolRefTarget::Node {
                            node_id: target_id.as_str().into(),
                        },
                        kind: SymbolSpanKind::Reference,
                        binding_mode: SpanBindingMode::Direct,
                    });
                }
            }
        }
        for mention in mentions {
            if let Some(sym_id) = idx.resolve_symbol(&mention) {
                if sym_id != &node.id && seen_edges.insert((sym_id.clone(), EdgeKind::References)) {
                    node.edges.push(Edge {
                        to: sym_id.as_str().into(),
                        kind: EdgeKind::References,
                    });
                }
            }
        }
    }

    spans.sort_by_key(|s| (s.start, s.end));
    node.symbol_spans = spans;
}

fn extract_codeblock_identifiers(code: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &code[start..i];
            if tok.len() >= 3 {
                out.insert(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// Bind `UsesResource` and `References` edges (plus exact link `SymbolSpanRef`s) directly on
/// Markdown/MDX nodes inside `graph` so moving or deleting a referenced file/image is tracked
/// through graph edges.
pub fn bind_markdown_links_in_graph(graph: &mut SemanticGraph) -> usize {
    let candidates: Vec<(NodeId, Vec<String>)> = graph
        .nodes
        .values()
        .filter(|n| is_markdown_link_source(n))
        .map(|n| {
            let mentions = if matches!(n.kind, NodeKind::CodeBlock) {
                Vec::new()
            } else {
                extract_markdown_code_symbol_mentions(&n.body)
            };
            (n.id.clone(), mentions)
        })
        .collect();
    if candidates.is_empty() {
        return 0;
    }

    let mut bound_count = 0usize;
    let changed_nodes: Vec<SemanticNode> = {
        let qualified_modules = collect_qualified_module_hints(
            candidates
                .iter()
                .flat_map(|(_, mentions)| mentions.iter().map(String::as_str)),
        );
        let idx = GraphLookupIndex::build(graph, &qualified_modules);
        let mut updates = Vec::new();
        for (nid, mentions) in &candidates {
            let Some(mut node) = graph.get_node(nid).cloned() else {
                continue;
            };
            let Some(fp) = node.file_path.clone() else {
                continue;
            };
            let mut new_edges = Vec::new();
            let mut seen = BTreeSet::new();
            let mut new_spans = Vec::new();

            if matches!(node.kind, NodeKind::CodeBlock) {
                for token in extract_codeblock_identifiers(&node.body) {
                    if let Some(sym_id) = idx.resolve_symbol(&token) {
                        if sym_id != &node.id
                            && seen.insert((sym_id.clone(), EdgeKind::References))
                        {
                            new_edges.push(Edge {
                                to: sym_id.as_str().into(),
                                kind: EdgeKind::References,
                            });
                            bound_count += 1;
                        }
                    }
                }
            } else {
                for link in extract_markdown_links(&node.body) {
                    if let Some(resolved) = resolve_relative_resource_path(&fp, &link.path_only) {
                        if let Some(target_id) = idx.resolve_file(&resolved) {
                            if target_id != &node.id
                                && seen.insert((target_id.clone(), EdgeKind::UsesResource))
                            {
                                new_edges.push(Edge {
                                    to: target_id.as_str().into(),
                                    kind: EdgeKind::UsesResource,
                                });
                                bound_count += 1;
                            }
                            new_spans.push(SymbolSpanRef {
                                start: link.path_start,
                                end: link.path_end,
                                target: SymbolRefTarget::Node {
                                    node_id: target_id.as_str().into(),
                                },
                                kind: SymbolSpanKind::Reference,
                                binding_mode: SpanBindingMode::Direct,
                            });
                        }
                    }
                }
                for mention in mentions {
                    if let Some(sym_id) = idx.resolve_symbol(mention) {
                        if sym_id != &node.id
                            && seen.insert((sym_id.clone(), EdgeKind::References))
                        {
                            new_edges.push(Edge {
                                to: sym_id.as_str().into(),
                                kind: EdgeKind::References,
                            });
                            bound_count += 1;
                        }
                    }
                }
            }

            new_spans.sort_by_key(|s| (s.start, s.end));
            let mut changed = if node.symbol_spans == new_spans {
                false
            } else {
                node.symbol_spans = new_spans;
                true
            };
            for edge in new_edges {
                if !node.edges.iter().any(|e| e.to == edge.to && e.kind == edge.kind) {
                    node.edges.push(edge);
                    changed = true;
                }
            }
            if changed {
                updates.push(node);
            }
        }
        updates
    };
    if !changed_nodes.is_empty() {
        graph.apply_link_batch(changed_nodes, Vec::new(), Vec::new());
    }
    bound_count
}

fn is_markdown_link_source(node: &SemanticNode) -> bool {
    if matches!(
        node.kind,
        NodeKind::Heading | NodeKind::Section | NodeKind::CodeBlock
    ) {
        return node
            .file_path
            .as_deref()
            .and_then(|fp| ProseFormat::detect(fp, ""))
            .is_some_and(ProseFormat::is_markdown);
    }
    if node.kind == NodeKind::Asset && node.blob_ref.is_none() {
        let fp = node.file_path.as_deref().unwrap_or(&node.name);
        return ProseFormat::detect(fp, "").is_some_and(ProseFormat::is_markdown);
    }
    false
}

/// Extract `UsesResource` (file/image links) and `References` (code symbols) edges for all
/// Markdown/MDX nodes in `graph`.
pub fn extract_markdown_link_edges(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let sources: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|n| is_markdown_link_source(n))
        .collect();
    if sources.is_empty() {
        return PolyglotResourceLinkResult::default();
    }

    let extracted: Vec<(&SemanticNode, Vec<ExtractedDocLink>, Vec<String>)> = sources
        .into_iter()
        .map(|node| {
            if matches!(node.kind, NodeKind::CodeBlock) {
                (node, Vec::new(), extract_codeblock_identifiers(&node.body))
            } else {
                (
                    node,
                    extract_markdown_links(&node.body),
                    extract_markdown_code_symbol_mentions(&node.body),
                )
            }
        })
        .collect();

    let qualified_modules = collect_qualified_module_hints(
        extracted
            .iter()
            .filter(|(node, _, _)| !matches!(node.kind, NodeKind::CodeBlock))
            .flat_map(|(_, _, mentions)| mentions.iter().map(String::as_str)),
    );
    let idx = GraphLookupIndex::build(graph, &qualified_modules);
    let mut out = PolyglotResourceLinkResult::default();
    let mut seen: HashSet<(&str, &str, EdgeKind)> = HashSet::new();

    for (node, links, tokens_or_mentions) in &extracted {
        let fp = node.file_path.as_deref().unwrap_or(&node.name);
        if !matches!(node.kind, NodeKind::CodeBlock) {
            for link in links {
                if let Some(resolved) = resolve_relative_resource_path(fp, &link.path_only) {
                    if let Some(target_id) = idx.resolve_file(&resolved) {
                        if target_id != &node.id
                            && seen.insert((
                                node.id.as_str(),
                                target_id.as_str(),
                                EdgeKind::UsesResource,
                            ))
                        {
                            out.added_edges.push((
                                node.id.clone(),
                                Edge {
                                    to: target_id.as_str().into(),
                                    kind: EdgeKind::UsesResource,
                                },
                            ));
                        }
                    }
                }
            }
        }
        for mention in tokens_or_mentions {
            if let Some(sym_id) = idx.resolve_symbol(mention) {
                if sym_id != &node.id
                    && seen.insert((node.id.as_str(), sym_id.as_str(), EdgeKind::References))
                {
                    out.added_edges.push((
                        node.id.clone(),
                        Edge {
                            to: sym_id.as_str().into(),
                            kind: EdgeKind::References,
                        },
                    ));
                }
            }
        }
    }

    out
}

/// Return `true` if a staged node's metadata indicates it may emit Markdown link edges.
pub(crate) fn is_markdown_link_candidate_meta(
    kind: &NodeKind,
    file_path: Option<&str>,
    name: &str,
) -> bool {
    if matches!(
        kind,
        NodeKind::Heading | NodeKind::Section | NodeKind::CodeBlock
    ) {
        return file_path
            .and_then(|fp| ProseFormat::detect(fp, ""))
            .is_some_and(ProseFormat::is_markdown);
    }
    if *kind == NodeKind::Asset {
        let fp = file_path.unwrap_or(name);
        return ProseFormat::detect(fp, "").is_some_and(ProseFormat::is_markdown);
    }
    false
}

/// Streaming equivalent of [`extract_markdown_link_edges`] that builds the symbol/file lookup
/// index purely from compact node metadata without holding all node bodies in memory.
pub(crate) fn extract_markdown_link_edges_from_meta<'a, I>(
    all_meta: I,
    meta_len: usize,
    markdown_nodes: &[SemanticNode],
) -> PolyglotResourceLinkResult
where
    I: IntoIterator<Item = (&'a NodeId, Option<&'a str>, &'a NodeKind, &'a str, &'a str)>,
{
    let sources: Vec<&SemanticNode> = markdown_nodes
        .iter()
        .filter(|n| is_markdown_link_source(n))
        .collect();
    if sources.is_empty() {
        return PolyglotResourceLinkResult::default();
    }

    let extracted: Vec<(&SemanticNode, Vec<ExtractedDocLink>, Vec<String>)> = sources
        .into_iter()
        .map(|node| {
            if matches!(node.kind, NodeKind::CodeBlock) {
                (node, Vec::new(), extract_codeblock_identifiers(&node.body))
            } else {
                (
                    node,
                    extract_markdown_links(&node.body),
                    extract_markdown_code_symbol_mentions(&node.body),
                )
            }
        })
        .collect();

    let qualified_modules = collect_qualified_module_hints(
        extracted
            .iter()
            .filter(|(node, _, _)| !matches!(node.kind, NodeKind::CodeBlock))
            .flat_map(|(_, _, mentions)| mentions.iter().map(String::as_str)),
    );
    let idx = GraphLookupIndex::build_from_meta(all_meta, meta_len, &qualified_modules);
    let mut out = PolyglotResourceLinkResult::default();
    let mut seen: HashSet<(&str, &str, EdgeKind)> = HashSet::new();

    for (node, links, tokens_or_mentions) in &extracted {
        let fp = node.file_path.as_deref().unwrap_or(&node.name);
        if !matches!(node.kind, NodeKind::CodeBlock) {
            for link in links {
                if let Some(resolved) = resolve_relative_resource_path(fp, &link.path_only) {
                    if let Some(target_id) = idx.resolve_file(&resolved) {
                        if target_id != &node.id
                            && seen.insert((
                                node.id.as_str(),
                                target_id.as_str(),
                                EdgeKind::UsesResource,
                            ))
                        {
                            out.added_edges.push((
                                node.id.clone(),
                                Edge {
                                    to: target_id.as_str().into(),
                                    kind: EdgeKind::UsesResource,
                                },
                            ));
                        }
                    }
                }
            }
        }
        for mention in tokens_or_mentions {
            if let Some(sym_id) = idx.resolve_symbol(mention) {
                if sym_id != &node.id
                    && seen.insert((node.id.as_str(), sym_id.as_str(), EdgeKind::References))
                {
                    out.added_edges.push((
                        node.id.clone(),
                        Edge {
                            to: sym_id.as_str().into(),
                            kind: EdgeKind::References,
                        },
                    ));
                }
            }
        }
    }

    out
}

/// Render a Markdown block's body while automatically rewriting any relative link whose
/// target node moved to a new `file_path` (tracked via `symbol_spans` or `UsesResource` edges).
pub fn render_markdown_body_with_moved_links(
    graph: &SemanticGraph,
    md_file_path: &str,
    node: &SemanticNode,
) -> String {
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();

    for span in &node.symbol_spans {
        let Some(target_id) = span.target_node_id() else {
            continue;
        };
        if span.start >= span.end || span.end > node.body.len() {
            continue;
        }
        let Some(target_node) = graph.get_node(target_id) else {
            continue;
        };
        let Some(target_fp) = target_node.file_path.as_deref() else {
            continue;
        };
        let current_slice = &node.body[span.start..span.end];
        let current_resolved = resolve_relative_resource_path(md_file_path, current_slice);
        if current_resolved.as_deref() != Some(target_fp) {
            let new_rel = relative_link_path(md_file_path, target_fp);
            replacements.push((span.start, span.end, new_rel));
            covered_ranges.push((span.start, span.end));
        }
    }

    let live_files: BTreeSet<&str> = graph
        .nodes
        .values()
        .filter_map(|n| n.file_path.as_deref())
        .collect();

    for link in extract_markdown_links(&node.body) {
        if covered_ranges
            .iter()
            .any(|(s, e)| *s == link.path_start && *e == link.path_end)
        {
            continue;
        }
        let Some(resolved) = resolve_relative_resource_path(md_file_path, &link.path_only) else {
            continue;
        };
        if live_files.contains(resolved.as_str()) {
            continue;
        }
        if let Some(new_target_fp) = find_moved_target_via_edges(graph, node, &resolved) {
            let new_rel = relative_link_path(md_file_path, new_target_fp);
            replacements.push((link.path_start, link.path_end, new_rel));
        }
    }

    if replacements.is_empty() {
        return node.body.clone();
    }
    replacements.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut rendered = node.body.clone();
    for (start, end, new_rel) in replacements {
        if start <= end && end <= rendered.len() {
            rendered.replace_range(start..end, &new_rel);
        }
    }
    rendered
}

fn find_moved_target_via_edges<'a>(
    graph: &'a SemanticGraph,
    node: &SemanticNode,
    old_resolved_path: &str,
) -> Option<&'a str> {
    let old_file_name = Path::new(old_resolved_path)
        .file_name()
        .and_then(|s| s.to_str());
    let mut live_edge_targets: Vec<&'a str> = Vec::new();
    for edge in &node.edges {
        if edge.kind != EdgeKind::UsesResource {
            continue;
        }
        if let Some(target) = graph.get_node(&edge.to) {
            if let Some(fp) = target.file_path.as_deref() {
                if fp != old_resolved_path {
                    live_edge_targets.push(fp);
                }
            }
        }
    }
    if let Some(name) = old_file_name {
        if let Some(matched) = live_edge_targets.iter().copied().find(|fp| {
            Path::new(fp)
                .file_name()
                .and_then(|s| s.to_str())
                == Some(name)
        }) {
            return Some(matched);
        }
    }
    if live_edge_targets.len() == 1 {
        return Some(live_edge_targets[0]);
    }
    None
}

/// Generate [`GraphOp::MutateBody`] operations updating relative links in referencing Markdown/MDX
/// nodes whenever a target file/image linked by graph edges moved to a new `file_path`.
pub fn plan_markdown_link_updates(graph: &SemanticGraph) -> Vec<GraphOp> {
    let mut ops = Vec::new();
    for node in graph.nodes.values() {
        if !is_markdown_link_source(node) || matches!(node.kind, NodeKind::CodeBlock) {
            continue;
        }
        let fp = node.file_path.as_deref().unwrap_or(&node.name);
        let updated_body = render_markdown_body_with_moved_links(graph, fp, node);
        if updated_body != node.body {
            let mut refreshed = node.clone();
            refreshed.body = updated_body;
            let fmt = ProseFormat::detect(fp, "").unwrap_or(ProseFormat::Markdown);
            refreshed.edges.clear();
            refreshed.symbol_spans.clear();
            populate_block_links_and_edges(graph, fp, fmt, &mut refreshed);
            ops.push(GraphOp::MutateBody {
                node_id: node.id.clone(),
                new_body: refreshed.body,
                new_edges: refreshed.edges,
                new_symbol_spans: Some(refreshed.symbol_spans),
                new_blob_ref: None,
            });
        }
    }
    ops
}

/// Evaluate deterministic Markdown/MDX documentation reference integrity against `graph`.
///
/// Fails closed when any relative file link or image reference points to a deleted or missing
/// local path, or when a referenced file moved without updating the referencing document.
pub fn verify_markdown_references(graph: &SemanticGraph) -> Vec<WitnessResult> {
    let live_files: BTreeSet<&str> = graph
        .nodes
        .values()
        .filter_map(|n| n.file_path.as_deref())
        .collect();
    let store = graph.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();

    let mut broken = Vec::new();

    for node in graph.nodes.values() {
        if !is_markdown_link_source(node) || matches!(node.kind, NodeKind::CodeBlock) {
            continue;
        }
        let fp = node.file_path.as_deref().unwrap_or(&node.name);

        let body_owned;
        let text: &str = if node.kind == NodeKind::Asset {
            match asset_bytes_with_store(node, store.as_ref(), &codecs) {
                Ok(b) => match String::from_utf8(b) {
                    Ok(s) => {
                        body_owned = s;
                        &body_owned
                    }
                    Err(_) => continue,
                },
                Err(_) => continue,
            }
        } else {
            &node.body
        };

        for link in extract_markdown_links(text) {
            let Some(resolved) = resolve_relative_resource_path(fp, &link.path_only) else {
                continue;
            };
            if !live_files.contains(resolved.as_str()) {
                let kind_label = match link.kind {
                    DocLinkKind::File => "file link",
                    DocLinkKind::Image => "image reference",
                };
                if let Some(moved_fp) = find_moved_target_for_span_or_edge(graph, node, &link, &resolved) {
                    let suggested = relative_link_path(fp, moved_fp);
                    broken.push(format!(
                        "Stale documentation {kind_label} in '{fp}': '{}' (resolved '{resolved}') moved to '{moved_fp}' (update link to '{suggested}')",
                        link.raw_target
                    ));
                } else {
                    broken.push(format!(
                        "Broken documentation {kind_label} in '{fp}': '{}' (resolved '{resolved}') does not exist in graph",
                        link.raw_target
                    ));
                }
            }
        }

        for edge in &node.edges {
            if edge.kind == EdgeKind::UsesResource && graph.get_node(&edge.to).is_none() {
                broken.push(format!(
                    "Dangling documentation resource edge in '{fp}' ({}): target '{}' was deleted",
                    node.id, edge.to
                ));
            }
        }
    }

    if broken.is_empty() {
        Vec::new()
    } else {
        vec![WitnessResult {
            witness_id: DOC_LINKS_WITNESS_ID.to_string(),
            description: "Deterministic Markdown/MDX documentation link and image reference integrity".to_string(),
            passed: false,
            error: Some(broken.join("; ")),
            sandbox: None,
            counterexample: None,
        }]
    }
}

fn find_moved_target_for_span_or_edge<'a>(
    graph: &'a SemanticGraph,
    node: &SemanticNode,
    link: &ExtractedDocLink,
    old_resolved: &str,
) -> Option<&'a str> {
    for span in &node.symbol_spans {
        if span.start == link.path_start && span.end == link.path_end {
            if let Some(target_id) = span.target_node_id() {
                if let Some(target) = graph.get_node(target_id) {
                    if let Some(fp) = target.file_path.as_deref() {
                        if fp != old_resolved {
                            return Some(fp);
                        }
                    }
                }
            }
        }
    }
    find_moved_target_via_edges(graph, node, old_resolved)
}
