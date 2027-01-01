//! Tier-1 Structured Data [`ResourceAdapter`] for JSON, YAML, TOML, and CSV files.
//!
//! Decomposes structured documents into deterministic key-path / table / row-cell
//! [`SemanticNode`]s so concurrent edits to disjoint keys or cells commute algebraically
//! with zero merge conflict while colliding edits to the same key or cell produce typed
//! `SuperpositionNode`s (`A ⊕ B`). Untouched formatting, key order, and YAML/TOML comments
//! are preserved losslessly, very large datasets offload cleanly to pointer-only [`BlobRef`]s,
//! and sibling locale / JSON schema contracts are verified deterministically in `ket_check`.

use crate::assets::{asset_bytes_with_store, try_asset_node, try_asset_node_with_store};
use crate::chunk_store::ChunkStore;
use crate::registry::PolyglotResourceLinkResult;
use crate::resource::{
    resource_language_for_adapter, short_hash, ProjectedResource, ResourceAdapter,
    ResourceBindResult, ResourceDiffSummary, ResourceIngestInput, ResourceIngestOutput,
    RESOURCE_ADAPTER_STRUCTURED,
};
use crate::storage_codec::{infer_media_type, StorageCodecRegistry};
use ket_core::{
    format_contract_summary, hash_contract, Assumption, Contract, Edge, EdgeKind, GraphOp, NodeId,
    NodeKind, SemanticGraph, SemanticNode, WitnessResult,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

/// Default byte size threshold above which structured datasets offload to pointer-only [`BlobRef`].
pub const STRUCTURED_BLOB_OFFLOAD_THRESHOLD: usize = 512 * 1024;

/// Built-in deterministic witness ID for sibling locale (`i18n/*.json`) key parity.
pub const LOCALE_PARITY_WITNESS_ID: &str = "ket_resource_locale_parity";

/// Built-in deterministic witness ID for JSON schema and structured key-type contracts.
pub const SCHEMA_CONTRACT_WITNESS_ID: &str = "ket_resource_schema_contract";

/// Structured data serialization format handled by [`StructuredDataResourceAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredFormat {
    Json,
    Yaml,
    Toml,
    Csv,
}

impl StructuredFormat {
    /// Detect structured format from file extension or media type.
    pub fn detect(file_path: &str, media_type: &str) -> Option<Self> {
        let ext = Path::new(file_path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("json") => return Some(Self::Json),
            Some("yaml" | "yml") => return Some(Self::Yaml),
            Some("toml") => return Some(Self::Toml),
            Some("csv") => return Some(Self::Csv),
            _ => {}
        }
        let mt = crate::resource::normalize_media_type(media_type);
        match mt.as_str() {
            "application/json" => Some(Self::Json),
            "application/yaml" | "text/yaml" | "application/x-yaml" => Some(Self::Yaml),
            "application/toml" | "text/toml" => Some(Self::Toml),
            "text/csv" => Some(Self::Csv),
            _ => None,
        }
    }

    /// Return the short format label persisted in contract signatures.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
            Self::Csv => "csv",
        }
    }

    /// Return the canonical RFC 6838 media type for this format.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Yaml => "application/yaml",
            Self::Toml => "application/toml",
            Self::Csv => "text/csv",
        }
    }
}

/// Deterministic module name for structured resource nodes belonging to `file_path`.
pub fn structured_module_name(file_path: &str) -> String {
    format!("__res_structured__::{file_path}")
}

/// Deterministic `NodeId` for the lossless scaffold [`NodeKind::ResourceDocument`] node.
pub fn structured_doc_id(file_path: &str) -> NodeId {
    format!("res_doc_{}", short_hash("res-structured-doc-v1", file_path))
}

/// Deterministic `NodeId` for a key-path / table / cell [`NodeKind::ResourceEntry`] node.
pub fn structured_entry_id(file_path: &str, key_path: &str) -> NodeId {
    format!(
        "res_entry_{}_{}",
        short_hash("res-structured-doc-v1", file_path),
        short_hash("res-structured-key-v1", key_path)
    )
}

type ValueType = &'static str;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParsedEntry {
    key_path: String,
    value_raw: String,
    #[serde(deserialize_with = "decode_type")]
    value_type: ValueType,
    order: i64,
}

/// Tier-1 structured data resource adapter supporting `.json`, `.yaml`, `.yml`, `.toml`, and `.csv`.
#[derive(Debug, Clone)]
pub struct StructuredDataResourceAdapter {
    pub blob_offload_threshold: usize,
}

impl Default for StructuredDataResourceAdapter {
    fn default() -> Self {
        Self {
            blob_offload_threshold: STRUCTURED_BLOB_OFFLOAD_THRESHOLD,
        }
    }
}

impl StructuredDataResourceAdapter {
    /// Construct an adapter with a custom byte threshold for [`BlobRef`] offload.
    pub const fn with_blob_offload_threshold(blob_offload_threshold: usize) -> Self {
        Self {
            blob_offload_threshold,
        }
    }

    fn build_offloaded_doc_node(
        relative_path: &str,
        bytes: &[u8],
        format: StructuredFormat,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<SemanticNode, String> {
        let asset = if let Some(store) = chunk_store {
            try_asset_node_with_store(relative_path, bytes, store, None, codecs)?
        } else {
            try_asset_node(relative_path, bytes)?
        };
        let blob_ref = if let Some(br) = asset.blob_ref {
            *br
        } else {
            let media_type = format.media_type().to_string();
            if let Some(store) = chunk_store {
                store.ingest_bytes(bytes, &media_type, Some(relative_path), None, codecs)?
            } else {
                let (br, _, _) =
                    codecs.encode_blob(bytes, &media_type, Some(relative_path), None, None)?;
                br
            }
        };
        Ok(SemanticNode {
            id: structured_doc_id(relative_path),
            module: structured_module_name(relative_path).into(),
            kind: NodeKind::ResourceDocument,
            name: relative_path.to_string(),
            language: resource_language_for_adapter(RESOURCE_ADAPTER_STRUCTURED).into(),
            file_path: Some(relative_path.into()),
            directive: Some(format.as_str().into()),
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: format!("structured:{}:offloaded:{}", format.as_str(), bytes.len()),
                behavior_tags: vec![
                    format!("structured:{}", format.as_str()),
                    "blob_offloaded".to_string(),
                ],
                signature_spans: Vec::new(),
            },
            body: String::new(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: Some(Box::new(blob_ref)),
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        })
    }

    fn parse_entries(format: StructuredFormat, text: &str) -> Result<Vec<ParsedEntry>, String> {
        match format {
            StructuredFormat::Json => parse_json_entries(text),
            StructuredFormat::Toml => parse_toml_entries(text),
            StructuredFormat::Yaml => parse_yaml_entries(text),
            StructuredFormat::Csv => parse_csv_entries(text),
        }
    }

    fn make_entry_node(
        file_path: &str,
        format: StructuredFormat,
        entry: &ParsedEntry,
    ) -> SemanticNode {
        SemanticNode {
            id: structured_entry_id(file_path, &entry.key_path),
            module: structured_module_name(file_path).into(),
            kind: NodeKind::ResourceEntry,
            name: entry.key_path.clone(),
            language: resource_language_for_adapter(RESOURCE_ADAPTER_STRUCTURED).into(),
            file_path: Some(file_path.into()),
            directive: Some(format.as_str().into()),
            order_rank: Some(entry.order),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!(
                    "structured:{}:{}:{}",
                    format.as_str(),
                    entry.key_path,
                    entry.value_type
                ),
                behavior_tags: vec![
                    format!("structured:{}", format.as_str()),
                    format!("value_type:{}", entry.value_type),
                ],
                signature_spans: Vec::new(),
            },
            body: entry.value_raw.clone(),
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

    fn make_doc_node(
        file_path: &str,
        format: StructuredFormat,
        text: &str,
        entry_count: usize,
    ) -> SemanticNode {
        SemanticNode {
            id: structured_doc_id(file_path),
            module: structured_module_name(file_path).into(),
            kind: NodeKind::ResourceDocument,
            name: file_path.to_string(),
            language: resource_language_for_adapter(RESOURCE_ADAPTER_STRUCTURED).into(),
            file_path: Some(file_path.into()),
            directive: Some(format.as_str().into()),
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: format!("structured:{}:doc:{}", format.as_str(), entry_count),
                behavior_tags: vec![format!("structured:{}", format.as_str())],
                signature_spans: Vec::new(),
            },
            body: text.to_string(),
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

    fn format_from_doc_node(doc: &SemanticNode, file_path: &str) -> Option<StructuredFormat> {
        if let Some(dir) = doc.directive.as_deref() {
            match dir {
                "json" => return Some(StructuredFormat::Json),
                "yaml" => return Some(StructuredFormat::Yaml),
                "toml" => return Some(StructuredFormat::Toml),
                "csv" => return Some(StructuredFormat::Csv),
                _ => {}
            }
        }
        StructuredFormat::detect(file_path, "")
    }
}

fn decode_type<'de, D: serde::Deserializer<'de>>(de: D) -> Result<&'static str, D::Error> {
    let raw: String = serde::Deserialize::deserialize(de)?;
    let ty = normalize_static_value_type(&raw);
    if ty != raw {
        return Err(serde::de::Error::custom("Invalid value type"));
    }
    Ok(ty)
}

/// Encode structured v1 records for a resource/ingest or resource/bind response.
pub fn structured_records(path: &str, text: &str, bind: bool) -> Result<Value, String> {
    let format = StructuredFormat::detect(path, "").ok_or("Unknown structured format")?;
    let entries = match StructuredDataResourceAdapter::parse_entries(format, text) {
        Err(_) if !bind => vec![],
        other => other?,
    };
    serde_json::to_value(entries).map_err(|e| e.to_string())
}

fn remote_entries(
    worker: &crate::plugin::resource::Handler,
    op: &str,
    path: &str,
    text: &str,
) -> Result<Vec<ParsedEntry>, String> {
    let entries: Vec<ParsedEntry> = worker.records(op, path, text)?;
    let mut keys = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.order != (index + 1) as i64
            || !crate::plugin::resource::valid_key(&entry.key_path)
            || !keys.insert(&entry.key_path)
        {
            return Err("Invalid structured record".into());
        }
    }
    if !entries.is_empty() {
        let format = StructuredFormat::detect(path, "").ok_or("Unknown structured format")?;
        let values = entries
            .iter()
            .map(|e| (e.key_path.clone(), e.value_raw.clone()))
            .collect();
        if project_text(format, text, &values)? != text {
            return Err("Structured records changed the input".into());
        }
    }
    Ok(entries)
}

fn project_text(
    format: StructuredFormat,
    text: &str,
    entries: &BTreeMap<String, String>,
) -> Result<String, String> {
    match format {
        StructuredFormat::Json => project_json_lossless(text, entries),
        StructuredFormat::Toml => project_toml_lossless(text, entries),
        StructuredFormat::Yaml => project_yaml_lossless(text, entries),
        StructuredFormat::Csv => project_csv_lossless(text, entries),
    }
}

impl StructuredDataResourceAdapter {
    pub(crate) fn ingest_with(
        &self,
        worker: Option<&crate::plugin::resource::Handler>,
        input: &ResourceIngestInput<'_>,
    ) -> Result<ResourceIngestOutput, String> {
        let format = StructuredFormat::detect(input.relative_path, input.media_type)
            .ok_or_else(|| format!("Unsupported structured resource '{}'", input.relative_path))?;

        if input.bytes.len() >= self.blob_offload_threshold
            || input.bytes.contains(&0)
            || std::str::from_utf8(input.bytes).is_err()
        {
            let doc = Self::build_offloaded_doc_node(
                input.relative_path,
                input.bytes,
                format,
                input.chunk_store,
                input.codec_registry,
            )?;
            let blob_ref = doc.blob_ref.as_deref().cloned();
            return Ok(ResourceIngestOutput {
                adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
                nodes: vec![doc],
                edges: Vec::new(),
                contracts: PolyglotResourceLinkResult::default(),
                blob_ref,
            });
        }

        let text = std::str::from_utf8(input.bytes).map_err(|e| e.to_string())?;
        let entries = if let Some(worker) = worker {
            remote_entries(worker, "ingest", input.relative_path, text)?
        } else {
            Self::parse_entries(format, text).unwrap_or_default()
        };
        let doc = Self::make_doc_node(input.relative_path, format, text, entries.len());
        let mut nodes = Vec::with_capacity(entries.len() + 1);
        nodes.push(doc);
        for entry in &entries {
            nodes.push(Self::make_entry_node(input.relative_path, format, entry));
        }
        Ok(ResourceIngestOutput {
            adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
            nodes,
            edges: Vec::new(),
            contracts: PolyglotResourceLinkResult::default(),
            blob_ref: None,
        })
    }

    pub(crate) fn bind_with(
        &self,
        worker: Option<&crate::plugin::resource::Handler>,
        graph: &SemanticGraph,
        file_path: &str,
        new_bytes: &[u8],
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        let media_type = infer_media_type(file_path, new_bytes);
        let format = StructuredFormat::detect(file_path, &media_type)
            .ok_or_else(|| format!("Unsupported structured resource '{file_path}'"))?;
        let doc_id = crate::resource::document_id(
            graph,
            file_path,
            RESOURCE_ADAPTER_STRUCTURED,
            structured_doc_id(file_path),
        );
        let existing_doc = graph.get_node(&doc_id);

        if new_bytes.len() >= self.blob_offload_threshold
            || new_bytes.contains(&0)
            || std::str::from_utf8(new_bytes).is_err()
        {
            let offloaded = Self::build_offloaded_doc_node(
                file_path,
                new_bytes,
                format,
                chunk_store,
                codecs,
            )?;
            let mut ops = Vec::new();
            let mut removed = Vec::new();
            for node in graph.nodes.values() {
                if node.kind == NodeKind::ResourceEntry
                    && node.file_path.as_deref() == Some(file_path)
                {
                    removed.push(node.name.clone());
                    ops.push(GraphOp::RemoveNode {
                        node_id: node.id.clone(),
                    });
                }
            }
            if existing_doc.is_some() {
                ops.push(GraphOp::MutateBody {
                    node_id: doc_id,
                    new_body: String::new(),
                    new_edges: Vec::new(),
                    new_symbol_spans: Some(Vec::new()),
                    new_blob_ref: offloaded.blob_ref.map(|b| *b),
                });
            } else {
                ops.push(GraphOp::AddNode { node: offloaded });
            }
            return Ok(ResourceBindResult {
                ops,
                assumes: Vec::new(),
                diff_summary: ResourceDiffSummary {
                    file_path: file_path.to_string(),
                    adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
                    added: Vec::new(),
                    modified: vec![file_path.to_string()],
                    removed,
                    summary: format!("offloaded large structured resource {file_path} to BlobRef"),
                },
            });
        }

        let new_text = std::str::from_utf8(new_bytes).map_err(|e| e.to_string())?;
        let new_entries = if let Some(worker) = worker {
            remote_entries(worker, "bind", file_path, new_text)?
        } else {
            Self::parse_entries(format, new_text)?
        };

        let mut ops = Vec::new();
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        if existing_doc.is_none() {
            let doc = Self::make_doc_node(file_path, format, new_text, new_entries.len());
            ops.push(GraphOp::AddNode { node: doc });
            for entry in &new_entries {
                added.push(entry.key_path.clone());
                ops.push(GraphOp::AddNode {
                    node: Self::make_entry_node(file_path, format, entry),
                });
            }
            let summary = format!(
                "added structured {} resource {} ({} entries)",
                format.as_str(),
                file_path,
                added.len()
            );
            return Ok(ResourceBindResult {
                ops,
                assumes: Vec::new(),
                diff_summary: ResourceDiffSummary {
                    file_path: file_path.to_string(),
                    adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
                    added,
                    modified,
                    removed,
                    summary,
                },
            });
        }

        let mut existing_entries: BTreeMap<String, &SemanticNode> = BTreeMap::new();
        for node in graph.nodes.values() {
            if node.kind == NodeKind::ResourceEntry && node.file_path.as_deref() == Some(file_path)
            {
                existing_entries.insert(node.name.clone(), node);
            }
        }

        let mut new_by_key: BTreeMap<String, &ParsedEntry> = BTreeMap::new();
        for entry in &new_entries {
            new_by_key.insert(entry.key_path.clone(), entry);
        }

        for (key, entry) in &new_by_key {
            match existing_entries.get(key) {
                None => {
                    added.push(key.clone());
                    ops.push(GraphOp::AddNode {
                        node: Self::make_entry_node(file_path, format, entry),
                    });
                }
                Some(old_node) => {
                    let expected_node = Self::make_entry_node(file_path, format, entry);
                    if old_node.body != expected_node.body
                        || old_node.contract != expected_node.contract
                    {
                        modified.push(key.clone());
                        if old_node.contract == expected_node.contract {
                            ops.push(GraphOp::MutateBody {
                                node_id: old_node.id.clone(),
                                new_body: expected_node.body,
                                new_edges: old_node.edges.clone(),
                                new_symbol_spans: Some(Vec::new()),
                                new_blob_ref: None,
                            });
                        } else {
                            ops.push(GraphOp::ChangeContract {
                                node_id: old_node.id.clone(),
                                new_contract: expected_node.contract,
                                new_body: expected_node.body,
                                new_edges: old_node.edges.clone(),
                                new_symbol_spans: Some(Vec::new()),
                                new_blob_ref: None,
                            });
                        }
                    }
                }
            }
        }

        for (old_key, old_node) in &existing_entries {
            if !new_by_key.contains_key(old_key) {
                removed.push(old_key.clone());
                ops.push(GraphOp::RemoveNode {
                    node_id: old_node.id.clone(),
                });
            }
        }

        let assumes = existing_doc.map_or_default(|d| d.assumptions.clone());

        let summary = format_structured_diff_summary(
            file_path,
            format.as_str(),
            &added,
            &modified,
            &removed,
        );
        Ok(ResourceBindResult {
            ops,
            assumes,
            diff_summary: ResourceDiffSummary {
                file_path: file_path.to_string(),
                adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
                added,
                modified,
                removed,
                summary,
            },
        })
    }
}

impl ResourceAdapter for StructuredDataResourceAdapter {
    fn id(&self) -> &'static str {
        RESOURCE_ADAPTER_STRUCTURED
    }

    fn media_types(&self) -> Vec<&str> {
        vec![
            "application/json",
            "application/yaml",
            "text/yaml",
            "application/x-yaml",
            "application/toml",
            "text/toml",
            "text/csv",
        ]
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".json", ".yaml", ".yml", ".toml", ".csv"]
    }

    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        self.ingest_with(None, input)
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        path: &str,
        bytes: &[u8],
        store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        self.bind_with(None, graph, path, bytes, store, codecs)
    }

    fn project(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        let doc_id = crate::resource::document_id(
            graph,
            file_path,
            RESOURCE_ADAPTER_STRUCTURED,
            structured_doc_id(file_path),
        );
        let Some(doc) = graph.get_node(&doc_id) else {
            return Ok(None);
        };
        let format = Self::format_from_doc_node(doc, file_path)
            .ok_or_else(|| format!("Cannot infer structured format for '{file_path}'"))?;

        if let Some(ref blob_ref) = doc.blob_ref {
            let store = chunk_store.ok_or_else(|| {
                format!(
                    "Structured resource '{file_path}' is BlobRef-offloaded ({}); ChunkStore required",
                    blob_ref.sha512
                )
            })?;
            let bytes = store.reconstruct_blob_with_registry(blob_ref, codecs)?;
            return Ok(Some(ProjectedResource {
                file_path: file_path.to_string(),
                bytes,
                blob_ref: Some((**blob_ref).clone()),
                media_type: blob_ref.media_type.clone(),
            }));
        }

        let mut current_entries: BTreeMap<String, String> = BTreeMap::new();
        for node in graph.nodes.values() {
            if node.kind == NodeKind::ResourceEntry && node.file_path.as_deref() == Some(file_path)
            {
                current_entries.insert(node.name.clone(), node.body.clone());
            }
        }

        let projected_text = if current_entries.is_empty() && doc.contract.signature.ends_with(":0")
        {
            doc.body.clone()
        } else {
            project_text(format, &doc.body, &current_entries)?
        };

        Ok(Some(ProjectedResource {
            file_path: file_path.to_string(),
            bytes: projected_text.into_bytes(),
            blob_ref: None,
            media_type: format.media_type().to_string(),
        }))
    }

    fn extract_contracts(&self, graph: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        let mut out = PolyglotResourceLinkResult::default();
        let docs = collect_contract_structured_documents(graph);
        extract_locale_parity_contracts(&docs, &mut out);
        extract_json_schema_contracts(&docs, &mut out);
        Ok(out)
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
                if node.kind == NodeKind::ResourceEntry
                    && node.file_path.as_deref() == Some(file_path)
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
        let fmt_label = StructuredFormat::detect(file_path, "")
            .map_or("structured", StructuredFormat::as_str);
        let summary = format_structured_diff_summary(file_path, fmt_label, &added, &modified, &removed);
        Ok(ResourceDiffSummary {
            file_path: file_path.to_string(),
            adapter_id: RESOURCE_ADAPTER_STRUCTURED.to_string(),
            added,
            modified,
            removed,
            summary,
        })
    }

    fn verify(&self, graph: &SemanticGraph) -> Vec<WitnessResult> {
        verify_structured_contracts(graph)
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
        let is_schema_file = file_path.to_ascii_lowercase().ends_with(".schema.json");
        let is_json = StructuredFormat::detect(&file_path, "") == Some(StructuredFormat::Json);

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
                if view.depth == 0 && is_json && !is_schema_file && out.len() < max_candidates {
                    let mut emitted_schema_ref = false;
                    if let Some(body) = view
                        .inline_body
                        .filter(|b| b.len() <= MAX_INLINE_INSPECT_BYTES)
                    {
                        if body.contains("$schema") || body.contains("\\u0024schema") {
                            if let Ok(probe) = serde_json::from_str::<SchemaRefProbe>(body) {
                                if let Some(schema_ref) = probe.schema.as_deref() {
                                    if let Some(resolved) =
                                        resolve_relative_resource_path(&file_path, schema_ref)
                                    {
                                        if resolved != file_path {
                                            out.push(ket_core::ResourceRelationCandidate::FilePath {
                                                resolved_path: resolved,
                                                direction:
                                                    ket_core::ResourceRelationDirection::Outgoing,
                                                relation:
                                                    ket_core::ResourceRelationKind::SchemaReference,
                                                edge_kind: "uses_resource".to_string(),
                                                via_resource: None,
                                            });
                                            emitted_schema_ref = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !emitted_schema_ref && out.len() < max_candidates {
                        if let Some(stem) = file_path.strip_suffix(".json") {
                            out.push(ket_core::ResourceRelationCandidate::FilePath {
                                resolved_path: format!("{stem}.schema.json"),
                                direction: ket_core::ResourceRelationDirection::Outgoing,
                                relation: ket_core::ResourceRelationKind::SchemaReference,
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
                        EdgeKind::Implements => (
                            ket_core::ResourceRelationKind::ResourceLink,
                            "implements",
                        ),
                        EdgeKind::UsesResource => (
                            ket_core::ResourceRelationKind::ResourceLink,
                            "uses_resource",
                        ),
                        EdgeKind::DerivedFrom => {
                            (ket_core::ResourceRelationKind::DerivedFrom, "derived_from")
                        }
                        EdgeKind::References => (
                            ket_core::ResourceRelationKind::SymbolReference,
                            "references",
                        ),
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

                if meta.kind == NodeKind::ResourceEntry && out.len() < max_candidates {
                    let doc_id = structured_doc_id(&file_path);
                    if doc_id != meta.id {
                        out.push(ket_core::ResourceRelationCandidate::Node {
                            node_id: doc_id,
                            direction: ket_core::ResourceRelationDirection::Outgoing,
                            relation: ket_core::ResourceRelationKind::ResourceLink,
                            edge_kind: "uses_resource".to_string(),
                            via_resource: None,
                        });
                    }
                }
            }
        }

        if view.include_incoming && out.len() < max_candidates {
            let remaining = max_candidates - out.len();
            let default_rel = if is_schema_file {
                ket_core::ResourceRelationKind::SchemaConsumer
            } else {
                ket_core::ResourceRelationKind::Consumer
            };
            for caller_id in graph.incoming_referrers(&meta.id).into_iter().take(remaining) {
                if caller_id == meta.id {
                    continue;
                }
                out.push(ket_core::ResourceRelationCandidate::Node {
                    node_id: caller_id,
                    direction: ket_core::ResourceRelationDirection::Incoming,
                    relation: default_rel,
                    edge_kind: "references".to_string(),
                    via_resource: None,
                });
            }
        }

        out
    }
}

fn format_structured_diff_summary(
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
        parts.push(format!("+{} keys ({})", added.len(), added.join(", ")));
    }
    if !modified.is_empty() {
        parts.push(format!(
            "~{} keys ({})",
            modified.len(),
            modified.join(", ")
        ));
    }
    if !removed.is_empty() {
        parts.push(format!(
            "-{} keys ({})",
            removed.len(),
            removed.join(", ")
        ));
    }
    format!("{format} {file_path}: {}", parts.join("; "))
}

#[derive(Debug, Clone)]
enum JsonAstKind {
    Object {
        members: Vec<JsonMember>,
        indent: String,
        child_indent: String,
        multiline: bool,
    },
    Leaf {
        value_type: &'static str,
    },
}

#[derive(Debug, Clone)]
struct JsonMember {
    key: String,
    raw_key: String,
    value: JsonAstNode,
}

#[derive(Debug, Clone)]
struct JsonAstNode {
    raw: String,
    kind: JsonAstKind,
    dirty: bool,
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    const fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn current_line_indent(&self, byte_pos: usize) -> String {
        let prefix = &self.src[..byte_pos];
        let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
        let line = &self.src[line_start..byte_pos];
        line.chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect()
    }

    fn parse_root(mut self) -> Result<JsonAstNode, String> {
        self.skip_ws();
        let node = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!(
                "Trailing content in JSON at byte offset {}",
                self.pos
            ));
        }
        Ok(node)
    }

    fn parse_value(&mut self) -> Result<JsonAstNode, String> {
        self.skip_ws();
        let start = self.pos;
        if self.pos >= self.bytes.len() {
            return Err("Unexpected EOF while parsing JSON value".to_string());
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_object(),
            b'[' => {
                self.skip_array()?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: "array",
                    },
                    dirty: false,
                })
            }
            b'"' => {
                let _ = self.parse_string()?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: "string",
                    },
                    dirty: false,
                })
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: "boolean",
                    },
                    dirty: false,
                })
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: "boolean",
                    },
                    dirty: false,
                })
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf { value_type: "null" },
                    dirty: false,
                })
            }
            b'-' | b'0'..=b'9' => {
                self.skip_number()?;
                Ok(JsonAstNode {
                    raw: self.src[start..self.pos].to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: "number",
                    },
                    dirty: false,
                })
            }
            other => Err(format!(
                "Unexpected JSON byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_object(&mut self) -> Result<JsonAstNode, String> {
        let start = self.pos;
        let obj_indent = self.current_line_indent(start);
        self.pos += 1;
        self.skip_ws();
        let mut members = Vec::new();
        let mut detected_child_indent: Option<String> = None;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            let raw = self.src[start..self.pos].to_string();
            let multiline = raw.contains('\n');
            let child_indent = format!("{obj_indent}  ");
            return Ok(JsonAstNode {
                raw,
                kind: JsonAstKind::Object {
                    members,
                    indent: obj_indent,
                    child_indent,
                    multiline,
                },
                dirty: false,
            });
        }
        loop {
            self.skip_ws();
            let key_start = self.pos;
            if detected_child_indent.is_none() && self.src[start..key_start].contains('\n') {
                detected_child_indent = Some(self.current_line_indent(key_start));
            }
            let key = self.parse_string()?;
            let raw_key = self.src[key_start..self.pos].to_string();
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err(format!("Expected ':' in JSON object at offset {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            members.push(JsonMember {
                key,
                raw_key,
                value,
            });
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("Unterminated JSON object".to_string());
            }
            if self.bytes[self.pos] == b',' {
                self.pos += 1;
            } else if self.bytes[self.pos] == b'}' {
                self.pos += 1;
                break;
            } else {
                return Err(format!(
                    "Expected ',' or '}}' in JSON object at offset {}",
                    self.pos
                ));
            }
        }
        let raw = self.src[start..self.pos].to_string();
        let multiline = raw.contains('\n');
        let child_indent = detected_child_indent.unwrap_or_else(|| format!("{obj_indent}  "));
        Ok(JsonAstNode {
            raw,
            kind: JsonAstKind::Object {
                members,
                indent: obj_indent,
                child_indent,
                multiline,
            },
            dirty: false,
        })
    }

    fn skip_array(&mut self) -> Result<(), String> {
        self.pos += 1;
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let _ = self.parse_value()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("Unterminated JSON array".to_string());
            }
            if self.bytes[self.pos] == b',' {
                self.pos += 1;
            } else if self.bytes[self.pos] == b']' {
                self.pos += 1;
                return Ok(());
            } else {
                return Err(format!(
                    "Expected ',' or ']' in JSON array at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(format!("Expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    self.pos += 2;
                }
                b'"' => {
                    self.pos += 1;
                    let raw = &self.src[start..self.pos];
                    return serde_json::from_str::<String>(raw).map_err(|e| e.to_string());
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("Invalid JSON literal at offset {}", self.pos))
        }
    }

    fn skip_number(&mut self) -> Result<(), String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let mut has_digits = false;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            has_digits = true;
            self.pos += 1;
        }
        if !has_digits {
            return Err(format!("Invalid JSON number at offset {start}"));
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let mut frac = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                frac = true;
                self.pos += 1;
            }
            if !frac {
                return Err(format!("Invalid JSON fractional number at offset {start}"));
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let mut exp = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                exp = true;
                self.pos += 1;
            }
            if !exp {
                return Err(format!("Invalid JSON exponent at offset {start}"));
            }
        }
        Ok(())
    }
}

fn escape_key_segment(seg: &str) -> String {
    seg.replace('~', "~0").replace('.', "~1")
}

fn unescape_key_segment(seg: &str) -> String {
    seg.replace("~1", ".").replace("~0", "~")
}

fn join_key_path(prefix: &str, seg: &str) -> String {
    let escaped = escape_key_segment(seg);
    if prefix.is_empty() {
        escaped
    } else {
        format!("{prefix}.{escaped}")
    }
}

fn split_key_path(path: &str) -> Vec<String> {
    path.split('.').map(unescape_key_segment).collect()
}

fn json_value_type(raw: &str) -> &'static str {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Null) => "null",
        Ok(Value::Bool(_)) => "boolean",
        Ok(Value::Number(_)) => "number",
        Ok(Value::String(_)) => "string",
        Ok(Value::Array(_)) => "array",
        Ok(Value::Object(_)) => "object",
        Err(_) => "unknown",
    }
}

fn collect_json_entries(
    node: &JsonAstNode,
    prefix: &str,
    out: &mut Vec<ParsedEntry>,
    order: &mut i64,
) {
    match &node.kind {
        JsonAstKind::Object { members, .. } => {
            if members.is_empty() {
                if !prefix.is_empty() {
                    *order += 1;
                    out.push(ParsedEntry {
                        key_path: prefix.to_string(),
                        value_raw: node.raw.clone(),
                        value_type: "object",
                        order: *order,
                    });
                }
                return;
            }
            for m in members {
                let next_prefix = join_key_path(prefix, &m.key);
                collect_json_entries(&m.value, &next_prefix, out, order);
            }
        }
        JsonAstKind::Leaf { value_type } => {
            *order += 1;
            let key_path = if prefix.is_empty() {
                "$root".to_string()
            } else {
                prefix.to_string()
            };
            out.push(ParsedEntry {
                key_path,
                value_raw: node.raw.clone(),
                value_type,
                order: *order,
            });
        }
    }
}

fn parse_json_entries(text: &str) -> Result<Vec<ParsedEntry>, String> {
    let ast = JsonParser::new(text).parse_root()?;
    let mut entries = Vec::new();
    let mut order = 0i64;
    collect_json_entries(&ast, "", &mut entries, &mut order);
    Ok(entries)
}

fn json_set_path(node: &mut JsonAstNode, path: &[String], new_raw: &str, indent_step: &str) -> bool {
    if path.is_empty() {
        if node.raw != new_raw {
            node.raw = new_raw.to_string();
            node.kind = JsonAstKind::Leaf {
                value_type: json_value_type(new_raw),
            };
            node.dirty = true;
            return true;
        }
        return false;
    }
    let head = &path[0];
    let tail = &path[1..];
    let JsonAstKind::Object {
        members,
        indent,
        child_indent,
        multiline,
    } = &mut node.kind
    else {
        return false;
    };
    if let Some(member) = members.iter_mut().find(|m| m.key == *head) {
        if tail.is_empty() {
            if member.value.raw != new_raw {
                member.value = JsonAstNode {
                    raw: new_raw.to_string(),
                    kind: JsonAstKind::Leaf {
                        value_type: json_value_type(new_raw),
                    },
                    dirty: true,
                };
                node.dirty = true;
                return true;
            }
            return false;
        }
        if !matches!(member.value.kind, JsonAstKind::Object { .. }) {
            let next_indent = child_indent.clone();
            let next_child = format!("{next_indent}{indent_step}");
            member.value = JsonAstNode {
                raw: "{}".to_string(),
                kind: JsonAstKind::Object {
                    members: Vec::new(),
                    indent: next_indent,
                    child_indent: next_child,
                    multiline: *multiline,
                },
                dirty: true,
            };
        }
        if json_set_path(&mut member.value, tail, new_raw, indent_step) {
            node.dirty = true;
            return true;
        }
        return false;
    }

    let raw_key = serde_json::to_string(head).unwrap_or_else(|_| format!("\"{head}\""));
    let value = if tail.is_empty() {
        JsonAstNode {
            raw: new_raw.to_string(),
            kind: JsonAstKind::Leaf {
                value_type: json_value_type(new_raw),
            },
            dirty: true,
        }
    } else {
        let next_indent = child_indent.clone();
        let next_child = format!("{next_indent}{indent_step}");
        let mut sub = JsonAstNode {
            raw: "{}".to_string(),
            kind: JsonAstKind::Object {
                members: Vec::new(),
                indent: next_indent,
                child_indent: next_child,
                multiline: *multiline || !indent.is_empty(),
            },
            dirty: true,
        };
        json_set_path(&mut sub, tail, new_raw, indent_step);
        sub
    };
    members.push(JsonMember {
        key: head.clone(),
        raw_key,
        value,
    });
    node.dirty = true;
    true
}

fn json_remove_path(node: &mut JsonAstNode, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    let head = &path[0];
    let tail = &path[1..];
    let JsonAstKind::Object { members, .. } = &mut node.kind else {
        return false;
    };
    if tail.is_empty() {
        let before_len = members.len();
        members.retain(|m| m.key != *head);
        if members.len() != before_len {
            node.dirty = true;
            return true;
        }
        return false;
    }
    let mut changed = false;
    let mut remove_parent = false;
    if let Some(member) = members.iter_mut().find(|m| m.key == *head) {
        if json_remove_path(&mut member.value, tail) {
            changed = true;
            if let JsonAstKind::Object {
                members: sub_members,
                ..
            } = &member.value.kind
            {
                if sub_members.is_empty() {
                    remove_parent = true;
                }
            }
        }
    }
    if remove_parent {
        members.retain(|m| m.key != *head);
    }
    if changed {
        node.dirty = true;
    }
    changed
}

fn render_json_ast(node: &JsonAstNode, eol: &str) -> String {
    if !node.dirty {
        return node.raw.clone();
    }
    match &node.kind {
        JsonAstKind::Leaf { .. } => node.raw.clone(),
        JsonAstKind::Object {
            members,
            indent,
            child_indent,
            multiline,
        } => {
            if members.is_empty() {
                return "{}".to_string();
            }
            if !*multiline {
                let rendered: Vec<String> = members
                    .iter()
                    .map(|m| format!("{}: {}", m.raw_key, render_json_ast(&m.value, eol)))
                    .collect();
                return format!("{{{}}}", rendered.join(", "));
            }
            let mut out = String::from("{");
            out.push_str(eol);
            for (idx, m) in members.iter().enumerate() {
                out.push_str(child_indent);
                out.push_str(&m.raw_key);
                out.push_str(": ");
                out.push_str(&render_json_ast(&m.value, eol));
                if idx + 1 < members.len() {
                    out.push(',');
                }
                out.push_str(eol);
            }
            out.push_str(indent);
            out.push('}');
            out
        }
    }
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn project_json_lossless(
    base_text: &str,
    current: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut ast = JsonParser::new(base_text).parse_root()?;
    let mut base_entries = Vec::new();
    let mut order = 0i64;
    collect_json_entries(&ast, "", &mut base_entries, &mut order);
    let base_map: BTreeMap<String, String> = base_entries
        .into_iter()
        .map(|e| (e.key_path, e.value_raw))
        .collect();
    if base_map == *current {
        return Ok(base_text.to_string());
    }

    let indent_step = match &ast.kind {
        JsonAstKind::Object {
            indent,
            child_indent,
            ..
        } => child_indent
            .strip_prefix(indent.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("  ")
            .to_string(),
        JsonAstKind::Leaf { .. } => "  ".to_string(),
    };

    for old_key in base_map.keys() {
        if !current.contains_key(old_key) && old_key != "$root" {
            let segs = split_key_path(old_key);
            json_remove_path(&mut ast, &segs);
        }
    }
    for (key, val) in current {
        if base_map.get(key) == Some(val) {
            continue;
        }
        if key == "$root" {
            json_set_path(&mut ast, &[], val, &indent_step);
        } else {
            let segs = split_key_path(key);
            json_set_path(&mut ast, &segs, val, &indent_step);
        }
    }

    let eol = detect_eol(base_text);
    let leading_ws_len = base_text.len() - base_text.trim_start().len();
    let trailing_ws = &base_text[base_text.trim_end().len()..];
    let mut rendered = String::new();
    rendered.push_str(&base_text[..leading_ws_len]);
    rendered.push_str(&render_json_ast(&ast, eol));
    rendered.push_str(trailing_ws);

    serde_json::from_str::<Value>(&rendered)
        .map_err(|e| format!("Projected JSON failed validation: {e}"))?;
    Ok(rendered)
}

#[derive(Debug, Clone)]
struct TomlSpanEntry {
    key_path: String,
    value_raw: String,
    value_type: &'static str,
    full_span: (usize, usize),
    value_span: (usize, usize),
}

#[derive(Debug, Clone)]
struct ParsedTomlDoc {
    entries: Vec<TomlSpanEntry>,
    table_insert_offsets: BTreeMap<String, usize>,
    first_table_offset: Option<usize>,
}

fn split_toml_comment(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' => return (&line[..idx], &line[idx..]),
            _ => {}
        }
    }
    (line, "")
}

fn infer_toml_value_type(raw: &str) -> &'static str {
    let t = raw.trim();
    if t.starts_with('"') || t.starts_with('\'') {
        "string"
    } else if t == "true" || t == "false" {
        "boolean"
    } else if t.starts_with('[') {
        "array"
    } else if t.starts_with('{') {
        "inline_table"
    } else if t.contains('-') && (t.contains('T') || t.contains(':')) {
        "datetime"
    } else if t.replace('_', "").parse::<i64>().is_ok() {
        "integer"
    } else if t.replace('_', "").parse::<f64>().is_ok() {
        "float"
    } else {
        "string"
    }
}

fn toml_bracket_delta(s: &str) -> i32 {
    let mut delta = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for b in s.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' | b'{' => delta += 1,
            b']' | b'}' => delta -= 1,
            b'#' => break,
            _ => {}
        }
    }
    delta
}

fn parse_toml_doc(text: &str) -> Result<ParsedTomlDoc, String> {
    let mut entries = Vec::new();
    let mut table_insert_offsets: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_table_offset = None;
    let mut current_table = String::new();
    let mut array_table_counts: BTreeMap<String, usize> = BTreeMap::new();

    let mut line_starts = Vec::new();
    let mut pos = 0usize;
    for segment in text.split_inclusive('\n') {
        line_starts.push((pos, pos + segment.len()));
        pos += segment.len();
    }
    if pos < text.len() {
        line_starts.push((pos, text.len()));
    }

    let mut idx = 0usize;
    while idx < line_starts.len() {
        let (line_start, line_end) = line_starts[idx];
        let raw_line = &text[line_start..line_end];
        let trimmed_line = raw_line.trim_end_matches(['\r', '\n']);
        let (code_part, _) = split_toml_comment(trimmed_line);
        let trimmed = code_part.trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }
        if trimmed.starts_with("[[") && trimmed.ends_with("]]") {
            if first_table_offset.is_none() {
                first_table_offset = Some(line_start);
            }
            let raw_name = trimmed[2..trimmed.len() - 2].trim();
            let count = array_table_counts.entry(raw_name.to_string()).or_insert(0);
            current_table = format!("{raw_name}[{}]", *count);
            *count += 1;
            table_insert_offsets.insert(current_table.clone(), line_end);
            idx += 1;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if first_table_offset.is_none() {
                first_table_offset = Some(line_start);
            }
            current_table = trimmed[1..trimmed.len() - 1].trim().to_string();
            table_insert_offsets.insert(current_table.clone(), line_end);
            idx += 1;
            continue;
        }

        let Some(eq_idx) = find_toml_equals(code_part) else {
            return Err(format!("Malformed TOML line at byte offset {line_start}: '{trimmed}'"));
        };
        let key_part = code_part[..eq_idx].trim();
        if key_part.is_empty() {
            return Err(format!("Empty TOML key at byte offset {line_start}"));
        }
        let clean_key = key_part
            .split('.')
            .map(|seg| seg.trim().trim_matches(['"', '\'']))
            .collect::<Vec<_>>()
            .join(".");
        let key_path = if current_table.is_empty() {
            clean_key
        } else {
            format!("{current_table}.{clean_key}")
        };

        let rhs_raw_in_line = &code_part[eq_idx + 1..];
        let rhs_ws = rhs_raw_in_line.len() - rhs_raw_in_line.trim_start().len();
        let val_start = line_start + eq_idx + 1 + rhs_ws;
        let rhs_trimmed = rhs_raw_in_line.trim();

        let mut end_idx = idx;
        let mut val_end = val_start + rhs_trimmed.len();

        let multi_quote = if rhs_trimmed.starts_with("\"\"\"") {
            Some("\"\"\"")
        } else if rhs_trimmed.starts_with("'''") {
            Some("'''")
        } else {
            None
        };

        if let Some(delim) = multi_quote {
            let after_open = &rhs_trimmed[3..];
            if !after_open.contains(delim) {
                while end_idx + 1 < line_starts.len() {
                    end_idx += 1;
                    let (ls, le) = line_starts[end_idx];
                    let l = &text[ls..le];
                    if let Some(close_pos) = l.find(delim) {
                        val_end = ls + close_pos + 3;
                        break;
                    }
                }
            }
        } else {
            let mut depth = toml_bracket_delta(rhs_trimmed);
            while depth > 0 && end_idx + 1 < line_starts.len() {
                end_idx += 1;
                let (ls, le) = line_starts[end_idx];
                let l = text[ls..le].trim_end_matches(['\r', '\n']);
                let (c, _) = split_toml_comment(l);
                depth += toml_bracket_delta(c);
                let c_trim = c.trim_end();
                val_end = ls + c_trim.len();
            }
        }

        let entry_end = line_starts[end_idx].1;
        let value_raw = text[val_start..val_end].to_string();
        let value_type = infer_toml_value_type(&value_raw);
        entries.push(TomlSpanEntry {
            key_path,
            value_raw,
            value_type,
            full_span: (line_start, entry_end),
            value_span: (val_start, val_end),
        });
        table_insert_offsets.insert(current_table.clone(), entry_end);
        idx = end_idx + 1;
    }

    Ok(ParsedTomlDoc {
        entries,
        table_insert_offsets,
        first_table_offset,
    })
}

fn find_toml_equals(line: &str) -> Option<usize> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'=' => return Some(idx),
            _ => {}
        }
    }
    None
}

fn parse_toml_entries(text: &str) -> Result<Vec<ParsedEntry>, String> {
    let doc = parse_toml_doc(text)?;
    Ok(doc
        .entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| ParsedEntry {
            key_path: e.key_path,
            value_raw: e.value_raw,
            value_type: e.value_type,
            order: (i + 1) as i64,
        })
        .collect())
}

fn project_toml_lossless(
    base_text: &str,
    current: &BTreeMap<String, String>,
) -> Result<String, String> {
    let parsed = parse_toml_doc(base_text)?;
    let base_map: BTreeMap<&str, &TomlSpanEntry> = parsed
        .entries
        .iter()
        .map(|e| (e.key_path.as_str(), e))
        .collect();
    if base_map.len() == current.len()
        && base_map
            .iter()
            .all(|(k, e)| current.get(*k).is_some_and(|v| v == &e.value_raw))
    {
        return Ok(base_text.to_string());
    }

    let eol = detect_eol(base_text);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    for entry in &parsed.entries {
        match current.get(&entry.key_path) {
            None => {
                edits.push((entry.full_span.0, entry.full_span.1, String::new()));
            }
            Some(new_val) if *new_val != entry.value_raw => {
                edits.push((entry.value_span.0, entry.value_span.1, new_val.clone()));
            }
            Some(_) => {}
        }
    }

    let mut added_by_table: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (key_path, val) in current {
        if base_map.contains_key(key_path.as_str()) {
            continue;
        }
        let (table, leaf) = split_toml_table_and_leaf(key_path, &parsed.table_insert_offsets);
        added_by_table
            .entry(table)
            .or_default()
            .push((leaf, val.clone()));
    }

    let mut appended_tables = String::new();
    for (table, items) in added_by_table {
        if table.is_empty() {
            let insert_at = parsed
                .table_insert_offsets
                .get("")
                .copied()
                .or(parsed.first_table_offset)
                .unwrap_or(base_text.len());
            let mut block = String::new();
            for (k, v) in items {
                let _ = write!(block, "{k} = {v}{eol}");
            }
            edits.push((insert_at, insert_at, block));
        } else if let Some(&insert_at) = parsed.table_insert_offsets.get(&table) {
            let mut block = String::new();
            if insert_at > 0 && !base_text[..insert_at].ends_with('\n') {
                block.push_str(eol);
            }
            for (k, v) in items {
                let _ = write!(block, "{k} = {v}{eol}");
            }
            edits.push((insert_at, insert_at, block));
        } else {
            if !base_text.is_empty() && !base_text.ends_with('\n') && appended_tables.is_empty() {
                appended_tables.push_str(eol);
            }
            if !base_text.is_empty() || !appended_tables.is_empty() {
                appended_tables.push_str(eol);
            }
            let _ = write!(appended_tables, "[{table}]{eol}");
            for (k, v) in items {
                let _ = write!(appended_tables, "{k} = {v}{eol}");
            }
        }
    }

    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = base_text.to_string();
    for (start, end, replacement) in edits {
        out.replace_range(start..end, &replacement);
    }
    out.push_str(&appended_tables);
    Ok(out)
}

fn split_toml_table_and_leaf(
    key_path: &str,
    existing_tables: &BTreeMap<String, usize>,
) -> (String, String) {
    let mut best_table: Option<&str> = None;
    for table in existing_tables.keys() {
        if table.is_empty() {
            continue;
        }
        if key_path
            .strip_prefix(table.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
            && best_table.is_none_or(|b| table.len() > b.len())
        {
            best_table = Some(table.as_str());
        }
    }
    if let Some(table) = best_table {
        let leaf = &key_path[table.len() + 1..];
        return (table.to_string(), leaf.to_string());
    }
    match key_path.rsplit_once('.') {
        Some((table, leaf)) => (table.to_string(), leaf.to_string()),
        None => (String::new(), key_path.to_string()),
    }
}

#[derive(Debug, Clone)]
struct YamlSpanEntry {
    key_path: String,
    value_raw: String,
    value_type: &'static str,
    full_span: (usize, usize),
    value_span: (usize, usize),
}

#[derive(Debug, Clone)]
struct YamlSectionInfo {
    child_indent: usize,
    end_offset: usize,
}

#[derive(Debug, Clone)]
struct ParsedYamlDoc {
    entries: Vec<YamlSpanEntry>,
    sections: BTreeMap<String, YamlSectionInfo>,
    indent_step: usize,
}

fn split_yaml_comment(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                return (&line[..idx], &line[idx..]);
            }
            _ => {}
        }
    }
    (line, "")
}

fn find_yaml_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b':' if idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace() => {
                return Some(idx);
            }
            _ => {}
        }
    }
    None
}

fn infer_yaml_value_type(raw: &str) -> &'static str {
    let t = raw.trim();
    if t.is_empty() || matches!(t, "null" | "~" | "Null" | "NULL") {
        "null"
    } else if matches!(t, "true" | "false" | "True" | "False" | "TRUE" | "FALSE") {
        "boolean"
    } else if t.starts_with('[') || t.starts_with("- ") || t.contains("\n- ") {
        "array"
    } else if t.starts_with('{') {
        "object"
    } else if t.starts_with('"') || t.starts_with('\'') {
        "string"
    } else if t.parse::<i64>().is_ok() || t.parse::<f64>().is_ok() {
        "number"
    } else {
        "string"
    }
}

fn parse_yaml_doc(text: &str) -> Result<ParsedYamlDoc, String> {
    let mut entries = Vec::new();
    let mut sections: BTreeMap<String, YamlSectionInfo> = BTreeMap::new();
    let mut indent_step: Option<usize> = None;

    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    for seg in text.split_inclusive('\n') {
        lines.push((pos, pos + seg.len()));
        pos += seg.len();
    }
    if pos < text.len() {
        lines.push((pos, text.len()));
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let (ls, le) = lines[idx];
        let raw_line = &text[ls..le];
        let no_eol = raw_line.trim_end_matches(['\r', '\n']);
        let (code_part, _) = split_yaml_comment(no_eol);
        let trimmed = code_part.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            idx += 1;
            continue;
        }
        let indent = no_eol.bytes().take_while(|b| *b == b' ').count();
        if trimmed.starts_with("- ") || trimmed == "-" {
            idx += 1;
            continue;
        }
        let Some(colon_pos) = find_yaml_colon(code_part) else {
            return Err(format!("Malformed YAML mapping at byte offset {ls}: '{trimmed}'"));
        };
        while stack.last().is_some_and(|(top_ind, _)| *top_ind >= indent) {
            stack.pop();
        }
        if let Some((parent_ind, _)) = stack.last() {
            if indent > *parent_ind && indent_step.is_none() {
                indent_step = Some(indent - *parent_ind);
            }
        }

        let key_str = code_part[..colon_pos].trim().trim_matches(['"', '\'']);
        let parent_path = stack
            .iter()
            .map(|(_, k)| escape_key_segment(k))
            .collect::<Vec<_>>()
            .join(".");
        let full_path = join_key_path(&parent_path, key_str);

        let after_colon = &code_part[colon_pos + 1..];
        let after_trimmed = after_colon.trim();

        let is_block_scalar = matches!(after_trimmed, "|" | ">" | "|-" | ">-" | "|+" | ">+");

        if after_trimmed.is_empty() || is_block_scalar {
            let mut look = idx + 1;
            let mut first_child_line: Option<(usize, &str)> = None;
            while look < lines.len() {
                let (cls, cle) = lines[look];
                let cl_no_eol = text[cls..cle].trim_end_matches(['\r', '\n']);
                let (cl_code, _) = split_yaml_comment(cl_no_eol);
                if cl_code.trim().is_empty() {
                    look += 1;
                    continue;
                }
                let child_ind = cl_no_eol.bytes().take_while(|b| *b == b' ').count();
                if child_ind > indent {
                    first_child_line = Some((child_ind, cl_code.trim()));
                }
                break;
            }

            let is_block_seq = !is_block_scalar
                && first_child_line
                    .is_some_and(|(_, t)| t.starts_with("- ") || t == "-");

            if is_block_scalar || is_block_seq {
                let val_start = if is_block_scalar {
                    let ws = after_colon.len() - after_colon.trim_start().len();
                    ls + colon_pos + 1 + ws
                } else {
                    le
                };
                let mut end_idx = idx;
                while end_idx + 1 < lines.len() {
                    let (nls, nle) = lines[end_idx + 1];
                    let nl_no_eol = text[nls..nle].trim_end_matches(['\r', '\n']);
                    if nl_no_eol.trim().is_empty() {
                        end_idx += 1;
                        continue;
                    }
                    let n_ind = nl_no_eol.bytes().take_while(|b| *b == b' ').count();
                    if n_ind > indent {
                        end_idx += 1;
                    } else {
                        break;
                    }
                }
                let block_end = lines[end_idx].1;
                let val_end = text[val_start..block_end].trim_end_matches(['\r', '\n']).len()
                    + val_start;
                let value_raw = text[val_start..val_end].to_string();
                let value_type = if is_block_seq { "array" } else { "string" };
                entries.push(YamlSpanEntry {
                    key_path: full_path,
                    value_raw,
                    value_type,
                    full_span: (ls, block_end),
                    value_span: (val_start, val_end),
                });
                update_yaml_ancestor_ends(&mut sections, &stack, block_end);
                idx = end_idx + 1;
                continue;
            }

            if let Some((child_ind, _)) = first_child_line {
                sections.insert(
                    full_path,
                    YamlSectionInfo {
                        child_indent: child_ind,
                        end_offset: le,
                    },
                );
                update_yaml_ancestor_ends(&mut sections, &stack, le);
                stack.push((indent, key_str.to_string()));
                idx += 1;
                continue;
            }

            let val_start = ls + colon_pos + 1;
            entries.push(YamlSpanEntry {
                key_path: full_path,
                value_raw: "null".to_string(),
                value_type: "null",
                full_span: (ls, le),
                value_span: (val_start, val_start),
            });
            update_yaml_ancestor_ends(&mut sections, &stack, le);
            idx += 1;
            continue;
        }

        let ws = after_colon.len() - after_colon.trim_start().len();
        let val_start = ls + colon_pos + 1 + ws;
        let val_end = val_start + after_trimmed.len();
        let value_raw = after_trimmed.to_string();
        let value_type = infer_yaml_value_type(&value_raw);
        entries.push(YamlSpanEntry {
            key_path: full_path,
            value_raw,
            value_type,
            full_span: (ls, le),
            value_span: (val_start, val_end),
        });
        update_yaml_ancestor_ends(&mut sections, &stack, le);
        idx += 1;
    }

    Ok(ParsedYamlDoc {
        entries,
        sections,
        indent_step: indent_step.unwrap_or(2),
    })
}

fn update_yaml_ancestor_ends(
    sections: &mut BTreeMap<String, YamlSectionInfo>,
    stack: &[(usize, String)],
    end_offset: usize,
) {
    let mut prefix = String::new();
    for (_, seg) in stack {
        prefix = join_key_path(&prefix, seg);
        if let Some(info) = sections.get_mut(&prefix) {
            info.end_offset = info.end_offset.max(end_offset);
        }
    }
}

fn parse_yaml_entries(text: &str) -> Result<Vec<ParsedEntry>, String> {
    let doc = parse_yaml_doc(text)?;
    Ok(doc
        .entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| ParsedEntry {
            key_path: e.key_path,
            value_raw: e.value_raw,
            value_type: e.value_type,
            order: (i + 1) as i64,
        })
        .collect())
}

fn render_yaml_nested_entry(
    segments: &[String],
    value: &str,
    base_indent: usize,
    step: usize,
    eol: &str,
) -> String {
    let mut out = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        let ind = " ".repeat(base_indent + idx * step);
        if idx + 1 == segments.len() {
            if value.contains('\n') && !value.starts_with('|') && !value.starts_with('>') {
                let _ = write!(out, "{ind}{seg}:{eol}{value}{eol}");
            } else {
                let _ = write!(out, "{ind}{seg}: {value}{eol}");
            }
        } else {
            let _ = write!(out, "{ind}{seg}:{eol}");
        }
    }
    out
}

fn project_yaml_lossless(
    base_text: &str,
    current: &BTreeMap<String, String>,
) -> Result<String, String> {
    let parsed = parse_yaml_doc(base_text)?;
    let base_map: BTreeMap<&str, &YamlSpanEntry> = parsed
        .entries
        .iter()
        .map(|e| (e.key_path.as_str(), e))
        .collect();
    if base_map.len() == current.len()
        && base_map
            .iter()
            .all(|(k, e)| current.get(*k).is_some_and(|v| v == &e.value_raw))
    {
        return Ok(base_text.to_string());
    }

    let eol = detect_eol(base_text);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for entry in &parsed.entries {
        match current.get(&entry.key_path) {
            None => {
                edits.push((entry.full_span.0, entry.full_span.1, String::new()));
            }
            Some(new_val) if *new_val != entry.value_raw => {
                let replacement = if entry.value_span.0 == entry.value_span.1 {
                    format!(" {new_val}")
                } else {
                    new_val.clone()
                };
                edits.push((entry.value_span.0, entry.value_span.1, replacement));
            }
            Some(_) => {}
        }
    }

    let mut insertions_by_offset: BTreeMap<usize, String> = BTreeMap::new();
    for (key_path, val) in current {
        if base_map.contains_key(key_path.as_str()) {
            continue;
        }
        let segs = split_key_path(key_path);
        let mut matched_prefix_len = 0usize;
        let mut matched_section: Option<&YamlSectionInfo> = None;
        for prefix_len in (1..segs.len()).rev() {
            let prefix = segs[..prefix_len]
                .iter()
                .map(|s| escape_key_segment(s))
                .collect::<Vec<_>>()
                .join(".");
            if let Some(info) = parsed.sections.get(&prefix) {
                matched_prefix_len = prefix_len;
                matched_section = Some(info);
                break;
            }
        }
        let (insert_at, base_indent, remaining) = if let Some(sec) = matched_section {
            (sec.end_offset, sec.child_indent, &segs[matched_prefix_len..])
        } else {
            (base_text.len(), 0usize, segs.as_slice())
        };
        let snippet = render_yaml_nested_entry(remaining, val, base_indent, parsed.indent_step, eol);
        let slot = insertions_by_offset.entry(insert_at).or_default();
        if slot.is_empty() && insert_at > 0 && !base_text[..insert_at].ends_with('\n') {
            slot.push_str(eol);
        }
        slot.push_str(&snippet);
    }

    for (offset, block) in insertions_by_offset {
        edits.push((offset, offset, block));
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = base_text.to_string();
    for (start, end, replacement) in edits {
        out.replace_range(start..end, &replacement);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct ParsedCsvDoc {
    headers: Vec<String>,
    rows: Vec<CsvRow>,
    eol: &'static str,
    trailing_eol: bool,
    header_raw_line: String,
}

#[derive(Debug, Clone)]
struct CsvRow {
    row_key: String,
    cells: Vec<String>,
    raw_line: String,
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut in_quotes = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    cur.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                cur.push(ch);
                i += 1;
            }
        } else if ch == '"' && cur.is_empty() {
            in_quotes = true;
            i += 1;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut cur));
            i += 1;
        } else {
            cur.push(ch);
            i += 1;
        }
    }
    if in_quotes {
        return Err("Unterminated quoted field in CSV".to_string());
    }
    fields.push(cur);
    Ok(fields)
}

fn format_csv_field(val: &str) -> String {
    if val.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

fn infer_csv_cell_type(val: &str) -> &'static str {
    let t = val.trim();
    if t.is_empty() {
        "empty"
    } else if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("false") {
        "boolean"
    } else if t.parse::<i64>().is_ok() {
        "integer"
    } else if t.parse::<f64>().is_ok() {
        "number"
    } else {
        "string"
    }
}

fn parse_csv_doc(text: &str) -> Result<ParsedCsvDoc, String> {
    let eol = detect_eol(text);
    let trailing_eol = text.ends_with('\n');
    let raw_lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let effective_lines = if trailing_eol && raw_lines.last() == Some(&"") {
        &raw_lines[..raw_lines.len() - 1]
    } else {
        &raw_lines[..]
    };
    if effective_lines.is_empty() {
        return Err("Empty CSV document".to_string());
    }
    let header_raw_line = effective_lines[0].to_string();
    let headers = parse_csv_line(effective_lines[0])?;
    if headers.is_empty() || headers.iter().all(|h| h.trim().is_empty()) {
        return Err("CSV header row has no columns".to_string());
    }

    let mut raw_rows = Vec::new();
    for line in &effective_lines[1..] {
        if line.trim().is_empty() {
            continue;
        }
        let cells = parse_csv_line(line)?;
        raw_rows.push(((*line).to_string(), cells));
    }

    let mut seen_col0 = BTreeSet::new();
    let unique_col0 = !raw_rows.is_empty()
        && raw_rows.iter().all(|(_, cells)| {
            let first = cells.first().map_or("", String::as_str).trim();
            !first.is_empty() && seen_col0.insert(first.to_string())
        });

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (idx, (raw_line, cells)) in raw_rows.into_iter().enumerate() {
        let row_key = if unique_col0 {
            cells[0].trim().to_string()
        } else {
            format!("row_{}", idx + 1)
        };
        rows.push(CsvRow {
            row_key,
            cells,
            raw_line,
        });
    }

    Ok(ParsedCsvDoc {
        headers,
        rows,
        eol,
        trailing_eol,
        header_raw_line,
    })
}

fn parse_csv_entries(text: &str) -> Result<Vec<ParsedEntry>, String> {
    let doc = parse_csv_doc(text)?;
    let mut entries = Vec::new();
    let mut order = 0i64;
    for row in &doc.rows {
        for (col_idx, col_name) in doc.headers.iter().enumerate() {
            let val = row.cells.get(col_idx).cloned().unwrap_or_default();
            order += 1;
            let key_path = join_key_path(&escape_key_segment(&row.row_key), col_name);
            entries.push(ParsedEntry {
                key_path,
                value_type: infer_csv_cell_type(&val),
                value_raw: val,
                order,
            });
        }
    }
    Ok(entries)
}

fn project_csv_lossless(
    base_text: &str,
    current: &BTreeMap<String, String>,
) -> Result<String, String> {
    let doc = parse_csv_doc(base_text)?;
    let mut base_cells: BTreeMap<String, String> = BTreeMap::new();
    for row in &doc.rows {
        for (col_idx, col_name) in doc.headers.iter().enumerate() {
            let key = join_key_path(&escape_key_segment(&row.row_key), col_name);
            base_cells.insert(key, row.cells.get(col_idx).cloned().unwrap_or_default());
        }
    }
    if base_cells == *current {
        return Ok(base_text.to_string());
    }

    let mut row_cell_map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut extra_cols = BTreeSet::new();
    for (key_path, val) in current {
        let segs = split_key_path(key_path);
        if segs.len() < 2 {
            continue;
        }
        let row_key = segs[0].clone();
        let col_name = segs[1..].join(".");
        if !doc.headers.contains(&col_name) {
            extra_cols.insert(col_name.clone());
        }
        row_cell_map
            .entry(row_key)
            .or_default()
            .insert(col_name, val.clone());
    }

    let mut headers = doc.headers.clone();
    headers.extend(extra_cols);
    let headers_changed = headers.len() != doc.headers.len();

    let mut out_lines = Vec::new();
    if headers_changed {
        let header_line = headers
            .iter()
            .map(|h| format_csv_field(h))
            .collect::<Vec<_>>()
            .join(",");
        out_lines.push(header_line);
    } else {
        out_lines.push(doc.header_raw_line.clone());
    }

    let mut emitted_rows = BTreeSet::new();
    for row in &doc.rows {
        let Some(cur_row) = row_cell_map.get(&row.row_key) else {
            continue;
        };
        emitted_rows.insert(row.row_key.clone());
        let row_unchanged = !headers_changed
            && doc.headers.iter().enumerate().all(|(col_idx, col)| {
                let base_val = row.cells.get(col_idx).map_or("", String::as_str);
                cur_row.get(col).map_or("", String::as_str) == base_val
            });
        if row_unchanged {
            out_lines.push(row.raw_line.clone());
        } else {
            let line = headers
                .iter()
                .map(|col| format_csv_field(cur_row.get(col).map_or("", String::as_str)))
                .collect::<Vec<_>>()
                .join(",");
            out_lines.push(line);
        }
    }

    for (row_key, cur_row) in &row_cell_map {
        if emitted_rows.contains(row_key) {
            continue;
        }
        let line = headers
            .iter()
            .map(|col| format_csv_field(cur_row.get(col).map_or("", String::as_str)))
            .collect::<Vec<_>>()
            .join(",");
        out_lines.push(line);
    }

    let mut out = out_lines.join(doc.eol);
    if doc.trailing_eol {
        out.push_str(doc.eol);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct StructuredDocSnapshot {
    file_path: String,
    doc_node_id: NodeId,
    format: StructuredFormat,
    entries: BTreeMap<String, (String, &'static str)>,
    raw_json_value: Option<Value>,
    parse_error: Option<String>,
}

#[derive(serde::Deserialize)]
struct SchemaRefProbe {
    #[serde(rename = "$schema", default)]
    schema: Option<String>,
}

enum ProbeOutcome {
    SchemaOnly(Option<String>),
    FullValue(Option<Value>, Option<String>),
}

type WantedCandidate<'a> = (
    &'a str,
    &'a SemanticNode,
    StructuredFormat,
    bool,
    bool,
    bool,
    Option<(Option<Value>, Option<String>)>,
);

pub(crate) fn probe_schema_ref_for_streaming(text: &str) -> Option<String> {
    serde_json::from_str::<SchemaRefProbe>(text)
        .ok()
        .and_then(|p| p.schema)
}

fn collect_contract_structured_documents(graph: &SemanticGraph) -> Vec<StructuredDocSnapshot> {
    let mut entry_groups: HashMap<&str, Vec<&SemanticNode>> = HashMap::new();
    let mut candidates: BTreeMap<&str, (&SemanticNode, StructuredFormat, bool)> = BTreeMap::new();
    let codecs = StorageCodecRegistry::default();
    let store = graph.store_root().map(ChunkStore::open_readonly);

    for node in graph.nodes.values() {
        match node.kind {
            NodeKind::ResourceEntry => {
                if let Some(ref fp) = node.file_path {
                    entry_groups.entry(fp.as_str()).or_default().push(node);
                }
            }
            NodeKind::ResourceDocument => {
                if let Some(ref fp) = node.file_path {
                    if let Some(format) = StructuredDataResourceAdapter::format_from_doc_node(node, fp)
                    {
                        candidates.insert(fp.as_str(), (node, format, true));
                    }
                }
            }
            NodeKind::Asset => {
                let fp = node.file_path.as_deref().unwrap_or(&node.name);
                if !candidates.contains_key(fp) {
                    if let Some(format) = StructuredFormat::detect(fp, "") {
                        if node.blob_ref.is_some() && store.is_none() {
                            continue;
                        }
                        candidates.insert(fp, (node, format, false));
                    }
                }
            }
            _ => {}
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut locale_dirs: HashMap<String, Vec<&str>> = HashMap::new();
    let mut json_paths: HashSet<&str> = HashSet::new();
    for (&fp, &(_, format, _)) in &candidates {
        if matches!(format, StructuredFormat::Json | StructuredFormat::Yaml) {
            if let Some(dir) = locale_group_dir(fp) {
                locale_dirs.entry(dir).or_default().push(fp);
            }
        }
        if format == StructuredFormat::Json {
            json_paths.insert(fp);
        }
    }

    let mut need_entries: HashSet<&str> = HashSet::new();
    let mut need_locale_stub: HashSet<&str> = HashSet::new();
    for paths in locale_dirs.values() {
        if paths.len() >= 2 {
            let mut sorted_paths = paths.clone();
            sorted_paths.sort_unstable();
            let canonical = sorted_paths
                .iter()
                .copied()
                .find(|p| is_preferred_base_locale(p))
                .unwrap_or(sorted_paths[0]);
            need_entries.insert(canonical);
            for &p in &sorted_paths {
                need_locale_stub.insert(p);
            }
        }
    }

    let mut need_json: HashSet<&str> = HashSet::new();
    let mut parsed_json_cache: HashMap<&str, (Option<Value>, Option<String>)> = HashMap::new();

    let mut json_probes: Vec<(&str, &SemanticNode, bool, bool)> = Vec::new();
    for (&fp, &(node, format, is_doc)) in &candidates {
        if format != StructuredFormat::Json || fp.ends_with(".schema.json") {
            continue;
        }
        let has_sibling_schema = fp.strip_suffix(".json").is_some_and(|stem| {
            let sibling = format!("{stem}.schema.json");
            if let Some(&target_fp) = json_paths.get(sibling.as_str()) {
                need_json.insert(fp);
                need_json.insert(target_fp);
                true
            } else {
                false
            }
        });

        let may_have_schema_ref = if is_doc {
            node.blob_ref.is_none()
                && (node.body.contains("$schema")
                    || node.body.contains("\\u0024schema")
                    || entry_groups
                        .get(fp)
                        .is_some_and(|entries| entries.iter().any(|e| e.name == "$schema")))
        } else if node.blob_ref.is_some() {
            store.is_some()
        } else {
            node.body.contains("$schema") || node.body.contains("\\u0024schema")
        };

        if may_have_schema_ref || has_sibling_schema {
            json_probes.push((fp, node, is_doc, has_sibling_schema));
        }
    }

    let probe_text = |text: &str, has_sibling_schema: bool| -> ProbeOutcome {
        if has_sibling_schema {
            match serde_json::from_str::<Value>(text) {
                Ok(val) => ProbeOutcome::FullValue(Some(val), None),
                Err(e) => ProbeOutcome::FullValue(None, Some(e.to_string())),
            }
        } else {
            let schema = serde_json::from_str::<SchemaRefProbe>(text)
                .ok()
                .and_then(|p| p.schema);
            ProbeOutcome::SchemaOnly(schema)
        }
    };

    let probe_one = |fp: &str,
                     node: &SemanticNode,
                     is_doc: bool,
                     has_sibling_schema: bool|
     -> Option<ProbeOutcome> {
        if is_doc {
            if let Some(entry_nodes) = entry_groups.get(fp) {
                if node.blob_ref.is_none() {
                    let mut current_raw = BTreeMap::new();
                    for en in entry_nodes {
                        current_raw.insert(en.name.clone(), en.body.clone());
                    }
                    match project_json_lossless(&node.body, &current_raw) {
                        Ok(rendered) => Some(probe_text(&rendered, has_sibling_schema)),
                        Err(e) => Some(ProbeOutcome::FullValue(None, Some(e))),
                    }
                } else {
                    Some(ProbeOutcome::FullValue(None, None))
                }
            } else if node.blob_ref.is_none() {
                Some(probe_text(&node.body, has_sibling_schema))
            } else {
                Some(ProbeOutcome::FullValue(None, None))
            }
        } else if node.blob_ref.is_none() {
            Some(probe_text(&node.body, has_sibling_schema))
        } else if let Ok(bytes) = asset_bytes_with_store(node, store.as_ref(), &codecs) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if text.contains("$schema") || text.contains("\\u0024schema") || has_sibling_schema
                {
                    Some(probe_text(text, has_sibling_schema))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    let probe_results: Vec<(&str, Option<ProbeOutcome>)> = if json_probes.len() >= 16 {
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(12)
            .min(json_probes.len());
        let chunk_size = json_probes.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let probe_ref = &probe_one;
            let handles: Vec<_> = json_probes
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|&(fp, node, is_doc, has_sib)| {
                                (fp, probe_ref(fp, node, is_doc, has_sib))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(json_probes.len());
            for h in handles {
                all.extend(h.join().expect("structured schema probe worker panicked"));
            }
            all
        })
    } else {
        json_probes
            .iter()
            .map(|&(fp, node, is_doc, has_sib)| (fp, probe_one(fp, node, is_doc, has_sib)))
            .collect()
    };

    for (fp, parsed_opt) in probe_results {
        let Some(outcome) = parsed_opt else {
            continue;
        };
        match outcome {
            ProbeOutcome::SchemaOnly(schema_opt) => {
                if let Some(schema_ref) = schema_opt.as_deref() {
                    if let Some(resolved) = resolve_relative_resource_path(fp, schema_ref) {
                        if let Some(&target_fp) = json_paths.get(resolved.as_str()) {
                            need_json.insert(fp);
                            need_json.insert(target_fp);
                        }
                    }
                }
            }
            ProbeOutcome::FullValue(val, err) => {
                if let Some(schema_ref) = val
                    .as_ref()
                    .and_then(|v| v.get("$schema"))
                    .and_then(Value::as_str)
                {
                    if let Some(resolved) = resolve_relative_resource_path(fp, schema_ref) {
                        if let Some(&target_fp) = json_paths.get(resolved.as_str()) {
                            need_json.insert(fp);
                            need_json.insert(target_fp);
                        }
                    }
                }
                if need_json.contains(fp) {
                    parsed_json_cache.insert(fp, (val, err));
                }
            }
        }
    }

    let wanted_candidates: Vec<WantedCandidate<'_>> = candidates
        .iter()
        .filter_map(|(&fp, &(node, format, is_doc))| {
            let want_entries = need_entries.contains(fp);
            let want_json = need_json.contains(fp);
            let want_stub = need_locale_stub.contains(fp);
            if !want_entries && !want_json && !want_stub {
                return None;
            }
            let cached = parsed_json_cache.remove(fp);
            Some((fp, node, format, is_doc, want_entries, want_json, cached))
        })
        .collect();

    let build_one = |item: &WantedCandidate<'_>| -> Option<StructuredDocSnapshot> {
        let &(fp, node, format, is_doc, want_entries, want_json, ref cached) = item;
        if !want_entries && !want_json {
            return Some(StructuredDocSnapshot {
                file_path: fp.to_string(),
                doc_node_id: node.id.clone(),
                format,
                entries: BTreeMap::new(),
                raw_json_value: None,
                parse_error: None,
            });
        }
        let mut entries_map = BTreeMap::new();
        let mut raw_json_value = None;
        let mut parse_error = None;

        if is_doc {
            if let Some(entry_nodes) = entry_groups.get(fp) {
                if want_entries {
                    for en in entry_nodes {
                        let vtype = en
                            .contract
                            .signature
                            .rsplit(':')
                            .next()
                            .map_or("string", normalize_static_value_type);
                        entries_map.insert(en.name.clone(), (en.body.clone(), vtype));
                    }
                }
                if want_json && format == StructuredFormat::Json && node.blob_ref.is_none() {
                    if let Some((val, err)) = cached {
                        raw_json_value.clone_from(val);
                        parse_error.clone_from(err);
                    } else {
                        let mut current_raw = BTreeMap::new();
                        for en in entry_nodes {
                            current_raw.insert(en.name.clone(), en.body.clone());
                        }
                        match project_json_lossless(&node.body, &current_raw) {
                            Ok(rendered) => match serde_json::from_str::<Value>(&rendered) {
                                Ok(val) => raw_json_value = Some(val),
                                Err(e) => parse_error = Some(e.to_string()),
                            },
                            Err(e) => parse_error = Some(e),
                        }
                    }
                }
            } else if node.blob_ref.is_none() {
                if want_entries {
                    match StructuredDataResourceAdapter::parse_entries(format, &node.body) {
                        Ok(parsed) => {
                            for e in parsed {
                                entries_map.insert(e.key_path, (e.value_raw, e.value_type));
                            }
                        }
                        Err(e) => parse_error = Some(e),
                    }
                }
                if want_json && format == StructuredFormat::Json {
                    if let Some((val, err)) = cached {
                        raw_json_value.clone_from(val);
                        if parse_error.is_none() {
                            parse_error.clone_from(err);
                        }
                    } else {
                        match serde_json::from_str::<Value>(&node.body) {
                            Ok(val) => raw_json_value = Some(val),
                            Err(e) => parse_error = Some(e.to_string()),
                        }
                    }
                }
            }
        } else {
            if node.blob_ref.is_some() && store.is_none() {
                return None;
            }
            let owned_bytes;
            let text: &str = if node.blob_ref.is_none() && node.is_span_indexed() {
                &node.body
            } else {
                let Ok(bytes) = asset_bytes_with_store(node, store.as_ref(), &codecs) else {
                    return None;
                };
                owned_bytes = bytes;
                let Ok(s) = std::str::from_utf8(&owned_bytes) else {
                    return None;
                };
                s
            };
            if want_entries {
                match StructuredDataResourceAdapter::parse_entries(format, text) {
                    Ok(parsed) => {
                        for e in parsed {
                            entries_map.insert(e.key_path, (e.value_raw, e.value_type));
                        }
                    }
                    Err(e) => parse_error = Some(e),
                }
            }
            if want_json && format == StructuredFormat::Json {
                if let Some((val, err)) = cached {
                    raw_json_value.clone_from(val);
                    if parse_error.is_none() {
                        parse_error.clone_from(err);
                    }
                } else {
                    match serde_json::from_str::<Value>(text) {
                        Ok(val) => raw_json_value = Some(val),
                        Err(e) => parse_error = Some(e.to_string()),
                    }
                }
            }
        }

        Some(StructuredDocSnapshot {
            file_path: fp.to_string(),
            doc_node_id: node.id.clone(),
            format,
            entries: entries_map,
            raw_json_value,
            parse_error,
        })
    };

    if wanted_candidates.len() >= 16 {
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(12)
            .min(wanted_candidates.len());
        let chunk_size = wanted_candidates.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let build_ref = &build_one;
            let handles: Vec<_> = wanted_candidates
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .filter_map(build_ref)
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(wanted_candidates.len());
            for h in handles {
                out.extend(h.join().expect("structured doc builder worker panicked"));
            }
            out
        })
    } else {
        wanted_candidates.iter().filter_map(build_one).collect()
    }
}

fn collect_structured_documents(graph: &SemanticGraph) -> Vec<StructuredDocSnapshot> {
    let mut by_path: BTreeMap<String, StructuredDocSnapshot> = BTreeMap::new();
    let mut entry_groups: BTreeMap<String, Vec<&SemanticNode>> = BTreeMap::new();

    for node in graph.nodes.values() {
        if node.kind == NodeKind::ResourceEntry {
            if let Some(ref fp) = node.file_path {
                entry_groups
                    .entry(fp.as_str().to_owned())
                    .or_default()
                    .push(node);
            }
        }
    }

    let codecs = StorageCodecRegistry::default();
    let store = graph.store_root().map(ChunkStore::open_readonly);

    for node in graph.nodes.values() {
        if node.kind == NodeKind::ResourceDocument {
            let Some(ref fp) = node.file_path else {
                continue;
            };
            let Some(format) = StructuredDataResourceAdapter::format_from_doc_node(node, fp) else {
                continue;
            };
            let mut entries_map = BTreeMap::new();
            let mut raw_json_value = None;
            let mut parse_error = None;

            if let Some(entry_nodes) = entry_groups.get(fp.as_str()) {
                let mut current_raw = BTreeMap::new();
                for en in entry_nodes {
                    let vtype = en
                        .contract
                        .signature
                        .rsplit(':')
                        .next()
                        .map_or("string", normalize_static_value_type);
                    entries_map.insert(en.name.clone(), (en.body.clone(), vtype));
                    current_raw.insert(en.name.clone(), en.body.clone());
                }
                if format == StructuredFormat::Json && node.blob_ref.is_none() {
                    match project_json_lossless(&node.body, &current_raw) {
                        Ok(rendered) => match serde_json::from_str::<Value>(&rendered) {
                            Ok(val) => raw_json_value = Some(val),
                            Err(e) => parse_error = Some(e.to_string()),
                        },
                        Err(e) => parse_error = Some(e),
                    }
                }
            } else if node.blob_ref.is_none() {
                match StructuredDataResourceAdapter::parse_entries(format, &node.body) {
                    Ok(parsed) => {
                        for e in parsed {
                            entries_map.insert(e.key_path, (e.value_raw, e.value_type));
                        }
                    }
                    Err(e) => parse_error = Some(e),
                }
                if format == StructuredFormat::Json {
                    match serde_json::from_str::<Value>(&node.body) {
                        Ok(val) => raw_json_value = Some(val),
                        Err(e) => parse_error = Some(e.to_string()),
                    }
                }
            }

            by_path.insert(
                fp.as_str().to_owned(),
                StructuredDocSnapshot {
                    file_path: fp.as_str().to_owned(),
                    doc_node_id: node.id.clone(),
                    format,
                    entries: entries_map,
                    raw_json_value,
                    parse_error,
                },
            );
        } else if node.kind == NodeKind::Asset {
            let fp = node.file_path.as_deref().unwrap_or(&node.name);
            if by_path.contains_key(fp) {
                continue;
            }
            let Some(format) = StructuredFormat::detect(fp, "") else {
                continue;
            };
            if node.blob_ref.is_some() && store.is_none() {
                continue;
            }
            let Ok(bytes) = asset_bytes_with_store(node, store.as_ref(), &codecs) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let mut entries_map = BTreeMap::new();
            let mut parse_error = None;
            match StructuredDataResourceAdapter::parse_entries(format, text) {
                Ok(parsed) => {
                    for e in parsed {
                        entries_map.insert(e.key_path, (e.value_raw, e.value_type));
                    }
                }
                Err(e) => parse_error = Some(e),
            }
            let raw_json_value = if format == StructuredFormat::Json {
                match serde_json::from_str::<Value>(text) {
                    Ok(val) => Some(val),
                    Err(e) => {
                        parse_error = Some(e.to_string());
                        None
                    }
                }
            } else {
                None
            };
            by_path.insert(
                fp.to_string(),
                StructuredDocSnapshot {
                    file_path: fp.to_string(),
                    doc_node_id: node.id.clone(),
                    format,
                    entries: entries_map,
                    raw_json_value,
                    parse_error,
                },
            );
        }
    }

    by_path.into_values().collect()
}

fn normalize_static_value_type(raw: &str) -> &'static str {
    match raw {
        "string" => "string",
        "number" => "number",
        "integer" => "integer",
        "float" => "float",
        "boolean" => "boolean",
        "null" => "null",
        "array" => "array",
        "object" => "object",
        "inline_table" => "inline_table",
        "datetime" => "datetime",
        "empty" => "empty",
        _ => "unknown",
    }
}

pub(crate) fn locale_group_dir(file_path: &str) -> Option<String> {
    let p = Path::new(file_path);
    let parent = p.parent()?.to_str()?;
    if parent.is_empty() {
        return None;
    }
    let has_locale_segment = parent.split('/').any(|seg| {
        matches!(
            seg.to_ascii_lowercase().as_str(),
            "i18n" | "locales" | "locale" | "translations" | "lang"
        )
    });
    if !has_locale_segment {
        return None;
    }
    let file_name = p.file_name()?.to_str()?.to_ascii_lowercase();
    if file_name.ends_with(".schema.json") {
        return None;
    }
    Some(parent.to_string())
}

fn is_preferred_base_locale(file_path: &str) -> bool {
    let stem = Path::new(file_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    matches!(stem.as_deref(), Some("en" | "en-us" | "en_us"))
}

fn locale_groups<'a>(
    docs: &'a [StructuredDocSnapshot],
) -> BTreeMap<String, Vec<&'a StructuredDocSnapshot>> {
    let mut groups: BTreeMap<String, Vec<&'a StructuredDocSnapshot>> = BTreeMap::new();
    for doc in docs {
        if !matches!(doc.format, StructuredFormat::Json | StructuredFormat::Yaml) {
            continue;
        }
        if let Some(dir) = locale_group_dir(&doc.file_path) {
            groups.entry(dir).or_default().push(doc);
        }
    }
    groups.retain(|_, items| items.len() >= 2);
    for items in groups.values_mut() {
        items.sort_by(|a, b| a.file_path.cmp(&b.file_path));
    }
    groups
}

fn pick_canonical_locale<'a>(items: &[&'a StructuredDocSnapshot]) -> &'a StructuredDocSnapshot {
    items
        .iter()
        .copied()
        .find(|d| is_preferred_base_locale(&d.file_path))
        .unwrap_or(items[0])
}

fn locale_schema_signature(dir: &str, base: &StructuredDocSnapshot) -> String {
    let keys: Vec<String> = base
        .entries
        .iter()
        .map(|(k, (_, ty))| format!("{k}:{ty}"))
        .collect();
    format!("locale_parity:{dir}:[{}]", keys.join(","))
}

fn extract_locale_parity_contracts(
    docs: &[StructuredDocSnapshot],
    out: &mut PolyglotResourceLinkResult,
) {
    for (dir, items) in locale_groups(docs) {
        let canonical = pick_canonical_locale(&items);
        let schema_id = format!("res_schema_locale_{}", short_hash("res-locale-v1", &dir));
        let contract = Contract {
            signature: locale_schema_signature(&dir, canonical),
            behavior_tags: vec!["locale_key_parity".to_string(), format!("locale_dir:{dir}")],
            signature_spans: Vec::new(),
        };
        let contract_hash = hash_contract(&contract);
        let summary = format_contract_summary(&contract);
        let schema_node = SemanticNode {
            id: schema_id.clone(),
            module: "__resource_contracts__".into(),
            kind: NodeKind::ResourceSchema,
            name: format!("locale_parity:{dir}"),
            language: "resource_contract".into(),
            file_path: None,
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract,
            body: format!("canonical={}", canonical.file_path),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        out.added_nodes.push(schema_node);
        out.added_edges.push((
            canonical.doc_node_id.clone(),
            Edge {
                to: schema_id.as_str().into(),
                kind: EdgeKind::Implements,
            },
        ));
        for sibling in items {
            if sibling.doc_node_id == canonical.doc_node_id {
                continue;
            }
            out.added_edges.push((
                sibling.doc_node_id.clone(),
                Edge {
                    to: schema_id.as_str().into(),
                    kind: EdgeKind::UsesResource,
                },
            ));
            out.added_assumptions.push((
                sibling.doc_node_id.clone(),
                Assumption::Contract {
                    node_id: schema_id.clone(),
                    expected_contract_hash: contract_hash.clone(),
                    expected_summary: summary.clone(),
                },
            ));
        }
    }
}

pub(crate) fn resolve_relative_resource_path(from_file: &str, relative: &str) -> Option<String> {
    let trimmed = relative.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("tel:")
        || trimmed.starts_with("data:")
        || trimmed.starts_with('#')
    {
        return None;
    }
    let clean = trimmed
        .split(['#', '?'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if clean.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(stripped) = clean.strip_prefix('/') {
        for seg in stripped.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other.to_string()),
            }
        }
    } else {
        if let Some(parent) = Path::new(from_file).parent().and_then(Path::to_str) {
            for seg in parent.split('/') {
                if !seg.is_empty() {
                    parts.push(seg.to_string());
                }
            }
        }
        for seg in clean.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other.to_string()),
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn find_json_schema_path<'a>(
    doc: &StructuredDocSnapshot,
    by_path: &'a BTreeMap<&'a str, &'a StructuredDocSnapshot>,
) -> Option<(String, Option<&'a StructuredDocSnapshot>)> {
    if doc.format != StructuredFormat::Json || doc.file_path.ends_with(".schema.json") {
        return None;
    }
    if let Some(schema_ref) = doc
        .raw_json_value
        .as_ref()
        .and_then(|v| v.get("$schema"))
        .and_then(Value::as_str)
    {
        if let Some(resolved) = resolve_relative_resource_path(&doc.file_path, schema_ref) {
            let target = by_path.get(resolved.as_str()).copied();
            return Some((resolved, target));
        }
        return None;
    }
    let stem = doc.file_path.strip_suffix(".json")?;
    let sibling_schema = format!("{stem}.schema.json");
    by_path
        .get(sibling_schema.as_str())
        .copied()
        .map(|s| (sibling_schema, Some(s)))
}

fn summarize_json_schema_contract(schema_path: &str, schema_val: &Value) -> String {
    let mut parts = Vec::new();
    collect_schema_fields(schema_val, "", &mut parts);
    parts.sort();
    format!("json_schema:{schema_path}:[{}]", parts.join(","))
}

fn collect_schema_fields(schema: &Value, prefix: &str, out: &mut Vec<String>) {
    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (key, prop_schema) in props {
            let path = join_key_path(prefix, key);
            let req = if required.contains(key.as_str()) {
                "!"
            } else {
                "?"
            };
            let ty = prop_schema
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("any");
            out.push(format!("{path}{req}:{ty}"));
            if prop_schema.get("properties").is_some() {
                collect_schema_fields(prop_schema, &path, out);
            }
        }
    }
}

fn extract_json_schema_contracts(
    docs: &[StructuredDocSnapshot],
    out: &mut PolyglotResourceLinkResult,
) {
    let by_path: BTreeMap<&str, &StructuredDocSnapshot> =
        docs.iter().map(|d| (d.file_path.as_str(), d)).collect();
    let mut emitted_schemas = BTreeSet::new();

    for doc in docs {
        let Some((schema_path, Some(schema_doc))) = find_json_schema_path(doc, &by_path) else {
            continue;
        };
        let Some(ref schema_val) = schema_doc.raw_json_value else {
            continue;
        };
        let schema_id = format!(
            "res_schema_json_{}",
            short_hash("res-jschema-v1", &schema_path)
        );
        let contract = Contract {
            signature: summarize_json_schema_contract(&schema_path, schema_val),
            behavior_tags: vec!["json_schema_contract".to_string()],
            signature_spans: Vec::new(),
        };
        let contract_hash = hash_contract(&contract);
        let summary = format_contract_summary(&contract);
        if emitted_schemas.insert(schema_id.clone()) {
            out.added_nodes.push(SemanticNode {
                id: schema_id.clone(),
                module: "__resource_contracts__".into(),
                kind: NodeKind::ResourceSchema,
                name: format!("json_schema:{schema_path}"),
                language: "resource_contract".into(),
                file_path: None,
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: Vec::new(),
                exported: true,
                is_default_export: false,
                contract,
                body: schema_path,
                edges: Vec::new(),
                external_imports: ket_core::SharedExternalImports::empty(),
                symbol_spans: Vec::new(),
                span_indexed: true,
                assumptions: Vec::new(),
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            });
            out.added_edges.push((
                schema_doc.doc_node_id.clone(),
                Edge {
                    to: schema_id.as_str().into(),
                    kind: EdgeKind::Implements,
                },
            ));
        }
        out.added_edges.push((
            doc.doc_node_id.clone(),
            Edge {
                to: schema_id.as_str().into(),
                kind: EdgeKind::UsesResource,
            },
        ));
        out.added_assumptions.push((
            doc.doc_node_id.clone(),
            Assumption::Contract {
                node_id: schema_id,
                expected_contract_hash: contract_hash,
                expected_summary: summary,
            },
        ));
    }
}

fn validate_value_against_schema(
    instance_path: &str,
    schema_path: &str,
    schema: &Value,
    value: &Value,
    key_prefix: &str,
    errors: &mut Vec<String>,
) {
    if let Some(expected_type) = schema.get("type").and_then(Value::as_str) {
        let matches = match expected_type {
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            "null" => value.is_null(),
            _ => true,
        };
        if !matches {
            let loc = if key_prefix.is_empty() {
                "<root>"
            } else {
                key_prefix
            };
            errors.push(format!(
                "{instance_path} key '{loc}' violates {schema_path}: expected type '{expected_type}'"
            ));
            return;
        }
    }

    let Some(obj) = value.as_object() else {
        return;
    };

    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for req in required.iter().filter_map(Value::as_str) {
            if !obj.contains_key(req) {
                let loc = join_key_path(key_prefix, req);
                errors.push(format!(
                    "{instance_path} missing required key '{loc}' declared by {schema_path}"
                ));
            }
        }
    }

    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props {
            if let Some(prop_val) = obj.get(prop_name) {
                let next_prefix = join_key_path(key_prefix, prop_name);
                validate_value_against_schema(
                    instance_path,
                    schema_path,
                    prop_schema,
                    prop_val,
                    &next_prefix,
                    errors,
                );
            }
        }
    }
}

/// Evaluate deterministic structured-data witnesses (sibling locale parity and JSON schema contracts).
pub fn verify_structured_contracts(graph: &SemanticGraph) -> Vec<WitnessResult> {
    let mut results = Vec::new();
    let docs = collect_structured_documents(graph);

    let mut parity_errors = Vec::new();
    for (_, items) in locale_groups(&docs) {
        let canonical = pick_canonical_locale(&items);
        if let Some(ref err) = canonical.parse_error {
            parity_errors.push(format!(
                "Canonical locale '{}' failed to parse: {err}",
                canonical.file_path
            ));
            continue;
        }
        for sibling in items {
            if sibling.file_path == canonical.file_path {
                continue;
            }
            if let Some(ref err) = sibling.parse_error {
                parity_errors.push(format!(
                    "Locale '{}' failed to parse: {err}",
                    sibling.file_path
                ));
                continue;
            }
            let missing: Vec<&str> = canonical
                .entries
                .keys()
                .filter(|k| !sibling.entries.contains_key(*k))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                parity_errors.push(format!(
                    "{} missing key(s) present in {}: {}",
                    sibling.file_path,
                    canonical.file_path,
                    missing.join(", ")
                ));
            }
            let extra: Vec<&str> = sibling
                .entries
                .keys()
                .filter(|k| !canonical.entries.contains_key(*k))
                .map(String::as_str)
                .collect();
            if !extra.is_empty() {
                parity_errors.push(format!(
                    "{} has unexpected key(s) absent from {}: {}",
                    sibling.file_path,
                    canonical.file_path,
                    extra.join(", ")
                ));
            }
            for (k, (_, expected_ty)) in &canonical.entries {
                if let Some((_, actual_ty)) = sibling.entries.get(k) {
                    if actual_ty != expected_ty {
                        parity_errors.push(format!(
                            "{} key '{k}' has type '{actual_ty}', expected '{expected_ty}' from {}",
                            sibling.file_path, canonical.file_path
                        ));
                    }
                }
            }
        }
    }

    if !parity_errors.is_empty() {
        results.push(WitnessResult {
            witness_id: LOCALE_PARITY_WITNESS_ID.to_string(),
            description: "Deterministic sibling locale key-parity witness".to_string(),
            passed: false,
            error: Some(parity_errors.join("; ")),
            sandbox: None,
            counterexample: None,
        });
    }

    let by_path: BTreeMap<&str, &StructuredDocSnapshot> =
        docs.iter().map(|d| (d.file_path.as_str(), d)).collect();
    let mut schema_errors = Vec::new();
    for doc in &docs {
        if let Some((schema_path, target)) = find_json_schema_path(doc, &by_path) {
            match target {
                None => {
                    schema_errors.push(format!(
                        "{} references missing local JSON schema '{schema_path}'",
                        doc.file_path
                    ));
                }
                Some(schema_doc) => {
                    if let (Some(schema_val), Some(instance_val)) = (
                        schema_doc.raw_json_value.as_ref(),
                        doc.raw_json_value.as_ref(),
                    ) {
                        validate_value_against_schema(
                            &doc.file_path,
                            &schema_path,
                            schema_val,
                            instance_val,
                            "",
                            &mut schema_errors,
                        );
                    } else if let Some(ref err) = doc.parse_error {
                        schema_errors.push(format!("{} failed to parse: {err}", doc.file_path));
                    } else if let Some(ref err) = schema_doc.parse_error {
                        schema_errors.push(format!(
                            "Schema {} failed to parse: {err}",
                            schema_doc.file_path
                        ));
                    }
                }
            }
        } else if doc.format == StructuredFormat::Json && doc.parse_error.is_some() {
            if let Some(ref err) = doc.parse_error {
                if graph
                    .get_node(&doc.doc_node_id)
                    .is_some_and(|n| n.kind == NodeKind::ResourceDocument)
                {
                    schema_errors.push(format!("{} invalid JSON: {err}", doc.file_path));
                }
            }
        }
    }

    if !schema_errors.is_empty() {
        results.push(WitnessResult {
            witness_id: SCHEMA_CONTRACT_WITNESS_ID.to_string(),
            description: "Deterministic JSON schema and structured key contract witness".to_string(),
            passed: false,
            error: Some(schema_errors.join("; ")),
            sandbox: None,
            counterexample: None,
        });
    }

    results
}
