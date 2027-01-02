//! Sandboxed resource protocol. The worker proposes partitions, never graph mutations.
use super::{ExternalPluginAdapter, V2};
use crate::resource::{
    OpaqueBlobResourceAdapter, ProjectedResource, ResourceAdapter, ResourceBindResult,
    ResourceDiffSummary, ResourceIngestInput, ResourceIngestOutput,
};
use crate::{
    ChunkStore, MarkdownProseResourceAdapter, PolyglotResourceLinkResult, StorageCodec,
    StorageCodecRegistry, StructuredDataResourceAdapter,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ket_core::{Edge, EdgeKind, GraphOp, NodeKind, SemanticGraph, SemanticNode, WitnessResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
};

mod assets;
mod codec;
mod hints;
pub(crate) mod raster;
mod schema;
pub use assets::plan_media_moves;
pub use raster::tile_preview;
pub(crate) mod deflate;

/// Signed capability for the existing host-decodable structured and prose layouts.
pub const LAYOUT: &str = "resource.layout";

fn decoder(id: &str) -> Option<&'static dyn ResourceAdapter> {
    static STRUCTURED: StructuredDataResourceAdapter =
        StructuredDataResourceAdapter::with_blob_offload_threshold(
            crate::resource_structured::STRUCTURED_BLOB_OFFLOAD_THRESHOLD,
        );
    match id {
        "structured" => Some(&STRUCTURED),
        "markdown" => Some(&MarkdownProseResourceAdapter),
        _ => None,
    }
}

/// Hard bounds per operation, shared across both sides of a diff.
pub const MAX_READ: usize = 65536;
pub const MAX_READS: usize = 16;
pub const MAX_PARTS: usize = 4096;
pub const PREFIX: &str = "resource:plugin/";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Capabilities {
    pub semantic_schema: u32,
    pub storage_version: u32,
    pub operations: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    input: usize,
    offset: usize,
    length: usize,
}

#[derive(Clone, Debug)]
pub struct Handler {
    id: String,
    worker: Arc<ExternalPluginAdapter>,
    caps: Capabilities,
}

pub fn identity(id: &str, schema: u32) -> String {
    format!("plugin/{id}/{schema}")
}

pub(crate) fn valid_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

impl Handler {
    pub fn new(
        worker: ExternalPluginAdapter,
        schema: u32,
        storage: u32,
        grants: &BTreeSet<String>,
    ) -> Result<Self, String> {
        let reply = if grants.contains(LAYOUT) && worker.capabilities.get().is_none() {
            let (response, telemetry) = worker.session.invoke(
                &worker,
                "plugin/capabilities",
                &json!({}),
                &worker.sandbox_policy,
            )?;
            if !telemetry.violations.is_empty() {
                return Err("Resource sandbox violation".into());
            }
            worker.accept_capabilities(response)?
        } else {
            worker.capabilities()?
        };
        let mut caps = reply.resource.ok_or("Missing resource capabilities")?;
        if reply.protocol != V2
            || schema == 0
            || caps.semantic_schema != schema
            || caps.storage_version != storage
            || !valid_key(&reply.id)
            || reply.id.contains('/')
        {
            return Err("Resource protocol or schema mismatch. Restore the pinned package or migrate explicitly".into());
        }
        let id = if grants.contains(LAYOUT) {
            let adapter = decoder(&reply.id).ok_or("Unknown resource layout")?;
            if !grants.contains("resource")
                || schema != 1
                || !caps.operations.contains("layout")
                || !caps.operations.contains("ingest")
                || !caps.operations.contains("bind")
                || worker
                    .pin()
                    .extensions
                    .iter()
                    .any(|ext| !adapter.extensions().contains(&ext.as_str()))
            {
                return Err("Incompatible resource layout".into());
            }
            reply.id
        } else {
            if caps.operations.contains("layout") {
                return Err("Unsigned resource layout".into());
            }
            identity(&reply.id, schema)
        };
        caps.operations.retain(|op| match op.as_str() {
            "decompose" | "storageHints" => grants.contains("codec") && storage == 1,
            "batch" => true,
            "inspect" | "diff" => {
                grants.contains("resource") || grants.contains(&format!("resource.{op}"))
            }
            "ingest" | "bind" | "contracts" | "project" | "verify" => grants.contains("resource"),
            _ => false,
        });
        if caps.operations.iter().all(|op| op == "batch") {
            return Err("No negotiated resource operations".into());
        }
        Ok(Self {
            id,
            worker: Arc::new(worker),
            caps,
        })
    }

    pub fn supports(&self, op: &str) -> bool {
        self.caps.operations.contains(op)
    }

    pub(crate) fn records<T: serde::de::DeserializeOwned>(
        &self,
        op: &str,
        path: &str,
        text: &str,
    ) -> Result<Vec<T>, String> {
        ket_core::validate_relative_path(path)?;
        let lower = path.to_ascii_lowercase();
        if !self
            .worker
            .pin()
            .extensions
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            return Err(format!("Unassigned layout extension for {path}"));
        }
        if !self.supports(op) || text.len() > MAX_READ * MAX_READS {
            return Err(format!("Unsupported or oversized resource {path}"));
        }
        let ranges: Vec<_> = text
            .as_bytes()
            .chunks(MAX_READ)
            .enumerate()
            .map(|(i, chunk)| {
                json!({
                    "read":{"input":0,"offset":i*MAX_READ,"length":chunk.len()},
                    "base64":STANDARD.encode(chunk)
                })
            })
            .collect();
        let params = json!({"path":path,"sizes":[text.len()],"ranges":ranges});
        let (reply, telemetry) =
            self.worker
                .invoke_rpc(&format!("resource/{op}"), &params, None)?;
        if !telemetry.violations.is_empty() || reply.as_array().is_none_or(|a| a.len() > MAX_PARTS)
        {
            return Err("Invalid resource layout response".into());
        }
        serde_json::from_value(reply).map_err(|e| e.to_string())
    }

    fn call(&self, op: &str, path: &str, inputs: &[&[u8]]) -> Result<Value, String> {
        let sizes: Vec<_> = inputs.iter().map(|b| b.len()).collect();
        self.request(
            op,
            path,
            &sizes,
            (op == "decompose" && sizes[0] > MAX_READ * MAX_READS)
                .then(|| crate::sha512_hex(inputs[0])),
            |r| Ok(STANDARD.encode(&inputs[r.input][r.offset..r.offset + r.length])),
        )
    }

    fn request(
        &self,
        op: &str,
        path: &str,
        sizes: &[usize],
        digest: Option<String>,
        mut read_range: impl FnMut(&Read) -> Result<String, String>,
    ) -> Result<Value, String> {
        if !self.supports(op) {
            return Err(format!("{} does not support {op}", self.id));
        }
        let started = std::time::Instant::now();
        let mut params = json!({"path":path,"sizes":sizes,"ranges":[]});
        if let Some(digest) = digest {
            params["sha512"] = json!(digest);
        }
        if self.supports("batch") {
            let mut ranges = Vec::new();
            for (input, &size) in sizes.iter().enumerate() {
                for offset in (0..size).step_by(MAX_READ) {
                    if ranges.len() == MAX_READS {
                        return Err("Resource read budget exceeded".into());
                    }
                    let length = MAX_READ.min(size - offset);
                    let data = read_range(&Read {
                        input,
                        offset,
                        length,
                    })?;
                    ranges.push(json!({"read":{"input":input,"offset":offset,"length":length},"base64":data}));
                }
            }
            params["ranges"] = Value::Array(ranges);
        }
        for round in 0..=MAX_READS {
            let (reply, telemetry) =
                self.worker
                    .invoke_rpc(&format!("resource/{op}"), &params, None)?;
            if started.elapsed() > self.worker.sandbox_policy.timeout {
                return Err("Resource operation timed out".into());
            }
            if !telemetry.violations.is_empty() {
                return Err("Resource sandbox violation".into());
            }
            let Some(read) = reply.get("read") else {
                return Ok(reply);
            };
            let r: Read = serde_json::from_value(read.clone()).map_err(|e| e.to_string())?;
            if self.supports("batch") || round == MAX_READS || r.length == 0 || r.length > MAX_READ
            {
                return Err("Resource read budget exceeded".into());
            }
            let end = r
                .offset
                .checked_add(r.length)
                .ok_or("Resource range overflow")?;
            if sizes.get(r.input).is_none_or(|size| end > *size) {
                return Err("Resource read outside input".into());
            }
            let encoded = read_range(&r)?;
            params["ranges"]
                .as_array_mut()
                .unwrap()
                .push(json!({"read":read,"base64":encoded}));
        }
        Err("Resource read budget exceeded".into())
    }

    /// A caller supplies already authorized, open files. The worker sees no local handles.
    pub fn summarize_files(&self, path: &str, files: [std::fs::File; 2]) -> Result<String, String> {
        Self::summary(&self.request_files("diff", path, files)?)
    }

    pub fn inspect_file(&self, path: &str, file: std::fs::File) -> Result<Value, String> {
        self.request_files("inspect", path, [file])
    }

    fn request_files<const N: usize>(
        &self,
        op: &str,
        path: &str,
        mut files: [std::fs::File; N],
    ) -> Result<Value, String> {
        use std::io::{Read as _, Seek, SeekFrom};
        let sizes = files
            .iter()
            .map(|f| {
                f.metadata()
                    .map_err(|e| e.to_string())
                    .and_then(|m| usize::try_from(m.len()).map_err(|e| e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.request(op, path, &sizes, None, |r| {
            let file = &mut files[r.input];
            let mut data = vec![0; r.length];
            file.seek(SeekFrom::Start(r.offset as u64))
                .and_then(|_| file.read_exact(&mut data))
                .map_err(|e| e.to_string())?;
            Ok(STANDARD.encode(data))
        })
    }

    pub fn inspect(&self, path: &str, bytes: &[u8]) -> Result<Value, String> {
        self.call("inspect", path, &[bytes])
    }

    pub fn summarize(&self, path: &str, before: &[u8], after: &[u8]) -> Result<String, String> {
        Self::summary(&self.call("diff", path, &[before, after])?)
    }
    fn summary(reply: &Value) -> Result<String, String> {
        reply["summary"]
            .as_str()
            .filter(|s| valid_key(s))
            .map(str::to_owned)
            .ok_or_else(|| "Invalid resource summary".into())
    }

    fn partition(
        &self,
        graph: Option<&SemanticGraph>,
        op: &str,
        input: &ResourceIngestInput<'_>,
    ) -> Result<ResourceIngestOutput, String> {
        let path = input.relative_path;
        ket_core::validate_relative_path(path)?;
        let bytes = input.bytes;
        let result: Partition =
            serde_json::from_value(self.call(op, path, &[bytes])?).map_err(|e| e.to_string())?;
        let links: Vec<Link> = if self.supports("contracts") {
            serde_json::from_value(self.call("contracts", path, &[bytes])?["links"].clone())
                .map_err(|e| e.to_string())?
        } else {
            vec![]
        };
        self.assemble(
            path,
            bytes.len(),
            result,
            links,
            Some(input),
            |offset, part| {
                let key = &part.key;
                let slice = bytes.get(offset..part.end).ok_or("Invalid entity range")?;
                let node = if let Some(store) = input.chunk_store {
                    let parent = graph
                        .and_then(|g| g.get_node(&node_id(&self.id, path, key)))
                        .and_then(|n| n.blob_ref.as_deref());
                    if let Some(blob) = parent.filter(|p| p.sha512 == crate::sha512_hex(slice)) {
                        crate::asset_node_from_blob_ref(None, path, blob.clone())
                    } else if part.blob {
                        let blob = store.ingest_bytes(
                            slice,
                            &crate::infer_media_type(path, slice),
                            Some(path),
                            None,
                            input.codec_registry,
                        )?;
                        crate::asset_node_from_blob_ref(None, path, blob)
                    } else if self.supports("storageHints") {
                        let mut codecs = StorageCodecRegistry::default();
                        codecs.register_codec(Arc::new(hints::Hints {
                            stride: part.stride,
                            width: part.width,
                        }));
                        let blob = store.ingest_bytes(
                            slice,
                            input.media_type,
                            Some(path),
                            parent,
                            &codecs,
                        )?;
                        crate::asset_node_from_blob_ref(None, path, blob)
                    } else {
                        crate::try_asset_node_with_store(
                            path,
                            slice,
                            store,
                            None,
                            input.codec_registry,
                        )?
                    }
                } else {
                    if part.blob || crate::is_binary_or_large_asset(slice) {
                        return Err("Resource requires a chunk store".into());
                    }
                    crate::try_asset_node(path, slice)?
                };
                Ok(node)
            },
        )
    }

    pub(crate) fn ingest_open_file(
        &self,
        path: &str,
        mut file: std::fs::File,
        media: &str,
        store: &ChunkStore,
    ) -> Result<ResourceIngestOutput, String> {
        use std::io::{Seek as _, SeekFrom};
        ket_core::validate_relative_path(path)?;
        let len = file.metadata().map_err(|e| e.to_string())?.len() as usize;
        let result: Partition = serde_json::from_value(self.request_files(
            "ingest",
            path,
            [file.try_clone().map_err(|e| e.to_string())?],
        )?)
        .map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut reader = std::io::BufReader::new(file);
        self.assemble(path, len, result, vec![], None, |offset, part| {
            let blob = hints::stream(&mut reader, store, media, part.end - offset, part.stride)?;
            Ok(crate::asset_node_from_blob_ref(None, path, blob))
        })
    }

    fn assemble(
        &self,
        path: &str,
        len: usize,
        result: Partition,
        links: Vec<Link>,
        input: Option<&ResourceIngestInput<'_>>,
        mut build: impl FnMut(usize, &Part) -> Result<SemanticNode, String>,
    ) -> Result<ResourceIngestOutput, String> {
        if result.parts.len() + result.schema.len() > MAX_PARTS {
            return Err("Too many entities".into());
        }
        let mut names = BTreeSet::new();
        let mut offset = 0;
        let mut nodes = Vec::new();
        let mut layout = Vec::new();
        for part in result.parts {
            let key = part.key.clone();
            if !valid_key(&key)
                || !names.insert(key.clone())
                || part.end <= offset
                || part.end > len
            {
                return Err("Invalid entity key or boundary".into());
            }
            let mut node = build(offset, &part)?;
            offset = part.end;
            assign(&mut node, &self.id, path, &key, NodeKind::ResourceEntry);
            nodes.push(node);
            layout.push(key);
        }
        let raster = if let Some(name) = result.raster {
            if offset != 0 || !self.supports("ingest") {
                return Err("Invalid raster partition".into());
            }
            let (recipe, leaves) = raster::split(
                &self.id,
                input.ok_or("Raster requires in-memory input")?,
                name,
            )?;
            layout = leaves.iter().map(|n| n.name.clone()).collect();
            nodes = leaves;
            offset = len;
            Some(recipe)
        } else {
            None
        };
        if offset != len {
            return Err("Incomplete resource partition".into());
        }
        let mut schema = vec![];
        for (name, signature) in result.schema {
            if !valid_key(&name)
                || !names.insert(name.clone())
                || signature.is_empty()
                || signature.len() > 8192
                || signature.contains('\0')
            {
                return Err("Invalid schema entry".into());
            }
            let mut node = crate::try_asset_node(path, signature.as_bytes())?;
            assign(&mut node, &self.id, path, &name, NodeKind::ResourceEntry);
            node.contract.signature = format!("{}:{name}:{signature}", self.id);
            schema.push(name);
            nodes.push(node);
        }
        let doc = Layout {
            schema,
            keys: layout,
            rgba_v1: raster,
            links,
        };
        doc.validate()?;
        let mut node =
            crate::try_asset_node(path, &serde_json::to_vec(&doc).map_err(|e| e.to_string())?)?;
        if node.blob_ref.is_some() {
            return Err("Oversized resource layout".into());
        }
        assign(&mut node, &self.id, path, "", NodeKind::ResourceDocument);
        if let Some(raster) = &doc.rgba_v1 {
            node.contract.behavior_tags.extend(raster.tags());
        }
        for (k, v) in result.metadata {
            let tag = format!("metadata:{k}:{v}");
            if !valid_key(&tag) || node.contract.behavior_tags.len() > 16 {
                return Err("Invalid resource metadata".into());
            }
            node.contract.behavior_tags.push(tag);
        }
        nodes.push(node);
        for n in &nodes {
            ket_core::validate_node_paths(n)?;
        }
        Ok(ResourceIngestOutput {
            adapter_id: self.id.clone(),
            nodes,
            ..Default::default()
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    #[serde(default)]
    schema: BTreeMap<String, String>,
    parts: Vec<Part>,
    raster: Option<String>,
    #[serde(default)]
    metadata: BTreeMap<String, Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    #[serde(default)]
    stride: usize,
    #[serde(default)]
    width: usize,
    key: String,
    end: usize,
    #[serde(default)]
    blob: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    schema: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rgba_v1: Option<raster::Raster>,
    keys: Vec<String>,
    links: Vec<Link>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Link {
    from: String,
    path: String,
    key: String,
    relation: String,
}

impl Layout {
    fn validate(&self) -> Result<(), String> {
        let names: BTreeSet<_> = self.keys.iter().chain(&self.schema).collect();
        if names.len() > MAX_PARTS
            || self.links.len() > MAX_PARTS
            || names.len() != self.keys.len() + self.schema.len()
            || names.iter().any(|k| !valid_key(k))
        {
            return Err("Invalid resource layout".into());
        }
        for link in &self.links {
            ket_core::validate_relative_path(&link.path)?;
            if !names.contains(&link.from) || !valid_key(&link.key) || !valid_key(&link.relation) {
                return Err("Invalid resource relationship".into());
            }
        }
        Ok(())
    }
}

fn node_id(id: &str, path: &str, key: &str) -> String {
    format!(
        "resource_{}",
        crate::sha512_hex(format!("ket.resource/v1\0{id}\0{path}\0{key}").as_bytes())
    )
}
fn assign(n: &mut SemanticNode, id: &str, path: &str, key: &str, kind: NodeKind) {
    n.id = node_id(id, path, key);
    n.module = format!("{id}/{path}").into();
    n.language = crate::resource_language_for_adapter(id).into();
    n.kind = kind;
    n.name = if key.is_empty() {
        path.into()
    } else {
        key.into()
    };
    n.contract.signature = format!("{id}:{}", n.id);
    n.contract.behavior_tags = vec![id.into()];
}

/// A promoted document keeps its original opaque root across subsequent handler changes.
fn origin<'a>(root: &'a SemanticNode, path: &'a str) -> &'a str {
    if root.language == "resource:plugin/media/1" {
        root.previous_names.first().map_or(path, String::as_str)
    } else {
        path
    }
}

fn document<'a>(graph: &'a SemanticGraph, id: &str, path: &str) -> Option<&'a SemanticNode> {
    let language = crate::resource_language_for_adapter(id);
    let mut found = graph.find_by_name(path).into_iter().filter(|n| {
        n.kind == NodeKind::ResourceDocument
            && n.language == language
            && n.file_path.as_deref() == Some(path)
    });
    let root = found.next()?;
    (found.next().is_none()
        && (root.id == node_id(id, origin(root, path), "") || root.id.starts_with("asset_")))
    .then_some(root)
}

fn retain_root(graph: &SemanticGraph, id: &str, path: &str, parsed: &mut ResourceIngestOutput) {
    if let Some(root) = document(graph, id, path) {
        for n in &mut parsed.nodes {
            if n.kind == NodeKind::ResourceDocument {
                n.id.clone_from(&root.id);
                n.previous_names.clone_from(&root.previous_names);
                if origin(root, path) != path {
                    n.contract.signature.clone_from(&root.contract.signature);
                }
            } else if origin(root, path) != path {
                n.id = node_id(id, origin(root, path), &n.name);
                n.contract.signature = format!("{id}:{}", n.id);
            }
        }
    }
}

fn layout(node: &SemanticNode) -> Result<Layout, String> {
    let doc: Layout = serde_json::from_str(&node.body).map_err(|e| e.to_string())?;
    doc.validate()?;
    Ok(doc)
}

/// Reconstruct from standard chunks and inline text, including on machines without a worker.
pub fn restore(
    graph: &SemanticGraph,
    id: &str,
    path: &str,
    store: Option<&ChunkStore>,
    codecs: &StorageCodecRegistry,
) -> Result<ProjectedResource, String> {
    let language = crate::resource_language_for_adapter(id);
    let root = document(graph, id, path).ok_or("Missing resource root")?;
    let get = |key: &str, kind: NodeKind| {
        (if key.is_empty() {
            document(graph, id, path)
        } else {
            graph.get_node(&node_id(id, origin(root, path), key))
        })
        .filter(|n| {
            n.language == language
                && n.file_path.as_deref() == Some(path)
                && n.kind == kind
                && (key.is_empty() || n.name == key)
        })
        .ok_or_else(|| format!("Missing or invalid resource entity {path}#{key}"))
    };
    let doc = layout(get("", NodeKind::ResourceDocument)?)?;
    let bytes = if let Some(raster) = doc.rgba_v1 {
        raster.restore(&doc.keys, |key| {
            store
                .ok_or("Missing store")?
                .reconstruct_blob_with_registry(
                    get(key, NodeKind::ResourceEntry)?
                        .blob_ref
                        .as_ref()
                        .ok_or("Missing raster leaf")?,
                    codecs,
                )
        })?
    } else {
        let mut bytes = Vec::new();
        for key in doc.keys {
            let node = get(&key, NodeKind::ResourceEntry)?;
            if let Some(blob) = &node.blob_ref {
                bytes.extend(
                    store
                        .ok_or("Missing chunk store")?
                        .reconstruct_blob_with_registry(blob, codecs)?,
                );
            } else {
                bytes.extend(node.body.as_bytes());
            }
        }
        bytes
    };
    Ok(ProjectedResource {
        file_path: path.into(),
        media_type: crate::infer_media_type(path, &bytes),
        bytes,
        blob_ref: None,
    })
}

/// Resolve only named resource entities. The host owns edge kinds and expected hashes.
pub fn contracts(
    graph: &SemanticGraph,
    owner: Option<&str>,
) -> Result<PolyglotResourceLinkResult, String> {
    let mut out = PolyglotResourceLinkResult::default();
    if owner.is_none() {
        assets::link(graph, &mut out)?;
    }
    for node in graph
        .nodes
        .values()
        .filter(|n| n.kind == NodeKind::ResourceDocument && n.language.starts_with(PREFIX))
    {
        let id = crate::adapter_id_from_language(&node.language).unwrap();
        if owner.is_some_and(|o| o != id) {
            continue;
        }
        let path = node.file_path.as_deref().ok_or("Missing document path")?;
        ket_core::validate_node_paths(node)?;
        if document(graph, id, path) != Some(node) || node.name != path {
            return Err("Invalid resource document identity".into());
        }
        let doc = layout(node)?;
        for key in doc.keys.iter().chain(&doc.schema) {
            let entity = graph
                .get_node(&node_id(id, origin(node, path), key))
                .ok_or("Missing resource entity")?;
            if entity.kind != NodeKind::ResourceEntry
                || entity.name != *key
                || entity.language != node.language
                || entity.file_path != node.file_path
                || entity.is_confidential()
            {
                return Err("Invalid resource entity identity".into());
            }
        }
        for caller in graph.nodes.values().filter(|n| {
            !doc.schema.is_empty()
                && !n.is_confidential()
                && !n.kind.is_resource_semantic()
                && !n.kind.is_secret()
                && n.kind != NodeKind::Asset
                && n.body
                    .split(['\'', '"', '`'])
                    .any(|s| s.trim_start_matches("./") == path)
        }) {
            for key in &doc.schema {
                let label = key.rsplit(['.', ':']).next().unwrap_or(key);
                if caller
                    .body
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|word| word == label)
                    || caller.body.split(['\'', '"', '`']).any(|s| s == key)
                {
                    let target = node_id(id, path, key);
                    out.added_assumptions
                        .push((caller.id.clone(), graph.assume_contract(&target)?));
                    out.added_edges.push((
                        caller.id.clone(),
                        Edge {
                            to: target.into(),
                            kind: EdgeKind::UsesResource,
                        },
                    ));
                }
            }
        }
        for link in doc.links {
            let from = node_id(id, path, &link.from);
            let mut targets = graph.nodes.values().filter(|n| {
                n.kind.is_resource_semantic()
                    && n.file_path.as_deref() == Some(link.path.as_str())
                    && n.name == link.key
                    && !n.is_confidential()
            });
            let target = targets.next().ok_or_else(|| {
                format!(
                    "Unresolved {id}:{} {}#{}",
                    link.relation, link.path, link.key
                )
            })?;
            if targets.next().is_some() {
                return Err("Ambiguous resource relationship".into());
            }
            out.added_edges.push((
                from.clone(),
                Edge {
                    to: target.id.as_str().into(),
                    kind: EdgeKind::UsesResource,
                },
            ));
            out.added_assumptions
                .push((from, graph.assume_contract(&target.id)?));
        }
    }
    Ok(out)
}

impl Handler {
    fn check(&self, graph: &SemanticGraph) -> Result<(), String> {
        if !self.supports("ingest") {
            return Err("Restore the semantic resource handler with ket plugin sync".into());
        }
        contracts(graph, Some(&self.id))?;
        assets::verify_links(graph)?;
        let store = graph.store_root().map(ChunkStore::open_readonly);
        let codecs = StorageCodecRegistry::default();
        let language = crate::resource_language_for_adapter(&self.id);
        let paths: BTreeSet<_> = graph
            .nodes
            .values()
            .filter(|n| n.language == language)
            .map(|n| n.file_path.as_deref().ok_or("Missing resource path"))
            .collect::<Result<_, _>>()?;
        for path in paths {
            let file = restore(graph, &self.id, path, store.as_ref(), &codecs)?;
            assets::verify_rules(self, graph, path, &file.bytes)?;
            if self.supports("verify")
                && self.call("verify", path, &[&file.bytes])?["passed"] != true
            {
                return Err(format!("{} rejected {path}", self.id));
            }
            {
                let mut parsed = self.partition(
                    Some(graph),
                    "ingest",
                    &ResourceIngestInput {
                        relative_path: path,
                        bytes: &file.bytes,
                        media_type: &file.media_type,
                        chunk_store: store.as_ref(),
                        codec_registry: &codecs,
                    },
                )?;
                retain_root(graph, &self.id, path, &mut parsed);
                if parsed.nodes.len()
                    != graph
                        .nodes
                        .values()
                        .filter(|n| n.file_path.as_deref() == Some(path) && n.language == language)
                        .count()
                    || parsed.nodes.iter().any(|n| {
                        graph.get_node(&n.id).is_none_or(|old| {
                            old.name != n.name
                                || old.contract != n.contract
                                || old.body != n.body
                                || old.blob_ref.as_ref().map(|b| &b.sha512)
                                    != n.blob_ref.as_ref().map(|b| &b.sha512)
                        })
                    })
                {
                    return Err(format!(
                        "Resource representation changed for {path}. Explicit migration required"
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn witness(id: &str, result: Result<(), String>) -> WitnessResult {
    WitnessResult {
        witness_id: format!("{id}:resource"),
        description: format!("Validate {id} entities and relationships"),
        passed: result.is_ok(),
        error: result.err(),
        sandbox: None,
        counterexample: None,
    }
}

impl ResourceAdapter for Handler {
    fn id(&self) -> &str {
        &self.id
    }
    fn media_types(&self) -> Vec<&str> {
        vec![]
    }
    fn extensions(&self) -> Vec<&str> {
        self.worker
            .pin()
            .extensions
            .iter()
            .map(String::as_str)
            .collect()
    }
    fn storage_codec(&self) -> Option<Arc<dyn StorageCodec>> {
        self.supports("decompose")
            .then(|| Arc::new(codec::Encoder(self.clone())) as Arc<dyn StorageCodec>)
    }
    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        if !self.supports("ingest") {
            return OpaqueBlobResourceAdapter.ingest(input);
        }
        match self.id.as_str() {
            "structured" => StructuredDataResourceAdapter::default().ingest_with(Some(self), input),
            "markdown" => MarkdownProseResourceAdapter::ingest_with(Some(self), input),
            _ => self.partition(None, "ingest", input),
        }
    }
    fn project(
        &self,
        graph: &SemanticGraph,
        path: &str,
        store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        if let Some(adapter) = decoder(&self.id) {
            return adapter.project(graph, path, store, codecs);
        }
        let file = restore(graph, &self.id, path, store, codecs)?;
        if self.supports("project") {
            let reply = self.call("project", path, &[&file.bytes])?;
            if reply["sha512"] != crate::sha512_hex(&file.bytes)
                || reply["length"] != file.bytes.len()
            {
                return Err("Resource projection mismatch".into());
            }
        }
        Ok(Some(file))
    }
    fn extract_contracts(
        &self,
        graph: &SemanticGraph,
    ) -> Result<PolyglotResourceLinkResult, String> {
        if let Some(adapter) = decoder(&self.id) {
            return adapter.extract_contracts(graph);
        }
        contracts(graph, Some(&self.id))
    }
    fn verify(&self, graph: &SemanticGraph) -> Vec<WitnessResult> {
        if let Some(adapter) = decoder(&self.id) {
            return adapter.verify(graph);
        }
        vec![witness(&self.id, self.check(graph))]
    }
    fn context_relationships(
        &self,
        graph: &SemanticGraph,
        view: &ket_core::AssetNodeView<'_>,
        max_candidates: usize,
    ) -> Vec<ket_core::ResourceRelationCandidate> {
        if let Some(adapter) = decoder(&self.id) {
            return adapter.context_relationships(graph, view, max_candidates);
        }
        ket_core::FallbackAssetRelationshipProvider::collect_indexed_candidates(
            graph,
            view,
            max_candidates,
        )
    }
    fn diff_summary(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        path: &str,
    ) -> Result<ResourceDiffSummary, String> {
        if let Some(adapter) = decoder(&self.id) {
            return adapter.diff_summary(before, after, path);
        }
        if let Some(summary) = self.schema_diff(before, after, path)? {
            return Ok(summary);
        }
        if !self.supports("diff")
            && matches!(self.id.as_str(), "plugin/media/1" | "plugin/vector/1")
        {
            return Ok(assets::diff(&self.id, path, before, after));
        }
        let bytes = |g: &SemanticGraph| {
            let store = g.store_root().map(ChunkStore::open_readonly);
            let codecs = StorageCodecRegistry::default();
            if let Some(n) = g.find_asset_by_path(path) {
                crate::asset_bytes_with_store(n, store.as_ref(), &codecs)
            } else if document(g, &self.id, path).is_some() {
                restore(g, &self.id, path, store.as_ref(), &codecs).map(|f| f.bytes)
            } else {
                Ok(vec![])
            }
        };
        let a = bytes(before)?;
        let b = bytes(after)?;
        Ok(ResourceDiffSummary {
            file_path: path.into(),
            adapter_id: self.id.clone(),
            modified: if a == b { vec![] } else { vec![path.into()] },
            summary: self.summarize(path, &a, &b)?,
            ..Default::default()
        })
    }
    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        path: &str,
        bytes: &[u8],
        store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        if !self.supports("ingest") {
            return OpaqueBlobResourceAdapter.bind_edit(graph, path, bytes, store, codecs);
        }
        match self.id.as_str() {
            "structured" => {
                return StructuredDataResourceAdapter::default().bind_with(
                    Some(self),
                    graph,
                    path,
                    bytes,
                    store,
                    codecs,
                )
            }
            "markdown" => {
                return MarkdownProseResourceAdapter::bind_with(
                    Some(self),
                    graph,
                    path,
                    bytes,
                    store,
                    codecs,
                )
            }
            _ => {}
        }
        let language = crate::resource_language_for_adapter(&self.id);
        let mut old = BTreeMap::new();
        for n in graph
            .nodes
            .values()
            .filter(|n| n.file_path.as_deref() == Some(path))
        {
            if n.language != language || !n.kind.is_resource_semantic() {
                return Err("Explicit resource migration required".into());
            }
            old.insert(n.id.clone(), n);
        }
        if old.is_empty() && !self.supports("ingest") {
            return OpaqueBlobResourceAdapter.bind_edit(graph, path, bytes, store, codecs);
        }
        let input = ResourceIngestInput {
            relative_path: path,
            bytes,
            media_type: &crate::infer_media_type(path, bytes),
            chunk_store: store,
            codec_registry: codecs,
        };
        if !old.is_empty() {
            let current = restore(graph, &self.id, path, store, codecs)?;
            let mut original = self.partition(
                Some(graph),
                "ingest",
                &ResourceIngestInput {
                    bytes: &current.bytes,
                    ..input
                },
            )?;
            retain_root(graph, &self.id, path, &mut original);
            if original.nodes.len() != old.len()
                || original.nodes.iter().any(|n| {
                    old.get(&n.id)
                        .is_none_or(|prev| prev.body != n.body || prev.contract != n.contract)
                })
            {
                return Err(
                    "Handler changed the stored representation. Explicit migration required".into(),
                );
            }
        }
        let old_schema = old
            .values()
            .find(|n| n.kind == NodeKind::ResourceDocument)
            .map(|n| layout(n))
            .transpose()?
            .map_or_default(|d| d.schema);
        let mut parsed = self.partition(
            Some(graph),
            if old.is_empty() { "ingest" } else { "bind" },
            &input,
        )?;
        retain_root(graph, &self.id, path, &mut parsed);
        let new_schema = layout(parsed.nodes.last().ok_or("Missing document")?)?.schema;
        let mut candidate = graph.clone();
        let mut ops = vec![];
        let mut diff = ResourceDiffSummary {
            file_path: path.into(),
            adapter_id: self.id.clone(),
            summary: format!("Updated {path}"),
            ..Default::default()
        };
        for node in parsed.nodes {
            candidate.upsert_node(node.clone());
            if let Some(prev) = old.remove(&node.id) {
                if prev.kind != node.kind
                    || prev.name != node.name
                    || (prev.contract.signature != node.contract.signature
                        && !(old_schema.contains(&node.name) && new_schema.contains(&node.name)))
                {
                    return Err("Explicit resource migration required".into());
                }
                if prev.contract != node.contract {
                    if new_schema.contains(&node.name) {
                        diff.modified
                            .push(format!("{}: {} -> {}", node.name, prev.body, node.body));
                    } else {
                        diff.modified.push(node.name);
                    }
                    ops.push(GraphOp::ChangeContract {
                        node_id: node.id,
                        new_contract: node.contract,
                        new_body: node.body,
                        new_edges: vec![],
                        new_symbol_spans: Some(vec![]),
                        new_blob_ref: node.blob_ref.map(|b| *b),
                    });
                } else if prev.body != node.body || prev.blob_ref != node.blob_ref {
                    diff.modified.push(node.name);
                    ops.push(GraphOp::MutateBody {
                        node_id: node.id,
                        new_body: node.body,
                        new_edges: vec![],
                        new_symbol_spans: Some(vec![]),
                        new_blob_ref: node.blob_ref.map(|b| *b),
                    });
                }
            } else {
                if graph.get_node(&node.id).is_some() || graph.is_tombstoned(&node.id) {
                    return Err("Resource identity collision".into());
                }
                diff.added.push(node.name.clone());
                ops.push(GraphOp::AddNode { node });
            }
        }
        for (node_id, n) in old {
            candidate.remove_node(&node_id);
            diff.removed.push(n.name.clone());
            ops.push(GraphOp::RemoveNode { node_id });
        }
        if self
            .project(&candidate, path, store, codecs)?
            .is_none_or(|file| file.bytes != bytes)
        {
            return Err("Lossless resource bind failed".into());
        }
        let links = self.extract_contracts(&candidate)?;
        let assumes = links
            .added_assumptions
            .into_iter()
            .filter(|(from, _)| {
                candidate
                    .get_node(from)
                    .is_some_and(|n| n.file_path.as_deref() == Some(path))
            })
            .map(|(_, a)| a)
            .collect();
        for op in &ops {
            ket_core::validate_graph_op_paths(op, Some(graph))?;
        }
        Ok(ResourceBindResult {
            ops,
            assumes,
            diff_summary: diff,
        })
    }
}

pub(super) fn conformance(
    worker: ExternalPluginAdapter,
    fixture: Option<&Path>,
    reply: &Value,
) -> Result<(), String> {
    let caps = worker.capabilities()?;
    let resource = caps.resource.ok_or("Missing resource handshake")?;
    let extension = fixture
        .and_then(Path::extension)
        .and_then(|e| e.to_str())
        .and_then(|e| {
            caps.extensions
                .iter()
                .find(|s| s.trim_start_matches('.').eq_ignore_ascii_case(e))
        })
        .or_else(|| caps.extensions.first());
    let path = format!("example{}", extension.map_or("", String::as_str));
    let bytes = if let Some(file) = fixture {
        std::fs::read(file).map_err(|e| e.to_string())?
    } else {
        reply["fixture"]
            .as_str()
            .ok_or("Provide --fixture")?
            .as_bytes()
            .to_vec()
    };
    let mut grants = BTreeSet::from(["resource".into(), "codec".into()]);
    if resource.operations.contains("layout") {
        grants.insert(LAYOUT.into());
    }
    let handler = Handler::new(
        worker,
        resource.semantic_schema,
        resource.storage_version,
        &grants,
    )?;
    if handler.supports("inspect") {
        handler.inspect(&path, &bytes)?;
    }
    if handler.supports("diff") {
        handler.summarize(&path, &[], &bytes)?;
    }
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let store = ChunkStore::open(tmp.path())?;
    let mut codecs = StorageCodecRegistry::default();
    if let Some(codec) = handler.storage_codec() {
        codec.decompose(&bytes, "application/octet-stream", None, None)?;
        codecs.register_codec(codec);
        let blob = store.ingest_bytes(
            &bytes,
            "application/octet-stream",
            Some(&path),
            None,
            &codecs,
        )?;
        if store.reconstruct_blob_with_registry(&blob, &StorageCodecRegistry::default())? != bytes {
            return Err("Offline restore failed".into());
        }
    }
    if handler.supports("ingest") {
        let input = ResourceIngestInput {
            relative_path: &path,
            bytes: &bytes,
            media_type: "application/octet-stream",
            chunk_store: Some(&store),
            codec_registry: &codecs,
        };
        let nodes = handler.ingest(&input)?.nodes;
        if nodes != handler.ingest(&input)?.nodes {
            return Err("Nondeterministic resource".into());
        }
        let mut graph = SemanticGraph::new(nodes).with_store_root(tmp.path());
        if let Some(files) = reply["companions"].as_object() {
            let registry = crate::create_default_resource_registry();
            for (name, text) in files {
                for n in registry
                    .ingest_file(
                        name,
                        text.as_str().ok_or("Invalid companion")?.as_bytes(),
                        Some(&store),
                        &codecs,
                    )?
                    .nodes
                {
                    graph.upsert_node(n);
                }
            }
        }
        if decoder(handler.id()).is_none() {
            handler.check(&graph)?;
        } else if handler.verify(&graph).iter().any(|w| !w.passed) {
            return Err("Resource verification failed".into());
        }
        if handler
            .project(&graph, &path, Some(&store), &codecs)?
            .is_none_or(|f| f.bytes != bytes)
        {
            return Err("Projection changed resource".into());
        }
        if handler.supports("bind")
            && !handler
                .bind_edit(&graph, &path, &bytes, Some(&store), &codecs)?
                .ops
                .is_empty()
        {
            return Err("Nonempty unchanged bind".into());
        }
    }
    Ok(())
}
