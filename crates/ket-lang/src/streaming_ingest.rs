//! Private compressed staged-body node spool and streaming cross-file resolution (`#382`).
//!
//! During fresh ingestion, extracted [`SemanticNode`]s are serialized into zstd-compressed
//! blocks inside a private temporary staging file and their bodies/layouts are released
//! immediately from RAM. Compact per-node metadata is retained for deterministic identity
//! validation, canonical `.kpack` ordering, and exact streaming cross-file contract linking.

use crate::chunk_store::ChunkStore;
use crate::contracts::{link_graphql_contracts, link_openapi_contracts, link_sql_prisma_contracts};
use crate::registry::{LanguageRegistry, PolyglotResourceLinkResult, StreamingPolyglotSummary};
use crate::secrets::{is_env_asset, link_env_contracts};
use crate::storage_codec::StorageCodecRegistry;
use crate::tauri_bridge::{is_rust_tauri_command_handler, link_tauri_commands};
use crate::{zstd_compress_block, ZstdBlockDecompressor};
use ket_core::{
    extract_contract_refs, Assumption, Edge, EdgeKind, IngestBudgetConfig, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SharedStr,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const SPOOL_BLOCK_TARGET_BYTES: usize = 512 * 1024;
const SPOOL_ZSTD_LEVEL: i32 = 1;
const SPOOL_READ_CACHE_BLOCKS: usize = 16;

/// Seed bitflags classifying nodes that participate as cross-file contract seeds.
pub const SEED_TAURI_HANDLER: u16 = 1 << 0;
pub const SEED_OPENAPI: u16 = 1 << 1;
pub const SEED_SQL_PRISMA: u16 = 1 << 2;
pub const SEED_GRAPHQL: u16 = 1 << 3;
pub const SEED_ENV: u16 = 1 << 4;
pub const SEED_DERIVED: u16 = 1 << 5;

#[derive(Debug, Clone, Copy)]
struct SpoolBlockMeta {
    file_offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
}

/// Compact per-node metadata retained in RAM after releasing full node bodies to the spool.
#[derive(Debug, Clone)]
pub struct StagedNodeRecord {
    pub id: NodeId,
    pub module: SharedStr,
    pub name: String,
    pub kind: NodeKind,
    pub language: SharedStr,
    pub file_path: Option<SharedStr>,
    pub order_rank: Option<i64>,
    pub block_idx: u32,
    pub offset_in_block: u32,
    pub raw_len: u32,
    pub is_secret_or_confidential: bool,
    pub seed_flags: u16,
}

/// Incremental edges and assumptions attached to an existing staged node during cross-file linking.
#[derive(Debug, Default, Clone)]
pub struct StagedNodeDelta {
    pub added_edges: Vec<Edge>,
    pub added_assumptions: Vec<Assumption>,
    pub replace_derived_edges: Option<Vec<Edge>>,
}

/// Summary of a streaming repository ingestion run without retaining an in-memory graph.
#[derive(Debug, Clone)]
pub struct StreamingRepoSummary {
    pub languages_detected: Vec<String>,
    pub files_ingested: usize,
    pub assets_ingested: usize,
    pub nodes_extracted: usize,
    pub edges_resolved: usize,
    pub polyglot_resources_linked: usize,
    pub peak_spool_bytes: u64,
    pub gate_metrics: ket_core::ByteBudgetMetrics,
}

fn asset_path_of(node: &SemanticNode) -> &str {
    node.file_path.as_deref().unwrap_or(node.name.as_str())
}

fn is_openapi_seed(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    let lower = asset_path_of(node).to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        file_name,
        "openapi.json"
            | "swagger.json"
            | "openapi.yaml"
            | "openapi.yml"
            | "swagger.yaml"
            | "swagger.yml"
    ) || lower.ends_with(".openapi.json")
        || lower.ends_with(".openapi.yaml")
        || lower.ends_with(".openapi.yml")
}

fn is_sql_prisma_seed(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    Path::new(asset_path_of(node))
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("prisma") || e.eq_ignore_ascii_case("sql"))
}

fn is_graphql_seed(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    Path::new(asset_path_of(node))
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("graphql") || e.eq_ignore_ascii_case("gql"))
}

fn classify_seed_flags(node: &SemanticNode) -> u16 {
    let mut flags = 0u16;
    if node.kind == NodeKind::TauriCommand || is_rust_tauri_command_handler(node) {
        flags |= SEED_TAURI_HANDLER;
    }
    if is_openapi_seed(node) {
        flags |= SEED_OPENAPI;
    }
    if is_sql_prisma_seed(node) {
        flags |= SEED_SQL_PRISMA;
    }
    if is_graphql_seed(node) {
        flags |= SEED_GRAPHQL;
    }
    if is_env_asset(node) || node.kind.is_secret() {
        flags |= SEED_ENV;
    }
    if asset_path_of(node).ends_with(".ket-derived") {
        flags |= SEED_DERIVED;
    }
    flags
}

fn create_private_spool_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Private compressed disk-backed spool storing serialized [`SemanticNode`] bodies in 512 KiB
/// zstd blocks while keeping only compact metadata in RAM.
pub struct StagedNodeSpool {
    path: PathBuf,
    file: File,
    blocks: Vec<SpoolBlockMeta>,
    records: Vec<StagedNodeRecord>,
    id_to_idx: HashMap<String, usize>,
    pending_raw: Vec<u8>,
    file_pos: u64,
    any_seed_flags: u16,
    any_secret_or_confidential: bool,
    finalized: bool,
    cache_order: VecDeque<u32>,
    cache_blocks: HashMap<u32, Vec<u8>>,
    decompressor: ZstdBlockDecompressor,
}

impl std::fmt::Debug for StagedNodeSpool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedNodeSpool")
            .field("path", &self.path)
            .field("blocks", &self.blocks.len())
            .field("records", &self.records.len())
            .field("file_pos", &self.file_pos)
            .finish_non_exhaustive()
    }
}

impl Drop for StagedNodeSpool {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl StagedNodeSpool {
    /// Create a new private `0o600` spool file inside `staging_dir`.
    pub fn create_in(staging_dir: &Path) -> Result<Self, String> {
        let path = staging_dir.join("nodes-spool.bin");
        let file = create_private_spool_file(&path)
            .map_err(|e| format!("Create staging spool {}: {e}", path.display()))?;
        let decompressor = ZstdBlockDecompressor::new()?;
        Ok(Self {
            path,
            file,
            blocks: Vec::new(),
            records: Vec::new(),
            id_to_idx: HashMap::new(),
            pending_raw: Vec::with_capacity(SPOOL_BLOCK_TARGET_BYTES + 4096),
            file_pos: 0,
            any_seed_flags: 0,
            any_secret_or_confidential: false,
            finalized: false,
            cache_order: VecDeque::with_capacity(SPOOL_READ_CACHE_BLOCKS + 1),
            cache_blocks: HashMap::with_capacity(SPOOL_READ_CACHE_BLOCKS + 1),
            decompressor,
        })
    }

    /// On-disk path of the private spool file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current compressed spool byte size on disk.
    pub const fn compressed_bytes_on_disk(&self) -> u64 {
        self.file_pos
    }

    /// Total staged node records (excluding any later synthesized resources).
    pub const fn len(&self) -> usize {
        self.records.len()
    }

    /// Return `true` when zero nodes have been staged.
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Bitwise OR of all cross-file seed flags seen while staging.
    pub const fn any_seed_flags(&self) -> u16 {
        self.any_seed_flags
    }

    /// Return `true` if any staged node is secret or confidential.
    pub const fn has_secret_or_confidential(&self) -> bool {
        self.any_secret_or_confidential
    }

    /// Borrow all compact staged node records.
    pub fn records(&self) -> &[StagedNodeRecord] {
        &self.records
    }

    /// Look up a staged record index by node ID.
    pub fn find_record_idx(&self, id: &str) -> Option<usize> {
        self.id_to_idx.get(id).copied()
    }

    /// Stage one [`SemanticNode`], flushing compressed 512 KiB blocks to disk and dropping
    /// the node body immediately after serialization.
    pub fn push_node(&mut self, node: SemanticNode) -> Result<(), String> {
        if self.finalized {
            return Err("Cannot push node to finalized spool".into());
        }
        let estimated = 256 + node.body.len();
        if !self.pending_raw.is_empty()
            && self.pending_raw.len().saturating_add(estimated) > SPOOL_BLOCK_TARGET_BYTES
        {
            self.flush_pending_block()?;
        }

        let block_idx = u32::try_from(self.blocks.len())
            .map_err(|_| "Staging spool block index overflow".to_string())?;
        let offset = self.pending_raw.len();
        serde_json::to_writer(&mut self.pending_raw, &node).map_err(|e| e.to_string())?;
        let raw_len = self.pending_raw.len().saturating_sub(offset);
        let offset_u32 = u32::try_from(offset)
            .map_err(|_| format!("Spool block offset overflow for node {}", node.id))?;
        let raw_len_u32 = u32::try_from(raw_len)
            .map_err(|_| format!("Node {} exceeds 4 GiB spool limit", node.id))?;

        let seed_flags = classify_seed_flags(&node);
        let is_secret_or_confidential = node.is_confidential() || node.kind.is_secret();
        self.any_seed_flags |= seed_flags;
        self.any_secret_or_confidential |= is_secret_or_confidential;

        let rec = StagedNodeRecord {
            id: node.id,
            module: node.module,
            name: node.name,
            kind: node.kind,
            language: node.language,
            file_path: node.file_path,
            order_rank: node.order_rank,
            block_idx,
            offset_in_block: offset_u32,
            raw_len: raw_len_u32,
            is_secret_or_confidential,
            seed_flags,
        };
        if let Some(&existing_idx) = self.id_to_idx.get(&rec.id) {
            self.records[existing_idx] = rec;
        } else {
            let idx = self.records.len();
            self.id_to_idx.insert(rec.id.clone(), idx);
            self.records.push(rec);
        }
        if self.pending_raw.len() >= SPOOL_BLOCK_TARGET_BYTES {
            self.flush_pending_block()?;
        }
        Ok(())
    }

    fn flush_pending_block(&mut self) -> Result<(), String> {
        if self.pending_raw.is_empty() {
            return Ok(());
        }
        let uncomp_len = u32::try_from(self.pending_raw.len())
            .map_err(|_| "Uncompressed spool block exceeds u32".to_string())?;
        let compressed = zstd_compress_block(&self.pending_raw, SPOOL_ZSTD_LEVEL)?;
        let comp_len = u32::try_from(compressed.len())
            .map_err(|_| "Compressed spool block exceeds u32".to_string())?;
        self.file
            .write_all(&compressed)
            .map_err(|e| format!("Write staging spool {}: {e}", self.path.display()))?;
        let meta = SpoolBlockMeta {
            file_offset: self.file_pos,
            compressed_len: comp_len,
            uncompressed_len: uncomp_len,
        };
        self.file_pos = self.file_pos.saturating_add(u64::from(comp_len));
        self.blocks.push(meta);
        self.pending_raw.clear();
        Ok(())
    }

    /// Flush any remaining buffered nodes to disk and shrink write scratch memory.
    pub fn finish_writing(&mut self) -> Result<(), String> {
        if self.finalized {
            return Ok(());
        }
        self.flush_pending_block()?;
        self.file
            .flush()
            .map_err(|e| format!("Flush staging spool {}: {e}", self.path.display()))?;
        self.pending_raw = Vec::new();
        self.finalized = true;
        Ok(())
    }

    fn load_block_cached(&mut self, block_idx: u32) -> Result<&[u8], String> {
        if self.cache_blocks.contains_key(&block_idx) {
            return Ok(self
                .cache_blocks
                .get(&block_idx)
                .expect("cached block exists")
                .as_slice());
        }
        let meta = *self
            .blocks
            .get(block_idx as usize)
            .ok_or_else(|| format!("Spool block {block_idx} out of range"))?;
        self.file
            .seek(SeekFrom::Start(meta.file_offset))
            .map_err(|e| format!("Seek staging spool {}: {e}", self.path.display()))?;
        let mut compressed = vec![0u8; meta.compressed_len as usize];
        self.file
            .read_exact(&mut compressed)
            .map_err(|e| format!("Read staging spool {}: {e}", self.path.display()))?;
        let mut raw = Vec::new();
        self.decompressor
            .decompress_into(&compressed, &mut raw, meta.uncompressed_len as usize)?;
        if self.cache_blocks.len() >= SPOOL_READ_CACHE_BLOCKS {
            if let Some(evict) = self.cache_order.pop_front() {
                self.cache_blocks.remove(&evict);
            }
        }
        self.cache_order.push_back(block_idx);
        self.cache_blocks.insert(block_idx, raw);
        Ok(self
            .cache_blocks
            .get(&block_idx)
            .expect("inserted block exists")
            .as_slice())
    }

    /// Read and deserialize a single staged node by record index using the bounded block cache.
    pub fn read_node(&mut self, record_idx: usize) -> Result<SemanticNode, String> {
        let (block_idx, off, len) = {
            let rec = self
                .records
                .get(record_idx)
                .ok_or_else(|| format!("Spool record {record_idx} out of range"))?;
            (rec.block_idx, rec.offset_in_block as usize, rec.raw_len as usize)
        };
        let block = self.load_block_cached(block_idx)?;
        let slice = block
            .get(off..off + len)
            .ok_or_else(|| "Corrupt staging spool record slice".to_string())?;
        serde_json::from_slice(slice)
            .map_err(|e| format!("Decode staged node from spool: {e}"))
    }

    /// Read the raw JSON bytes of a single staged node by record index without deserializing.
    pub fn read_node_raw_into(
        &mut self,
        record_idx: usize,
        dst: &mut Vec<u8>,
    ) -> Result<(), String> {
        let (block_idx, off, len) = {
            let rec = self
                .records
                .get(record_idx)
                .ok_or_else(|| format!("Spool record {record_idx} out of range"))?;
            (rec.block_idx, rec.offset_in_block as usize, rec.raw_len as usize)
        };
        let block = self.load_block_cached(block_idx)?;
        let slice = block
            .get(off..off + len)
            .ok_or_else(|| "Corrupt staging spool record slice".to_string())?;
        dst.clear();
        dst.extend_from_slice(slice);
        Ok(())
    }

    /// Release cached read blocks when transitioning between pipeline stages.
    pub fn clear_read_cache(&mut self) {
        self.cache_blocks.clear();
        self.cache_order.clear();
    }

    /// Stream through every compressed block sequentially, invoking `f` with the decoded
    /// live nodes of each block (using a single bounded 512 KiB buffer).
    pub fn for_each_block_nodes(
        &mut self,
        cancel: Option<&AtomicBool>,
        mut f: impl FnMut(&[SemanticNode]) -> Result<(), String>,
    ) -> Result<(), String> {
        let block_count = self.blocks.len();
        if block_count == 0 {
            return Ok(());
        }
        let mut by_block: Vec<Vec<(u32, u32)>> = vec![Vec::new(); block_count];
        for rec in &self.records {
            by_block[rec.block_idx as usize].push((rec.offset_in_block, rec.raw_len));
        }
        let mut raw_buf = Vec::with_capacity(SPOOL_BLOCK_TARGET_BYTES);
        let mut comp_buf = Vec::new();
        let mut nodes = Vec::new();
        for (b_idx, ranges) in by_block.into_iter().enumerate() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Ingestion cancelled while streaming staged spool".into());
            }
            if ranges.is_empty() {
                continue;
            }
            let meta = self.blocks[b_idx];
            self.file
                .seek(SeekFrom::Start(meta.file_offset))
                .map_err(|e| format!("Seek staging spool {}: {e}", self.path.display()))?;
            comp_buf.resize(meta.compressed_len as usize, 0);
            self.file
                .read_exact(&mut comp_buf)
                .map_err(|e| format!("Read staging spool {}: {e}", self.path.display()))?;
            self.decompressor
                .decompress_into(&comp_buf, &mut raw_buf, meta.uncompressed_len as usize)?;
            nodes.clear();
            nodes.reserve(ranges.len());
            for (off, len) in ranges {
                let s = off as usize;
                let e = s + len as usize;
                let slice = raw_buf
                    .get(s..e)
                    .ok_or_else(|| "Corrupt staging spool block range".to_string())?;
                let node: SemanticNode = serde_json::from_slice(slice)
                    .map_err(|err| format!("Decode staged node from spool: {err}"))?;
                nodes.push(node);
            }
            f(&nodes)?;
        }
        Ok(())
    }
}

/// Resolved cross-file linking output produced by streaming over a [`StagedNodeSpool`].
#[derive(Debug, Default)]
pub struct StagedCrossFileLinks {
    /// Newly synthesized polyglot resource nodes (`HttpRoute`, `DbTable`, `TauriCommand`, etc.).
    pub added_nodes: BTreeMap<NodeId, SemanticNode>,
    /// Per-node edge/assumption deltas to apply on-the-fly when streaming staged nodes.
    pub node_deltas: HashMap<NodeId, StagedNodeDelta>,
    /// Total polyglot resource nodes added (matching `SemanticGraph::apply_link_batch` counting).
    pub polyglot_resources_linked: usize,
    /// Total new edges attached across seeds and consumers.
    pub edges_added: usize,
}

impl StagedCrossFileLinks {
    /// Apply any recorded link delta for `node` in-place, matching `SemanticGraph::apply_link_batch`.
    pub fn apply_to_node(&self, node: &mut SemanticNode) {
        let Some(delta) = self.node_deltas.get(&node.id) else {
            return;
        };
        for edge in &delta.added_edges {
            if !node
                .edges
                .iter()
                .any(|e| e.to == edge.to && e.kind == edge.kind)
            {
                node.edges.push(edge.clone());
            }
        }
        for assumption in &delta.added_assumptions {
            if !node.assumptions.contains(assumption) {
                node.assumptions.push(assumption.clone());
            }
        }
        if let Some(ref derived_edges) = delta.replace_derived_edges {
            node.edges.retain(|e| e.kind != EdgeKind::DerivedFrom);
            for edge in derived_edges {
                if !node
                    .edges
                    .iter()
                    .any(|e| e.to == edge.to && e.kind == edge.kind)
                {
                    node.edges.push(edge.clone());
                }
            }
        }
    }
}

fn record_link_result_deltas(
    res: PolyglotResourceLinkResult,
    spool: &StagedNodeSpool,
    out: &mut StagedCrossFileLinks,
    collect_nodes: bool,
    allowed_edge_sources: Option<&BTreeSet<NodeId>>,
) {
    if collect_nodes {
        for n in res.added_nodes {
            out.polyglot_resources_linked += 1;
            out.added_nodes.insert(n.id.clone(), n);
        }
    }
    for (from, edge) in res.added_edges {
        if let Some(allowed) = allowed_edge_sources {
            if !allowed.contains(&from) {
                continue;
            }
        }
        if spool.find_record_idx(&from).is_some() {
            let delta = out.node_deltas.entry(from).or_default();
            if !delta
                .added_edges
                .iter()
                .any(|e| e.to == edge.to && e.kind == edge.kind)
            {
                delta.added_edges.push(edge);
                out.edges_added += 1;
            }
        } else if let Some(added) = out.added_nodes.get_mut(&from) {
            if !added
                .edges
                .iter()
                .any(|e| e.to == edge.to && e.kind == edge.kind)
            {
                added.edges.push(edge);
                out.edges_added += 1;
            }
        }
    }
    for (nid, assumption) in res.added_assumptions {
        if let Some(allowed) = allowed_edge_sources {
            if !allowed.contains(&nid) {
                continue;
            }
        }
        if spool.find_record_idx(&nid).is_some() {
            let delta = out.node_deltas.entry(nid).or_default();
            if !delta.added_assumptions.contains(&assumption) {
                delta.added_assumptions.push(assumption);
            }
        } else if let Some(added) = out.added_nodes.get_mut(&nid) {
            if !added.assumptions.contains(&assumption) {
                added.assumptions.push(assumption);
            }
        }
    }
}

struct NeedlePrefilter {
    single_bytes: [bool; 256],
    has_single: bool,
    by_prefix2: HashMap<[u8; 2], Vec<Vec<u8>>>,
}

impl NeedlePrefilter {
    fn build(needles: &BTreeSet<String>) -> Option<Self> {
        if needles.is_empty() {
            return None;
        }
        let mut single_bytes = [false; 256];
        let mut has_single = false;
        let mut by_prefix2: HashMap<[u8; 2], Vec<Vec<u8>>> = HashMap::new();
        for n in needles {
            let lower: Vec<u8> = n.bytes().map(|b| b.to_ascii_lowercase()).collect();
            if lower.is_empty() {
                continue;
            }
            if lower.len() == 1 {
                single_bytes[lower[0] as usize] = true;
                has_single = true;
            } else {
                let key = [lower[0], lower[1]];
                by_prefix2.entry(key).or_default().push(lower);
            }
        }
        Some(Self {
            single_bytes,
            has_single,
            by_prefix2,
        })
    }

    fn matches_str(&self, text: &str, lower_buf: &mut Vec<u8>) -> bool {
        lower_buf.clear();
        lower_buf.extend(text.bytes().map(|b| b.to_ascii_lowercase()));
        if self.has_single && lower_buf.iter().any(|&b| self.single_bytes[b as usize]) {
            return true;
        }
        if lower_buf.len() < 2 || self.by_prefix2.is_empty() {
            return false;
        }
        let limit = lower_buf.len() - 1;
        for i in 0..limit {
            let key = [lower_buf[i], lower_buf[i + 1]];
            if let Some(cands) = self.by_prefix2.get(&key) {
                let tail = &lower_buf[i..];
                for cand in cands {
                    if tail.starts_with(cand) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// Resolve built-in resource contracts and polyglot linkers in bounded memory.
///
/// Covers Markdown links, structured data contracts, the 5 built-in polyglot contract
/// linkers (`tauri`, `openapi`, `sql/prisma`, `graphql`, `env`), and `.ket-derived` sidecars.
pub fn resolve_builtin_links_streaming(
    spool: &mut StagedNodeSpool,
    cancel: Option<&AtomicBool>,
) -> Result<StagedCrossFileLinks, String> {
    let mut out = StagedCrossFileLinks::default();

    let md_indices: Vec<usize> = spool
        .records()
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            crate::resource_markdown::is_markdown_link_candidate_meta(
                &r.kind,
                r.file_path.as_deref(),
                &r.name,
            )
        })
        .map(|(i, _)| i)
        .collect();
    if !md_indices.is_empty() {
        let mut md_nodes = Vec::with_capacity(md_indices.len());
        for idx in md_indices {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Ingestion cancelled during markdown link resolution".into());
            }
            md_nodes.push(spool.read_node(idx)?);
        }
        let md_res = crate::resource_markdown::extract_markdown_link_edges_from_meta(
            spool.records().iter().map(|r| {
                (
                    &r.id,
                    r.file_path.as_deref(),
                    &r.kind,
                    r.module.as_str(),
                    r.name.as_str(),
                )
            }),
            spool.len(),
            &md_nodes,
        );
        record_link_result_deltas(md_res, spool, &mut out, true, None);
    }

    let structured_indices: Vec<usize> = spool
        .records()
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            matches!(r.kind, NodeKind::ResourceDocument | NodeKind::ResourceEntry)
                || (r.kind == NodeKind::Asset
                    && crate::resource_structured::StructuredFormat::detect(
                        r.file_path.as_deref().unwrap_or(&r.name),
                        "",
                    )
                    .is_some())
        })
        .map(|(i, _)| i)
        .collect();
    if !structured_indices.is_empty() {
        let mut structured_nodes = Vec::with_capacity(structured_indices.len());
        for idx in structured_indices {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Ingestion cancelled during structured contract resolution".into());
            }
            structured_nodes.push(spool.read_node(idx)?);
        }
        let mini_structured = SemanticGraph::new(structured_nodes);
        let structured_adapter =
            crate::resource_structured::StructuredDataResourceAdapter::default();
        let structured_res =
            crate::resource::ResourceAdapter::extract_contracts(&structured_adapter, &mini_structured)?;
        record_link_result_deltas(structured_res, spool, &mut out, true, None);
    }

    let any_flags = spool.any_seed_flags();
    if any_flags == 0 {
        spool.clear_read_cache();
        return Ok(out);
    }

    let seed_indices: Vec<(usize, u16)> = spool
        .records()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.seed_flags != 0)
        .map(|(i, r)| (i, r.seed_flags))
        .collect();

    let mut seed_nodes: Vec<SemanticNode> = Vec::with_capacity(seed_indices.len());
    let mut extra_ref_ids: BTreeSet<String> = BTreeSet::new();
    for &(idx, flags) in &seed_indices {
        let node = spool.read_node(idx)?;
        if (flags & SEED_TAURI_HANDLER) != 0 {
            for target_id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
                extra_ref_ids.insert(target_id);
            }
        }
        seed_nodes.push(node);
    }

    let mut seed_id_set: BTreeSet<NodeId> = seed_nodes.iter().map(|n| n.id.clone()).collect();
    for ref_id in extra_ref_ids {
        if !seed_id_set.contains(&ref_id) {
            if let Some(idx) = spool.find_record_idx(&ref_id) {
                let target_node = spool.read_node(idx)?;
                seed_id_set.insert(target_node.id.clone());
                seed_nodes.push(target_node);
            }
        }
    }

    let seed_graph = SemanticGraph::new(seed_nodes.iter().cloned());
    let has_tauri = (any_flags & SEED_TAURI_HANDLER) != 0;
    let has_openapi = (any_flags & SEED_OPENAPI) != 0;
    let has_sql = (any_flags & SEED_SQL_PRISMA) != 0;
    let has_graphql = (any_flags & SEED_GRAPHQL) != 0;
    let has_env = (any_flags & SEED_ENV) != 0;

    let mut active_tauri = false;
    let mut active_openapi = false;
    let mut active_sql = false;
    let mut active_graphql = false;
    let mut active_env = false;

    if has_tauri {
        let res = link_tauri_commands(&seed_graph);
        active_tauri = !res.added_nodes.is_empty()
            || seed_nodes.iter().any(|n| n.kind == NodeKind::TauriCommand);
        record_link_result_deltas(res, spool, &mut out, true, None);
    }
    if has_openapi {
        let res = link_openapi_contracts(&seed_graph);
        active_openapi = !res.added_nodes.is_empty();
        record_link_result_deltas(res, spool, &mut out, true, None);
    }
    if has_sql {
        let res = link_sql_prisma_contracts(&seed_graph);
        active_sql = !res.added_nodes.is_empty();
        record_link_result_deltas(res, spool, &mut out, true, None);
    }
    if has_graphql {
        let res = link_graphql_contracts(&seed_graph);
        active_graphql = !res.added_nodes.is_empty();
        record_link_result_deltas(res, spool, &mut out, true, None);
    }
    if has_env {
        let res = link_env_contracts(&seed_graph);
        active_env = !res.added_nodes.is_empty()
            || seed_nodes.iter().any(|n| n.kind.is_secret());
        record_link_result_deltas(res, spool, &mut out, true, None);
    }

    if active_tauri || active_openapi || active_sql || active_graphql || active_env {
        let mut needles: BTreeSet<String> = BTreeSet::new();
        if active_tauri {
            needles.insert("invoke".to_string());
        }
        for node in out.added_nodes.values().chain(seed_nodes.iter()) {
            match node.kind {
                NodeKind::TauriCommand if active_tauri && !node.name.is_empty() => {
                    needles.insert(node.name.clone());
                }
                NodeKind::HttpRoute if active_openapi => {
                    let path_part = node
                        .name
                        .split_once(' ')
                        .map_or(node.name.as_str(), |(_, rest)| rest);
                    let static_prefix = path_part
                        .split(['{', ':'])
                        .next()
                        .unwrap_or(path_part)
                        .trim_end_matches('/');
                    if !static_prefix.is_empty() {
                        needles.insert(static_prefix.to_owned());
                    } else if !path_part.is_empty() {
                        needles.insert("/".to_string());
                    }
                    for tag in &node.contract.behavior_tags {
                        if let Some(op_id) = tag.strip_prefix("operation_id:") {
                            if !op_id.is_empty() {
                                needles.insert(op_id.to_owned());
                            }
                        }
                    }
                }
                NodeKind::DbTable if active_sql && !node.name.is_empty() => {
                    needles.insert(node.name.clone());
                }
                NodeKind::GraphQlType if active_graphql && !node.name.is_empty() => {
                    needles.insert(node.name.clone());
                }
                NodeKind::GraphQlOperation if active_graphql => {
                    let short = node
                        .name
                        .rsplit('.')
                        .next()
                        .unwrap_or(node.name.as_str());
                    if !short.is_empty() {
                        needles.insert(short.to_owned());
                    }
                }
                NodeKind::EnvVar | NodeKind::Secret if active_env && !node.name.is_empty() => {
                    needles.insert(node.name.clone());
                }
                _ => {}
            }
        }
        let prefilter = NeedlePrefilter::build(&needles);
        let mut lower_buf: Vec<u8> = Vec::with_capacity(4096);

        let seed_base_nodes = seed_nodes;
        let mut block_deltas: Vec<PolyglotResourceLinkResult> = Vec::new();
        let mut block_consumer_ids: Vec<BTreeSet<NodeId>> = Vec::new();
        let mut pending_consumers: Vec<SemanticNode> = Vec::new();
        let mut pending_ids: BTreeSet<NodeId> = BTreeSet::new();

        let flush_consumers = |pending_consumers: &mut Vec<SemanticNode>,
                               pending_ids: &mut BTreeSet<NodeId>,
                               block_deltas: &mut Vec<PolyglotResourceLinkResult>,
                               block_consumer_ids: &mut Vec<BTreeSet<NodeId>>| {
            if pending_consumers.is_empty() {
                return;
            }
            let mut mini_nodes: Vec<SemanticNode> =
                Vec::with_capacity(seed_base_nodes.len() + pending_consumers.len());
            for s in &seed_base_nodes {
                mini_nodes.push(s.clone());
            }
            mini_nodes.append(pending_consumers);
            let consumer_ids = std::mem::take(pending_ids);
            let mini_graph = SemanticGraph::new(mini_nodes);
            let mut combined = PolyglotResourceLinkResult::default();
            if active_tauri {
                let r = link_tauri_commands(&mini_graph);
                combined.added_edges.extend(r.added_edges);
                combined.added_assumptions.extend(r.added_assumptions);
            }
            if active_openapi {
                let r = link_openapi_contracts(&mini_graph);
                combined.added_edges.extend(r.added_edges);
                combined.added_assumptions.extend(r.added_assumptions);
            }
            if active_sql {
                let r = link_sql_prisma_contracts(&mini_graph);
                combined.added_edges.extend(r.added_edges);
                combined.added_assumptions.extend(r.added_assumptions);
            }
            if active_graphql {
                let r = link_graphql_contracts(&mini_graph);
                combined.added_edges.extend(r.added_edges);
                combined.added_assumptions.extend(r.added_assumptions);
            }
            if active_env {
                let r = link_env_contracts(&mini_graph);
                combined.added_edges.extend(r.added_edges);
                combined.added_assumptions.extend(r.added_assumptions);
            }
            if !combined.added_edges.is_empty() || !combined.added_assumptions.is_empty() {
                block_deltas.push(combined);
                block_consumer_ids.push(consumer_ids);
            }
        };

        spool.for_each_block_nodes(cancel, |block_nodes| {
            for n in block_nodes {
                if n.kind == NodeKind::Asset
                    || n.kind.is_polyglot_resource()
                    || n.kind.is_secret()
                    || n.kind.is_resource_semantic()
                {
                    continue;
                }
                if seed_id_set.contains(&n.id) {
                    continue;
                }
                if let Some(ref pf) = prefilter {
                    if !pf.matches_str(&n.body, &mut lower_buf)
                        && !pf.matches_str(&n.contract.signature, &mut lower_buf)
                    {
                        continue;
                    }
                }
                pending_ids.insert(n.id.clone());
                pending_consumers.push(n.clone());
                if pending_consumers.len() >= 512 {
                    flush_consumers(
                        &mut pending_consumers,
                        &mut pending_ids,
                        &mut block_deltas,
                        &mut block_consumer_ids,
                    );
                }
            }
            Ok(())
        })?;
        flush_consumers(
            &mut pending_consumers,
            &mut pending_ids,
            &mut block_deltas,
            &mut block_consumer_ids,
        );
        for (res, allowed) in block_deltas.into_iter().zip(block_consumer_ids.iter()) {
            record_link_result_deltas(res, spool, &mut out, false, Some(allowed));
        }
    }

    if (any_flags & SEED_DERIVED) != 0 {
        let mut derived_indices: Vec<usize> = Vec::new();
        for (idx, rec) in spool.records().iter().enumerate() {
            if rec.kind == NodeKind::Asset || rec.kind.is_resource_semantic() {
                derived_indices.push(idx);
            }
        }
        let mut derived_nodes = Vec::with_capacity(derived_indices.len());
        for idx in derived_indices {
            derived_nodes.push(spool.read_node(idx)?);
        }
        let derived_graph = SemanticGraph::new(derived_nodes);
        let desired = crate::derived::contracts(&derived_graph)?;
        for (node_id, info) in desired {
            let edges: Vec<Edge> = info
                .source_node_ids
                .into_iter()
                .map(|to| Edge {
                    kind: EdgeKind::DerivedFrom,
                    to: to.into(),
                })
                .collect();
            let delta = out.node_deltas.entry(node_id).or_default();
            delta.replace_derived_edges = Some(edges);
        }
    }

    spool.clear_read_cache();
    Ok(out)
}

/// Complete staged streaming ingestion output ready for bounded persistence or summary reporting.
#[derive(Debug)]
pub struct StagedRepoIngest {
    pub summary: StreamingPolyglotSummary,
    pub spool: StagedNodeSpool,
    pub links: StagedCrossFileLinks,
    pub fallback_graph: Option<SemanticGraph>,
}

impl StagedRepoIngest {
    /// Total distinct nodes produced after applying cross-file link additions.
    pub fn total_node_count(&self) -> usize {
        if let Some(ref graph) = self.fallback_graph {
            return graph.nodes.len();
        }
        let mut total = self.spool.len();
        for id in self.links.added_nodes.keys() {
            if self.spool.find_record_idx(id).is_none() {
                total += 1;
            }
        }
        total
    }

    /// Materialize this staged ingestion into an in-memory [`SemanticGraph`], applying all
    /// resolved cross-file additions and deltas, and dropping the spool file afterwards.
    pub fn into_materialized_graph(
        mut self,
        root_dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<SemanticGraph, String> {
        if let Some(graph) = self.fallback_graph.take() {
            return Ok(graph);
        }
        let mut interner = ket_core::ScopedNodeInterner::new();
        let mut arcs = Vec::with_capacity(self.total_node_count());
        let links = &self.links;
        self.spool.for_each_block_nodes(cancel, |nodes| {
            for node in nodes {
                if links.added_nodes.contains_key(&node.id) {
                    continue;
                }
                let mut owned = node.clone();
                links.apply_to_node(&mut owned);
                interner.intern_node(&mut owned);
                arcs.push(std::sync::Arc::new(owned));
            }
            Ok(())
        })?;
        for (_, mut node) in self.links.added_nodes {
            if let Some(delta) = self.links.node_deltas.get(&node.id) {
                for edge in &delta.added_edges {
                    if !node
                        .edges
                        .iter()
                        .any(|e| e.to == edge.to && e.kind == edge.kind)
                    {
                        node.edges.push(edge.clone());
                    }
                }
                for assumption in &delta.added_assumptions {
                    if !node.assumptions.contains(assumption) {
                        node.assumptions.push(assumption.clone());
                    }
                }
                if let Some(ref derived_edges) = delta.replace_derived_edges {
                    node.edges.retain(|e| e.kind != EdgeKind::DerivedFrom);
                    for edge in derived_edges {
                        if !node
                            .edges
                            .iter()
                            .any(|e| e.to == edge.to && e.kind == edge.kind)
                        {
                            node.edges.push(edge.clone());
                        }
                    }
                }
            }
            interner.intern_node(&mut node);
            arcs.push(std::sync::Arc::new(node));
        }
        drop(interner);
        Ok(SemanticGraph::from_arcs(arcs).with_project_root(root_dir))
    }
}

impl LanguageRegistry {
    /// Stream-ingest a repository into a private compressed [`StagedNodeSpool`] inside
    /// `staging_dir` and resolve cross-file links without retaining all node bodies in RAM.
    ///
    /// When custom user-registered linkers, adapter resource extractors (e.g. `blood` or
    /// external plugins declaring `supportsResources`), or a `ResourceRegistry` are active,
    /// `fallback_graph` is populated with the fully linked graph so non-default plugins
    /// retain 100% behavioral parity.
    pub fn ingest_polyglot_to_spool(
        &self,
        root_dir: &Path,
        staging_dir: &Path,
        chunk_store: Option<&ChunkStore>,
        codec_registry: &StorageCodecRegistry,
        budget: &IngestBudgetConfig,
        cancel: Option<&AtomicBool>,
    ) -> Result<StagedRepoIngest, String> {
        let mut spool = StagedNodeSpool::create_in(staging_dir)?;
        let summary = self.ingest_polyglot_streaming(
            root_dir,
            chunk_store,
            codec_registry,
            budget,
            cancel,
            |node| spool.push_node(node),
        )?;
        spool.finish_writing()?;

        let needs_full_graph_linkers = summary.has_custom_resource_linkers
            || summary.has_adapter_resource_extractors
            || summary.has_resource_registry;
        if needs_full_graph_linkers {
            let mut arcs = Vec::with_capacity(spool.len());
            spool.for_each_block_nodes(cancel, |nodes| {
                for n in nodes {
                    arcs.push(std::sync::Arc::new(n.clone()));
                }
                Ok(())
            })?;
            let mut graph = SemanticGraph::from_arcs(arcs).with_project_root(root_dir);
            if self.resource_registry().is_some() {
                crate::resource_markdown::bind_markdown_links_in_graph(&mut graph);
            }
            let mut polyglot_resources_linked = 0usize;
            let mut edges_added = 0usize;
            for lang_id in &summary.loaded_language_ids {
                let adapter = self.get_adapter(lang_id)?;
                let res = adapter.extract_resources(&graph)?;
                let (na, ea) = graph.apply_link_batch(
                    res.added_nodes,
                    res.added_edges,
                    res.added_assumptions,
                );
                polyglot_resources_linked += na;
                edges_added += ea;
            }
            let res = self.resources().extract_contracts(&graph)?;
            let (na, ea) = graph.apply_link_batch(
                res.added_nodes,
                res.added_edges,
                res.added_assumptions,
            );
            polyglot_resources_linked += na;
            edges_added += ea;
            for r in self.run_resource_linkers(&graph) {
                let (na, ea) = graph.apply_link_batch(
                    r.added_nodes,
                    r.added_edges,
                    r.added_assumptions,
                );
                polyglot_resources_linked += na;
                edges_added += ea;
            }
            crate::derived::relink(&mut graph)?;
            let links = StagedCrossFileLinks {
                added_nodes: BTreeMap::new(),
                node_deltas: HashMap::new(),
                polyglot_resources_linked,
                edges_added,
            };
            return Ok(StagedRepoIngest {
                summary,
                spool,
                links,
                fallback_graph: Some(graph),
            });
        }

        let t_links = std::time::Instant::now();
        let links = resolve_builtin_links_streaming(&mut spool, cancel)?;
        ket_core::startup_profile_span(
            "ingest.streaming_links",
            t_links,
            &format!(
                "added_nodes={} patched_nodes={}",
                links.added_nodes.len(),
                links.node_deltas.len()
            ),
        );
        Ok(StagedRepoIngest {
            summary,
            spool,
            links,
            fallback_graph: None,
        })
    }

    /// Execute standalone streaming ingestion (`ket ingest`) without retaining a full
    /// in-memory `SemanticGraph`, cleaning up all private temporary storage before return.
    pub fn ingest_polyglot_streaming_summary(
        &self,
        root_dir: &Path,
        budget: &IngestBudgetConfig,
        cancel: Option<&AtomicBool>,
    ) -> Result<StreamingRepoSummary, String> {
        let staging = tempfile::Builder::new()
            .prefix(".ket-ingest-staging-")
            .tempdir()
            .map_err(|e| format!("Create private ingestion staging dir: {e}"))?;
        let chunks = ChunkStore::open(staging.path())?;
        let codecs = StorageCodecRegistry::default();
        let staged = self.ingest_polyglot_to_spool(
            root_dir,
            staging.path(),
            Some(&chunks),
            &codecs,
            budget,
            cancel,
        )?;
        let StagedRepoIngest {
            summary: staged_summary,
            spool,
            links,
            fallback_graph,
        } = staged;
        let peak_spool_bytes = spool.compressed_bytes_on_disk();
        let nodes_extracted = fallback_graph.as_ref().map_or_else(
            || {
                let mut total = spool.len();
                for id in links.added_nodes.keys() {
                    if spool.find_record_idx(id).is_none() {
                        total += 1;
                    }
                }
                total
            },
            |g| g.nodes.len(),
        );
        let summary = StreamingRepoSummary {
            languages_detected: staged_summary.languages_detected,
            files_ingested: staged_summary.files_ingested,
            assets_ingested: staged_summary.assets_ingested,
            nodes_extracted,
            edges_resolved: staged_summary.edges_resolved + links.edges_added,
            polyglot_resources_linked: links.polyglot_resources_linked,
            peak_spool_bytes,
            gate_metrics: staged_summary.gate_metrics,
        };
        drop(spool);
        drop(fallback_graph);
        drop(staging);
        Ok(summary)
    }
}
