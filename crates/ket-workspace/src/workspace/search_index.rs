//! Persistent, incrementally-maintained candidate search index for `ket_search`.
//!
//! Architecture:
//! - [`BaseSegment`]: immutable, sorted canonical `(module, name, id)` segment with flat
//!   string/posting arenas, per-file and per-module posting buckets, compact `u32` kind bitmasks,
//!   ACL scope/module metadata, and a hybrid delta-varint / bitset 3-byte ASCII-lowercased
//!   trigram index. Persisted atomically to `.ket/search/index.v1.bin` with a trailing SHA-256
//!   integrity digest.
//! - [`DeltaOverlay`]: LSM-style tombstone bitset plus canonical-position-indexed overlay entries
//!   for added, modified, or rename-affected nodes. Updated in `O(k log N)` via
//!   `SemanticGraph::diff_node_ids` + reverse-reference expansion, and persisted as a compact
//!   `.ket/search/delta.v1.bin` without rewriting the base segment until compaction.
//! - [`SearchIndexCache`]: `Arc<RwLock<...>>` cache shared between `KetWorkspaceServer` and
//!   HTTP `Snapshot`s, lazily loaded on first `ket_search` so non-search startups pay zero I/O.
//!
//! Security & Semantics Invariants:
//! - Indexes ONLY caller-safe rendered text (`render_safe_node_code`), `symbol`, and `signature`.
//!   Encrypted `BodyOnly` bodies, `OpaqueScope` ciphertexts, and `Secret` values never enter the
//!   index or touch disk.
//! - Preserves exact `totalMatching`, canonical `(module, name, id)` ordering, cursor pagination,
//!   `filtered` ACL flag, redaction markers, regex semantics, and `render_safe_node_code` errors.

use super::discovery::{
    collect_code_context_lines, effective_file_path, effective_file_path_meta, is_test_node,
    matches_file_filter, matches_kind_filter, matches_module_filter, normalize_rel_path,
    signature_has_keyword, QueryMatcher,
};
use super::read::{
    classify_node_meta_read_access, render_safe_node_code, render_safe_node_code_from_meta,
    NodeReadAccess,
};
use super::search_index_v3::{
    is_search_segment_filename, open_backed_from_manifest, save_v5_segment,
    save_v5_segment_streaming, BackedBaseSegment, BackedTrigramPosting, DecodedDocBlock,
    LoadedFilesHandle, LoadedModulesHandle, PartitionedFilterPlan,
};
#[cfg(test)]
use super::search_index_v3::{
    save_v3_segment_for_test, save_v4_segment_with_config, save_v5_segment_with_config,
    PartitionConfig,
};
use ket_core::{
    extract_contract_refs, CacheMetricsSnapshot, NodeId, NodeKind, SearchReadTelemetry,
    SemanticGraph, SemanticNode, SemanticNodeMeta, SymbolRefTarget, WorkspaceCacheBudgets,
};
use ket_crypto::CapabilityPolicy;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, OnceLock, RwLock};
use std::thread;

pub(super) const INDEX_MAGIC: &[u8; 8] = b"KETSIDX1";
const DELTA_MAGIC: &[u8; 8] = b"KETSDEL1";
const FORMAT_VERSION: u32 = 1;
const BASE_FORMAT_VERSION_V2: u32 = 2;
pub(super) const BASE_FORMAT_VERSION_V3: u32 = 3;
pub(super) const BASE_FORMAT_VERSION_V4: u32 = 4;
pub(super) const BASE_FORMAT_VERSION_V5: u32 = 5;
pub(super) const SEARCH_FLAG_ZSTD: u32 = 1;
pub(super) const SEARCH_FLAG_EXTERNAL_SEG: u32 = 2;
const SEARCH_ZSTD_BLOCK_BYTES: usize = 1024 * 1024;
pub(super) const SEARCH_ZSTD_LEVEL: i32 = 1;
const MAX_SEARCH_INDEX_UNCOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;
const INDEX_FILE_NAME: &str = "index.v1.bin";
const DELTA_FILE_NAME: &str = "delta.v1.bin";

/// Number of overlay/tombstone mutations before compacting into a fresh base segment.
const COMPACTION_MAX_MUTATIONS: usize = 2048;
/// Minimum doc count before dense trigrams switch from delta-varint to bitset encoding.
const BITSET_MIN_DOCS: usize = 64;
/// Maximum candidates before we lazily materialize `doc_nodes` for O(1) `Arc<SemanticNode>` access.
const LAZY_DOC_NODES_THRESHOLD: usize = 64;
/// Maximum parallel worker threads for building a base segment.
const MAX_BUILD_THREADS: usize = 8;
/// Minimum nodes to parallelize base segment extraction.
const PARALLEL_BUILD_THRESHOLD: usize = 1024;

const KIND_BIT_FUNCTION: u32 = 1 << 0;
const KIND_BIT_TYPE: u32 = 1 << 1;
const KIND_BIT_CONST: u32 = 1 << 2;
const KIND_BIT_CLASS: u32 = 1 << 3;
const KIND_BIT_STATEMENT: u32 = 1 << 4;
const KIND_BIT_ASSET: u32 = 1 << 5;
const KIND_BIT_DB_TABLE: u32 = 1 << 6;
const KIND_BIT_DB_COLUMN: u32 = 1 << 7;
const KIND_BIT_DB_MIGRATION: u32 = 1 << 8;
const KIND_BIT_HTTP_ROUTE: u32 = 1 << 9;
const KIND_BIT_TAURI_COMMAND: u32 = 1 << 10;
const KIND_BIT_GRAPHQL_TYPE: u32 = 1 << 11;
const KIND_BIT_GRAPHQL_OPERATION: u32 = 1 << 12;
const KIND_BIT_ENV_VAR: u32 = 1 << 13;
const KIND_BIT_PACKAGE_DEP: u32 = 1 << 14;
const KIND_BIT_SECRET: u32 = 1 << 15;
const KIND_BIT_RESOURCE_DOCUMENT: u32 = 1 << 16;
const KIND_BIT_RESOURCE_ENTRY: u32 = 1 << 17;
const KIND_BIT_RESOURCE_SCHEMA: u32 = 1 << 18;
const KIND_BIT_HEADING: u32 = 1 << 19;
const KIND_BIT_SECTION: u32 = 1 << 20;
const KIND_BIT_CODE_BLOCK: u32 = 1 << 21;
const KIND_BIT_STRUCT: u32 = 1 << 22;
const KIND_BIT_ENUM: u32 = 1 << 23;
const KIND_BIT_INTERFACE: u32 = 1 << 24;
const KIND_BIT_TRAIT: u32 = 1 << 25;
const KIND_BIT_TEST: u32 = 1 << 26;
const KIND_BIT_POLYGLOT: u32 = 1 << 27;
const KIND_BIT_RESOURCE: u32 = 1 << 28;

const FLAG_OPAQUE_SCOPE: u8 = 1 << 0;
const FLAG_BODY_ONLY: u8 = 1 << 1;
const FLAG_SECRET: u8 = 1 << 2;
const FLAG_RENDER_MATCHES_BODY: u8 = 1 << 3;
const FLAG_HAS_RENDER_ERROR: u8 = 1 << 4;
const FLAG_HAS_SECRET_META_SCOPE: u8 = 1 << 5;

pub(super) const NONE_IDX: u32 = u32::MAX;

/// Pack a 3-byte ASCII-lowercased trigram into a `u32`.
#[inline]
const fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32)
}

/// Extract all ASCII-lowercased 3-byte windows from `bytes` into `out`.
#[inline]
fn push_trigrams(bytes: &[u8], out: &mut Vec<u32>) {
    if bytes.len() < 3 {
        return;
    }
    let mut b0 = bytes[0].to_ascii_lowercase();
    let mut b1 = bytes[1].to_ascii_lowercase();
    for &raw in &bytes[2..] {
        let b2 = raw.to_ascii_lowercase();
        out.push(pack_trigram(b0, b1, b2));
        b0 = b1;
        b1 = b2;
    }
}

/// Extract deduplicated, sorted trigrams for a node's searchable fields (`symbol`, `signature`,
/// and each line of caller-safe rendered code).
fn extract_node_trigrams(
    module: &str,
    name: &str,
    signature: &str,
    rendered_code: &str,
    scratch: &mut Vec<u32>,
) {
    scratch.clear();
    let mod_bytes = module.as_bytes();
    let name_bytes = name.as_bytes();
    push_trigrams(mod_bytes, scratch);
    let bridge_start = mod_bytes.len().saturating_sub(2);
    let bridge_end = name_bytes.len().min(2);
    let mut bridge = [0u8; 6];
    let mut blen = 0usize;
    for &b in &mod_bytes[bridge_start..] {
        bridge[blen] = b;
        blen += 1;
    }
    bridge[blen] = b':';
    blen += 1;
    bridge[blen] = b':';
    blen += 1;
    for &b in &name_bytes[..bridge_end] {
        bridge[blen] = b;
        blen += 1;
    }
    push_trigrams(&bridge[..blen], scratch);
    push_trigrams(name_bytes, scratch);

    push_trigrams(signature.as_bytes(), scratch);
    for line in rendered_code.lines() {
        push_trigrams(line.as_bytes(), scratch);
    }
    scratch.sort_unstable();
    scratch.dedup();
}

/// Zero-copy fast path for `render_safe_node_code` using an O(1) caller-supplied name map
/// before falling back to `graph`, avoiding file-backed `.kgraph` lookups on span-indexed nodes.
fn render_safe_node_code_cow_with_names<'a, F>(
    node: &'a SemanticNode,
    lookup_name: F,
    graph: &SemanticGraph,
) -> Result<Cow<'a, str>, String>
where
    F: Fn(&str) -> Option<&'a str>,
{
    if node.is_opaque_scope() || node.is_body_only() || node.kind.is_secret() {
        return render_safe_node_code(node, graph).map(Cow::Owned);
    }
    if node.is_span_indexed() {
        if node.symbol_spans.is_empty() {
            return Ok(Cow::Borrowed(node.body.as_str()));
        }
        let code = node.body.as_str();
        let mut sorted = true;
        for pair in node.symbol_spans.windows(2) {
            if (pair[0].start, pair[0].end) > (pair[1].start, pair[1].end) {
                sorted = false;
                break;
            }
        }
        let ordered_owned;
        let ordered: Vec<&ket_core::SymbolSpanRef> = if sorted {
            Vec::new()
        } else {
            ordered_owned = {
                let mut v: Vec<&ket_core::SymbolSpanRef> = node.symbol_spans.iter().collect();
                v.sort_by_key(|s| (s.start, s.end));
                v
            };
            ordered_owned
        };

        let mut any_changed = false;
        let mut prev_end = 0usize;
        let check_span = |span: &ket_core::SymbolSpanRef,
                          prev_end: &mut usize,
                          any_changed: &mut bool|
         -> Result<(), String> {
            if span.start > span.end
                || span.end > code.len()
                || !code.is_char_boundary(span.start)
                || !code.is_char_boundary(span.end)
            {
                return Err(format!(
                    "Invalid symbol span {}..{} for body of length {}",
                    span.start,
                    span.end,
                    code.len()
                ));
            }
            if span.start < *prev_end {
                return Ok(());
            }
            *prev_end = span.end;
            let target_name_owned;
            let target_name = match &span.target {
                SymbolRefTarget::SelfDecl => node.name.as_str(),
                SymbolRefTarget::Node { node_id } => {
                    if let Some(fast) = lookup_name(node_id) {
                        fast
                    } else if graph.is_file_backed() {
                        target_name_owned = graph.try_get_node_name(node_id)?.ok_or_else(|| {
                            format!("Dangling symbol reference {node_id} during projection")
                        })?;
                        target_name_owned.as_str()
                    } else {
                        graph
                            .get_node(node_id)
                            .ok_or_else(|| {
                                format!("Dangling symbol reference {node_id} during projection")
                            })?
                            .name
                            .as_str()
                    }
                }
            };
            if &code[span.start..span.end] != target_name {
                *any_changed = true;
            }
            Ok(())
        };

        if sorted {
            for span in &node.symbol_spans {
                check_span(span, &mut prev_end, &mut any_changed)?;
            }
        } else {
            for span in ordered {
                check_span(span, &mut prev_end, &mut any_changed)?;
            }
        }
        if !any_changed {
            return Ok(Cow::Borrowed(code));
        }
        return ket_core::render_node_body(node, graph).map(Cow::Owned);
    }
    if !node.body.contains("@{") {
        return Ok(Cow::Borrowed(node.body.as_str()));
    }
    ket_core::render_node_body(node, graph).map(Cow::Owned)
}

/// Zero-copy fast path for `render_safe_node_code` that borrows `&node.body` when the node is
/// public and span projection leaves the source bytes unchanged.
pub(crate) fn render_safe_node_code_cow<'a>(
    node: &'a SemanticNode,
    graph: &SemanticGraph,
) -> Result<Cow<'a, str>, String> {
    render_safe_node_code_cow_with_names(node, |_| None, graph)
}

const fn node_kind_bit(kind: &NodeKind) -> u32 {
    match kind {
        NodeKind::Function => KIND_BIT_FUNCTION,
        NodeKind::Type => KIND_BIT_TYPE,
        NodeKind::Const => KIND_BIT_CONST,
        NodeKind::Class => KIND_BIT_CLASS,
        NodeKind::Statement => KIND_BIT_STATEMENT,
        NodeKind::Asset => KIND_BIT_ASSET,
        NodeKind::DbTable => KIND_BIT_DB_TABLE,
        NodeKind::DbColumn => KIND_BIT_DB_COLUMN,
        NodeKind::DbMigration => KIND_BIT_DB_MIGRATION,
        NodeKind::HttpRoute => KIND_BIT_HTTP_ROUTE,
        NodeKind::TauriCommand => KIND_BIT_TAURI_COMMAND,
        NodeKind::GraphQlType => KIND_BIT_GRAPHQL_TYPE,
        NodeKind::GraphQlOperation => KIND_BIT_GRAPHQL_OPERATION,
        NodeKind::EnvVar => KIND_BIT_ENV_VAR,
        NodeKind::PackageDep => KIND_BIT_PACKAGE_DEP,
        NodeKind::Secret => KIND_BIT_SECRET,
        NodeKind::ResourceDocument => KIND_BIT_RESOURCE_DOCUMENT,
        NodeKind::ResourceEntry => KIND_BIT_RESOURCE_ENTRY,
        NodeKind::ResourceSchema => KIND_BIT_RESOURCE_SCHEMA,
        NodeKind::Heading => KIND_BIT_HEADING,
        NodeKind::Section => KIND_BIT_SECTION,
        NodeKind::CodeBlock => KIND_BIT_CODE_BLOCK,
    }
}

fn compute_kind_bits(node: &SemanticNode) -> u32 {
    let mut bits = node_kind_bit(&node.kind);
    if node.kind == NodeKind::Type {
        let sig = node.contract.signature.as_str();
        if signature_has_keyword(sig, "struct") {
            bits |= KIND_BIT_STRUCT;
        }
        if signature_has_keyword(sig, "enum") {
            bits |= KIND_BIT_ENUM;
        }
        if signature_has_keyword(sig, "interface") {
            bits |= KIND_BIT_INTERFACE;
        }
        if signature_has_keyword(sig, "trait") {
            bits |= KIND_BIT_TRAIT;
        }
    }
    if is_test_node(node) {
        bits |= KIND_BIT_TEST;
    }
    if node.kind.is_polyglot_resource() {
        bits |= KIND_BIT_POLYGLOT;
    }
    if node.kind.is_resource_semantic() || node.kind.is_polyglot_resource() {
        bits |= KIND_BIT_RESOURCE;
    }
    bits
}

fn compile_kind_filter_mask(filter: &str) -> u32 {
    let mut mask = 0u32;
    for raw_part in filter.split(',') {
        let part = raw_part.trim().to_ascii_lowercase();
        if part.is_empty() {
            continue;
        }
        mask |= match part.as_str() {
            "function" | "fn" | "func" => KIND_BIT_FUNCTION,
            "type" => KIND_BIT_TYPE,
            "const" | "var" | "constant" => KIND_BIT_CONST,
            "class" => KIND_BIT_CLASS,
            "statement" => KIND_BIT_STATEMENT,
            "asset" => KIND_BIT_ASSET,
            "db_table" => KIND_BIT_DB_TABLE,
            "db_column" => KIND_BIT_DB_COLUMN,
            "db_migration" => KIND_BIT_DB_MIGRATION,
            "http_route" => KIND_BIT_HTTP_ROUTE,
            "tauri_command" => KIND_BIT_TAURI_COMMAND,
            "graph_ql_type" | "graphql_type" => KIND_BIT_GRAPHQL_TYPE,
            "graph_ql_operation" | "graphql_operation" => KIND_BIT_GRAPHQL_OPERATION,
            "env_var" => KIND_BIT_ENV_VAR,
            "package_dep" => KIND_BIT_PACKAGE_DEP,
            "secret" => KIND_BIT_SECRET,
            "resource_document" => KIND_BIT_RESOURCE_DOCUMENT,
            "resource_entry" => KIND_BIT_RESOURCE_ENTRY,
            "resource_schema" => KIND_BIT_RESOURCE_SCHEMA,
            "heading" => KIND_BIT_HEADING,
            "section" => KIND_BIT_SECTION,
            "code_block" => KIND_BIT_CODE_BLOCK,
            "struct" => KIND_BIT_STRUCT,
            "enum" => KIND_BIT_ENUM,
            "interface" => KIND_BIT_INTERFACE,
            "trait" => KIND_BIT_TRAIT,
            "test" => KIND_BIT_TEST,
            "polyglot" => KIND_BIT_POLYGLOT,
            "resource" => KIND_BIT_RESOURCE,
            _ => 0,
        };
    }
    mask
}

/// Zero-allocation ASCII case-insensitive substring check (`needle_lower` must be ASCII-lowercased).
#[inline]
pub(crate) fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if nlen > haystack.len() {
        return false;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    if nlen == 1 {
        return if first == first_upper {
            haystack.contains(&first)
        } else {
            haystack.iter().any(|&b| b == first || b == first_upper)
        };
    }
    let last = needle_lower[nlen - 1];
    let last_upper = last.to_ascii_uppercase();
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let b0 = haystack[i];
        if (b0 == first || b0 == first_upper)
            && (haystack[i + nlen - 1] == last || haystack[i + nlen - 1] == last_upper)
        {
            let mut matched = true;
            let mut j = 1usize;
            while j + 1 < nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Check if `symbol` (`module::name`) matches `matcher` without allocating a `String` for common
/// substring queries.
#[inline]
fn symbol_matches(module: &str, name: &str, matcher: &QueryMatcher) -> bool {
    match matcher {
        QueryMatcher::Substring {
            needle,
            case_sensitive,
        } => {
            if *case_sensitive {
                if name.contains(needle.as_str()) || module.contains(needle.as_str()) {
                    return true;
                }
                if needle.len() < 2 {
                    return false;
                }
                let boundary = needle.len() - 1;
                let mod_tail = &module.as_bytes()[module.len().saturating_sub(boundary)..];
                let name_head = &name.as_bytes()[..name.len().min(boundary)];
                let mut buf = Vec::with_capacity(mod_tail.len() + 2 + name_head.len());
                buf.extend_from_slice(mod_tail);
                buf.extend_from_slice(b"::");
                buf.extend_from_slice(name_head);
                buf.windows(needle.len()).any(|w| w == needle.as_bytes())
            } else {
                let nb = needle.as_bytes();
                if contains_ascii_ci(name.as_bytes(), nb)
                    || contains_ascii_ci(module.as_bytes(), nb)
                {
                    return true;
                }
                if nb.len() < 2 {
                    return false;
                }
                let boundary = nb.len() - 1;
                let mod_tail = &module.as_bytes()[module.len().saturating_sub(boundary)..];
                let name_head = &name.as_bytes()[..name.len().min(boundary)];
                let mut buf = Vec::with_capacity(mod_tail.len() + 2 + name_head.len());
                buf.extend_from_slice(mod_tail);
                buf.extend_from_slice(b"::");
                buf.extend_from_slice(name_head);
                contains_ascii_ci(&buf, nb)
            }
        }
        QueryMatcher::Regex(re) => {
            if re.is_match(name) {
                return true;
            }
            let symbol = format!("{module}::{name}");
            re.is_match(&symbol)
        }
    }
}

/// Fast boolean match check starting from lightweight [`SemanticNodeMeta`], decoding the heavy
/// node body only when `symbol` and `signature` do not already satisfy `matcher` (or when
/// `render_matches_body` is false and the node is public).
fn meta_matches_query_fast(
    meta: &SemanticNodeMeta,
    graph: &SemanticGraph,
    matcher: &QueryMatcher,
    render_matches_body: bool,
) -> Result<bool, String> {
    let rendered_from_meta = render_safe_node_code_from_meta(meta, graph)?;
    if symbol_matches(&meta.module, &meta.name, matcher) {
        if !render_matches_body && rendered_from_meta.is_none() {
            let Some(node) = graph.try_get_node_arc(&meta.id)? else {
                return Ok(false);
            };
            let _ = render_safe_node_code_cow(&node, graph)?;
        }
        return Ok(true);
    }
    if matcher.is_match_fast(&meta.contract.signature) {
        if !render_matches_body && rendered_from_meta.is_none() {
            let Some(node) = graph.try_get_node_arc(&meta.id)? else {
                return Ok(false);
            };
            let _ = render_safe_node_code_cow(&node, graph)?;
        }
        return Ok(true);
    }
    if let Some(rendered) = rendered_from_meta {
        return Ok(text_matches_query_fast(&rendered, matcher));
    }
    let Some(node) = graph.try_get_node_arc(&meta.id)? else {
        return Ok(false);
    };
    let rendered = if render_matches_body {
        Cow::Borrowed(node.body.as_str())
    } else {
        render_safe_node_code_cow(&node, graph)?
    };
    Ok(text_matches_query_fast(rendered.as_ref(), matcher))
}

fn text_matches_query_fast(rendered: &str, matcher: &QueryMatcher) -> bool {
    match matcher {
        QueryMatcher::Substring {
            needle,
            case_sensitive,
        } => {
            let has_newline = needle.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r');
            if !has_newline {
                if *case_sensitive {
                    rendered.contains(needle.as_str())
                } else {
                    contains_ascii_ci(rendered.as_bytes(), needle.as_bytes())
                }
            } else if *case_sensitive {
                rendered.lines().any(|line| line.contains(needle.as_str()))
            } else {
                rendered
                    .lines()
                    .any(|line| contains_ascii_ci(line.as_bytes(), needle.as_bytes()))
            }
        }
        QueryMatcher::Regex(re) => rendered.lines().any(|line| re.is_match(line)),
    }
}

/// Fast boolean match check for a candidate node without building `contextLines` JSON.
fn node_matches_query_fast(
    node: &SemanticNode,
    graph: &SemanticGraph,
    matcher: &QueryMatcher,
    render_matches_body: bool,
) -> Result<bool, String> {
    if symbol_matches(&node.module, &node.name, matcher) {
        if !render_matches_body {
            let _ = render_safe_node_code_cow(node, graph)?;
        }
        return Ok(true);
    }
    if matcher.is_match_fast(&node.contract.signature) {
        if !render_matches_body {
            let _ = render_safe_node_code_cow(node, graph)?;
        }
        return Ok(true);
    }
    let rendered = if render_matches_body {
        Cow::Borrowed(node.body.as_str())
    } else {
        render_safe_node_code_cow(node, graph)?
    };
    Ok(text_matches_query_fast(rendered.as_ref(), matcher))
}

/// Conservative extraction of guaranteed-present literal substrings (length >= 3) from a regex
/// pattern for trigram candidate pre-filtering.
///
/// Guarantees ZERO false negatives:
/// - Any pattern with top-level alternation `|` or inline flags `(?...)` returns an empty vec
///   (falls back cleanly to filtered scan).
/// - For `case_sensitive = false` regexes, excludes `'k'`/`'K'` and `'s'`/`'S'` from required
///   ASCII runs because Unicode simple case-folding maps `'k'` <-> U+212A (K) and `'s'` <->
///   U+017F (ſ), whose UTF-8 bytes differ from ASCII.
/// - Any quantified item that may repeat 0 times (`?`, `*`, `{0,...}`) is excluded.
pub(crate) fn extract_regex_required_trigrams(pattern: &str, case_sensitive: bool) -> Vec<u32> {
    let mut literals: Vec<String> = Vec::new();
    let chars: Vec<char> = pattern.chars().collect();
    if !extract_regex_seq(&chars, 0, chars.len(), case_sensitive, &mut literals) {
        return Vec::new();
    }
    let mut trigrams = Vec::new();
    for lit in literals {
        if lit.len() >= 3 {
            push_trigrams(lit.as_bytes(), &mut trigrams);
        }
    }
    trigrams.sort_unstable();
    trigrams.dedup();
    trigrams
}

#[inline]
const fn is_unicode_case_fold_safe_ascii(ch: char) -> bool {
    ch.is_ascii() && !matches!(ch, 'k' | 'K' | 's' | 'S')
}

/// Parse a quantifier immediately following an atom at `chars[pos]`.
/// Returns `(next_pos, may_be_zero)`.
fn parse_quantifier(chars: &[char], pos: usize) -> (usize, bool) {
    if pos >= chars.len() {
        return (pos, false);
    }
    match chars[pos] {
        '?' | '*' => {
            let mut next = pos + 1;
            if next < chars.len() && chars[next] == '?' {
                next += 1;
            }
            (next, true)
        }
        '+' => {
            let mut next = pos + 1;
            if next < chars.len() && chars[next] == '?' {
                next += 1;
            }
            (next, false)
        }
        '{' => {
            let mut j = pos + 1;
            let mut min_val: Option<usize> = None;
            while j < chars.len() && chars[j].is_ascii_digit() {
                let d = (chars[j] as u8 - b'0') as usize;
                min_val = Some(min_val.unwrap_or(0).saturating_mul(10).saturating_add(d));
                j += 1;
            }
            if min_val.is_none() {
                return (pos, false);
            }
            if j < chars.len() && chars[j] == ',' {
                j += 1;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if j < chars.len() && chars[j] == '}' {
                let mut next = j + 1;
                if next < chars.len() && chars[next] == '?' {
                    next += 1;
                }
                (next, min_val == Some(0))
            } else {
                (pos, false)
            }
        }
        _ => (pos, false),
    }
}

const fn find_matching_paren(chars: &[char], open_idx: usize, end: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut in_class = false;
    while i < end {
        let ch = chars[i];
        if ch == '\\' {
            i += 2;
            continue;
        }
        if in_class {
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '[' => in_class = true,
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

const fn find_matching_bracket(chars: &[char], open_idx: usize, end: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    if i < end && chars[i] == '^' {
        i += 1;
    }
    if i < end && chars[i] == ']' {
        i += 1;
    }
    let mut nested = 0usize;
    while i < end {
        let ch = chars[i];
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '[' && i + 1 < end && matches!(chars[i + 1], ':' | '.' | '=') {
            nested += 1;
            i += 2;
            continue;
        }
        if ch == ']' {
            if nested == 0 {
                return Some(i);
            }
            nested -= 1;
        }
        i += 1;
    }
    None
}

fn extract_regex_seq(
    chars: &[char],
    start: usize,
    end: usize,
    case_sensitive: bool,
    out: &mut Vec<String>,
) -> bool {
    let mut current = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if cur.len() >= 3 {
            out.push(std::mem::take(cur));
        } else {
            cur.clear();
        }
    };

    let mut i = start;
    while i < end {
        let ch = chars[i];
        match ch {
            '|' => {
                out.clear();
                return false;
            }
            '(' => {
                let Some(close) = find_matching_paren(chars, i, end) else {
                    return false;
                };
                if i + 1 < close && chars[i + 1] == '?' {
                    return false;
                }
                let (next_i, may_be_zero) = parse_quantifier(chars, close + 1);
                flush(&mut current, out);
                if !may_be_zero {
                    let mut sub = Vec::new();
                    if extract_regex_seq(chars, i + 1, close, case_sensitive, &mut sub) {
                        out.extend(sub);
                    }
                }
                i = next_i;
            }
            '[' => {
                flush(&mut current, out);
                let Some(close) = find_matching_bracket(chars, i, end) else {
                    return false;
                };
                let (next_i, _) = parse_quantifier(chars, close + 1);
                i = next_i;
            }
            '.' | '^' | '$' => {
                flush(&mut current, out);
                let (next_i, _) = parse_quantifier(chars, i + 1);
                i = next_i;
            }
            '\\' => {
                if i + 1 >= end {
                    return false;
                }
                let esc = chars[i + 1];
                let literal_ch = match esc {
                    '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^'
                    | '$' | '|' | '/' | '-' | ':' | '_' => Some(esc),
                    't' => Some('\t'),
                    'n' => Some('\n'),
                    'r' => Some('\r'),
                    _ => None,
                };
                let atom_end = if matches!(esc, 'p' | 'P' | 'x' | 'u' | 'U') {
                    return false;
                } else {
                    i + 2
                };
                let (next_i, may_be_zero) = parse_quantifier(chars, atom_end);
                if let Some(lit) = literal_ch {
                    let safe = if case_sensitive {
                        true
                    } else {
                        is_unicode_case_fold_safe_ascii(lit)
                    };
                    if !may_be_zero && safe && lit != '\n' && lit != '\r' {
                        current.push(lit);
                        if next_i > atom_end {
                            flush(&mut current, out);
                        }
                    } else {
                        flush(&mut current, out);
                    }
                } else {
                    flush(&mut current, out);
                }
                i = next_i;
            }
            '?' | '*' | '+' | ')' | '{' | '}' => {
                flush(&mut current, out);
                i += 1;
            }
            _ => {
                let (next_i, may_be_zero) = parse_quantifier(chars, i + 1);
                let safe = if case_sensitive {
                    true
                } else {
                    is_unicode_case_fold_safe_ascii(ch)
                };
                if !may_be_zero && safe && ch != '\n' && ch != '\r' {
                    current.push(ch);
                    if next_i > i + 1 {
                        flush(&mut current, out);
                    }
                } else {
                    flush(&mut current, out);
                }
                i = next_i;
            }
        }
    }
    flush(&mut current, out);
    true
}


#[inline]
fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        result |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
    None
}


#[derive(Debug, Clone, Copy)]
pub(super) struct BaseDocMeta {
    pub(super) node_id_off: u32,
    pub(super) node_id_len: u32,
    pub(super) name_off: u32,
    pub(super) name_len: u32,
    pub(super) module_idx: u32,
    pub(super) file_idx: u32,
    pub(super) kind_bits: u32,
    pub(super) scope_idx: u32,
    pub(super) flags: u8,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ModuleBucket {
    pub(super) raw_off: u32,
    pub(super) raw_len: u32,
    pub(super) slash_off: u32,
    pub(super) slash_len: u32,
    pub(super) doc_ids_off: u32,
    pub(super) doc_ids_len: u32,
    pub(super) has_module_acl_nodes: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FileBucket {
    pub(super) path_off: u32,
    pub(super) path_len: u32,
    pub(super) doc_ids_off: u32,
    pub(super) doc_ids_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct ScopeEntry {
    off: u32,
    len: u32,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TrigramEntry {
    pub(super) trigram: u32,
    pub(super) count: u32,
    /// `0` = delta-varint bytes in `posting_bytes[offset .. offset + byte_len]`.
    /// `1` = bitset words in `bitset_words[offset .. offset + bitset_word_len]`.
    pub(super) is_bitset: u8,
    pub(super) offset: u64,
    pub(super) byte_len: u32,
}

#[derive(Debug)]
struct InMemoryBaseSegment {
    string_arena: Vec<u8>,
    docs: Vec<BaseDocMeta>,
    modules: Vec<ModuleBucket>,
    module_doc_ids: Vec<u32>,
    files: Vec<FileBucket>,
    file_doc_ids: Vec<u32>,
    trigram_entries: Vec<TrigramEntry>,
    posting_bytes: Vec<u8>,
    bitset_words: Vec<u64>,
    bitset_word_len: usize,
    node_id_to_doc: OnceLock<HashMap<Box<str>, u32>>,
    doc_nodes: OnceLock<Vec<Option<Arc<SemanticNode>>>>,
}

impl InMemoryBaseSegment {
    #[inline]
    fn arena_str(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start + len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    #[inline]
    fn doc_node_id(&self, doc_id: u32) -> &str {
        let d = &self.docs[doc_id as usize];
        self.arena_str(d.node_id_off, d.node_id_len)
    }

    #[inline]
    fn module_raw(&self, module_idx: usize) -> &str {
        let m = &self.modules[module_idx];
        self.arena_str(m.raw_off, m.raw_len)
    }

    #[inline]
    fn module_slash(&self, module_idx: usize) -> &str {
        let m = &self.modules[module_idx];
        self.arena_str(m.slash_off, m.slash_len)
    }

    #[inline]
    fn module_docs(&self, module_idx: usize) -> &[u32] {
        let m = &self.modules[module_idx];
        let start = m.doc_ids_off as usize;
        &self.module_doc_ids[start..start + m.doc_ids_len as usize]
    }

    #[inline]
    fn file_path(&self, file_idx: usize) -> &str {
        let f = &self.files[file_idx];
        self.arena_str(f.path_off, f.path_len)
    }

    #[inline]
    fn file_docs(&self, file_idx: usize) -> &[u32] {
        let f = &self.files[file_idx];
        let start = f.doc_ids_off as usize;
        &self.file_doc_ids[start..start + f.doc_ids_len as usize]
    }

    fn node_id_map(&self) -> &HashMap<Box<str>, u32> {
        self.node_id_to_doc.get_or_init(|| {
            let mut map = HashMap::with_capacity(self.docs.len());
            for (idx, d) in self.docs.iter().enumerate() {
                let id = self.arena_str(d.node_id_off, d.node_id_len);
                map.insert(Box::from(id), idx as u32);
            }
            map
        })
    }

    fn lookup_doc_id(&self, node_id: &str) -> Option<u32> {
        self.node_id_map().get(node_id).copied()
    }

    fn find_doc_by_canonical(&self, module: &str, name: &str, node_id: &str) -> Option<u32> {
        self.docs
            .binary_search_by(|d| {
                let m = &self.modules[d.module_idx as usize];
                let dm = self.arena_str(m.raw_off, m.raw_len);
                let dn = self.arena_str(d.name_off, d.name_len);
                let did = self.arena_str(d.node_id_off, d.node_id_len);
                (dm, dn, did).cmp(&(module, name, node_id))
            })
            .ok()
            .map(|idx| idx as u32)
    }

    fn canonical_insert_position(&self, module: &str, name: &str, node_id: &str) -> u32 {
        self.docs.partition_point(|d| {
            let m = &self.modules[d.module_idx as usize];
            let dm = self.arena_str(m.raw_off, m.raw_len);
            let dn = self.arena_str(d.name_off, d.name_len);
            let did = self.arena_str(d.node_id_off, d.node_id_len);
            (dm, dn, did) < (module, name, node_id)
        }) as u32
    }

    fn ensure_doc_nodes(&self, graph: &SemanticGraph) -> &[Option<Arc<SemanticNode>>] {
        self.doc_nodes.get_or_init(|| {
            let mut slots: Vec<Option<Arc<SemanticNode>>> = vec![None; self.docs.len()];
            if let Some(id_map) = self.node_id_to_doc.get() {
                for node in graph.nodes.values_arc() {
                    if let Some(&doc_id) = id_map.get(node.id.as_str()) {
                        slots[doc_id as usize] = Some(node);
                    }
                }
            } else {
                for node in graph.nodes.values_arc() {
                    if let Some(doc_id) =
                        self.find_doc_by_canonical(&node.module, &node.name, &node.id)
                    {
                        slots[doc_id as usize] = Some(node);
                    }
                }
            }
            slots
        })
    }

    #[inline]
    fn lookup_trigram(&self, trigram: u32) -> Option<TrigramEntry> {
        self.trigram_entries
            .binary_search_by_key(&trigram, |e| e.trigram)
            .ok()
            .map(|idx| self.trigram_entries[idx])
    }

    #[inline]
    fn posting_bitset(&self, entry: &TrigramEntry) -> &[u64] {
        let start = entry.offset as usize;
        &self.bitset_words[start..start + self.bitset_word_len]
    }

    #[inline]
    fn posting_varint_bytes(&self, entry: &TrigramEntry) -> &[u8] {
        let start = entry.offset as usize;
        &self.posting_bytes[start..start + entry.byte_len as usize]
    }
}

#[derive(Debug)]
enum BaseSegmentStorage {
    InMemory(Box<InMemoryBaseSegment>),
    FileBacked(Arc<BackedBaseSegment>),
}

enum ModulesView<'a> {
    InMemory(&'a InMemoryBaseSegment),
    Backed(LoadedModulesHandle),
}

impl ModulesView<'_> {
    #[inline]
    fn buckets(&self) -> &[ModuleBucket] {
        match self {
            Self::InMemory(m) => &m.modules,
            Self::Backed(m) => &m.modules,
        }
    }

    #[inline]
    fn arena_str(&self, off: u32, len: u32) -> &str {
        match self {
            Self::InMemory(m) => m.arena_str(off, len),
            Self::Backed(m) => m.arena_str(off, len),
        }
    }

    #[inline]
    fn module_raw(&self, idx: usize) -> &str {
        match self {
            Self::InMemory(m) => m.module_raw(idx),
            Self::Backed(m) => m.module_raw(idx),
        }
    }

    #[inline]
    fn module_slash(&self, idx: usize) -> &str {
        match self {
            Self::InMemory(m) => m.module_slash(idx),
            Self::Backed(m) => m.module_slash(idx),
        }
    }

    #[inline]
    fn module_docs(&self, idx: usize) -> &[u32] {
        match self {
            Self::InMemory(m) => m.module_docs(idx),
            Self::Backed(m) => m.module_docs(idx),
        }
    }
}

enum FilesView<'a> {
    InMemory(&'a InMemoryBaseSegment),
    Backed(LoadedFilesHandle),
}

impl FilesView<'_> {
    #[inline]
    fn buckets(&self) -> &[FileBucket] {
        match self {
            Self::InMemory(m) => &m.files,
            Self::Backed(f) => &f.files,
        }
    }

    #[inline]
    fn arena_str(&self, off: u32, len: u32) -> &str {
        match self {
            Self::InMemory(m) => m.arena_str(off, len),
            Self::Backed(f) => f.arena_str(off, len),
        }
    }

    #[inline]
    fn file_path(&self, idx: usize) -> &str {
        match self {
            Self::InMemory(m) => m.file_path(idx),
            Self::Backed(f) => f.file_path(idx),
        }
    }

    #[inline]
    fn file_docs(&self, idx: usize) -> &[u32] {
        match self {
            Self::InMemory(m) => m.file_docs(idx),
            Self::Backed(f) => f.file_docs(idx),
        }
    }
}

enum TrigramPosting<'a> {
    InMemory {
        mem: &'a InMemoryBaseSegment,
        entry: TrigramEntry,
    },
    Backed(BackedTrigramPosting),
}

impl TrigramPosting<'_> {
    #[inline]
    const fn entry(&self) -> TrigramEntry {
        match self {
            Self::InMemory { entry, .. } => *entry,
            Self::Backed(b) => b.entry,
        }
    }

    #[inline]
    fn bitset_words(&self) -> &[u64] {
        match self {
            Self::InMemory { mem, entry } => mem.posting_bitset(entry),
            Self::Backed(b) => b.bitset_words(),
        }
    }

    #[inline]
    fn varint_bytes(&self) -> &[u8] {
        match self {
            Self::InMemory { mem, entry } => mem.posting_varint_bytes(entry),
            Self::Backed(b) => b.varint_bytes(),
        }
    }

    fn decode_to_vec(&self) -> Vec<u32> {
        let entry = self.entry();
        let mut out = Vec::with_capacity(entry.count as usize);
        if entry.is_bitset != 0 {
            let words = self.bitset_words();
            for (w_idx, &word_raw) in words.iter().enumerate() {
                let mut word = word_raw;
                let base = (w_idx as u32) << 6;
                while word != 0 {
                    let tz = word.trailing_zeros();
                    out.push(base + tz);
                    word &= word - 1;
                }
            }
        } else {
            let bytes = self.varint_bytes();
            let mut pos = 0usize;
            if let Some(first) = read_varint_u32(bytes, &mut pos) {
                let mut doc = first;
                out.push(doc);
                for _ in 1..entry.count {
                    let Some(delta) = read_varint_u32(bytes, &mut pos) else {
                        break;
                    };
                    doc = doc.saturating_add(delta);
                    out.push(doc);
                }
            }
        }
        out
    }
}

enum DocMetaCursor<'a> {
    InMemory(&'a InMemoryBaseSegment),
    FileBacked {
        backed: &'a BackedBaseSegment,
        cached_block_idx: usize,
        cached_block: Option<Arc<DecodedDocBlock>>,
    },
}

impl<'a> DocMetaCursor<'a> {
    fn new(base: &'a BaseSegment) -> Self {
        match &base.storage {
            BaseSegmentStorage::InMemory(m) => Self::InMemory(m),
            BaseSegmentStorage::FileBacked(b) => Self::FileBacked {
                backed: b,
                cached_block_idx: usize::MAX,
                cached_block: None,
            },
        }
    }

    fn get(&mut self, doc_id: u32) -> Result<(BaseDocMeta, &str), String> {
        let (meta, nid, _) = self.get_with_module(doc_id)?;
        Ok((meta, nid))
    }

    fn get_with_module(&mut self, doc_id: u32) -> Result<(BaseDocMeta, &str, &str), String> {
        match self {
            Self::InMemory(m) => {
                let meta = m.docs[doc_id as usize];
                let nid = m.doc_node_id(doc_id);
                let module_raw = m.module_raw(meta.module_idx as usize);
                Ok((meta, nid, module_raw))
            }
            Self::FileBacked {
                backed,
                cached_block_idx,
                cached_block,
            } => {
                let block_idx = (doc_id as usize) / 2048;
                if *cached_block_idx != block_idx || cached_block.is_none() {
                    let loaded = backed.load_doc_block(block_idx)?;
                    *cached_block_idx = block_idx;
                    *cached_block = Some(loaded);
                }
                let block = cached_block.as_ref().unwrap();
                let local_idx = block
                    .local_idx(doc_id)
                    .ok_or_else(|| format!("Doc {doc_id} missing from search doc block {block_idx}"))?;
                Ok((
                    *block.doc_meta(local_idx),
                    block.doc_node_id(local_idx),
                    block.doc_module_raw(local_idx),
                ))
            }
        }
    }
}

#[derive(Debug)]
struct BaseSegment {
    base_merkle_root: String,
    doc_count: usize,
    bitset_word_len: usize,
    scopes: Vec<String>,
    opaque_scope_indices: Vec<u32>,
    secret_scope_indices: Vec<u32>,
    opaque_doc_count: u32,
    render_error_docs: Vec<u32>,
    body_only_sig_dependents: BTreeMap<NodeId, Vec<NodeId>>,
    storage: BaseSegmentStorage,
}

impl BaseSegment {
    #[inline]
    const fn doc_count(&self) -> usize {
        self.doc_count
    }

    #[inline]
    const fn is_file_backed(&self) -> bool {
        matches!(self.storage, BaseSegmentStorage::FileBacked(_))
    }

    #[inline]
    fn is_partitioned(&self) -> bool {
        matches!(&self.storage, BaseSegmentStorage::FileBacked(b) if b.is_partitioned())
    }

    #[inline]
    fn scope_str(&self, scope_idx: usize) -> &str {
        self.scopes[scope_idx].as_str()
    }

    fn load_modules(&self) -> Result<ModulesView<'_>, String> {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(ModulesView::InMemory(m)),
            BaseSegmentStorage::FileBacked(b) => b.load_legacy_modules().map(ModulesView::Backed),
        }
    }

    fn load_files(&self) -> Result<FilesView<'_>, String> {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(FilesView::InMemory(m)),
            BaseSegmentStorage::FileBacked(b) => b.load_legacy_files().map(FilesView::Backed),
        }
    }

    fn lookup_trigram(&self, trigram: u32) -> Result<Option<TrigramPosting<'_>>, String> {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(m.lookup_trigram(trigram).map(|entry| {
                TrigramPosting::InMemory { mem: m, entry }
            })),
            BaseSegmentStorage::FileBacked(b) => {
                b.lookup_trigram(trigram).map(|opt| opt.map(TrigramPosting::Backed))
            }
        }
    }

    fn find_doc_by_canonical(
        &self,
        module: &str,
        name: &str,
        node_id: &str,
    ) -> Result<Option<u32>, String> {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(m.find_doc_by_canonical(module, name, node_id)),
            BaseSegmentStorage::FileBacked(b) => b.find_doc_by_canonical(module, name, node_id),
        }
    }

    fn lookup_doc_id_for_edit(
        &self,
        node_id: &str,
        old_node: Option<&SemanticNode>,
    ) -> Result<Option<u32>, String> {
        if let Some(n) = old_node {
            if let Some(found) = self.find_doc_by_canonical(&n.module, &n.name, &n.id)? {
                return Ok(Some(found));
            }
        }
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(m.lookup_doc_id(node_id)),
            BaseSegmentStorage::FileBacked(_) => Ok(None),
        }
    }

    fn canonical_insert_position(
        &self,
        module: &str,
        name: &str,
        node_id: &str,
    ) -> Result<u32, String> {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => Ok(m.canonical_insert_position(module, name, node_id)),
            BaseSegmentStorage::FileBacked(b) => b.canonical_insert_position(module, name, node_id),
        }
    }

    fn doc_nodes_if_in_memory(&self, graph: &SemanticGraph, should_init: bool) -> Option<&[Option<Arc<SemanticNode>>]> {
        if graph.is_file_backed() {
            return None;
        }
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => {
                if should_init {
                    Some(m.ensure_doc_nodes(graph))
                } else {
                    m.doc_nodes.get().map(Vec::as_slice)
                }
            }
            BaseSegmentStorage::FileBacked(_) => None,
        }
    }

    #[inline]
    const fn bitset_contains(words: &[u64], doc_id: u32) -> bool {
        let w = (doc_id as usize) >> 6;
        let b = (doc_id as usize) & 63;
        w < words.len() && ((words[w] >> b) & 1) != 0
    }

    fn any_live_doc_matching<F>(&self, overlay: &DeltaOverlay, mut pred: F) -> Result<bool, String>
    where
        F: FnMut(u32, &BaseDocMeta) -> bool,
    {
        match &self.storage {
            BaseSegmentStorage::InMemory(m) => {
                for (did, d) in m.docs.iter().enumerate() {
                    let doc_id = did as u32;
                    if !overlay.is_tombstoned(doc_id) && pred(doc_id, d) {
                        return Ok(true);
                    }
                }
            }
            BaseSegmentStorage::FileBacked(b) => {
                for block_idx in 0..b.doc_block_count() {
                    let block = b.load_doc_block(block_idx)?;
                    for (local_idx, d) in block.docs.iter().enumerate() {
                        let doc_id = block.first_doc_id + local_idx as u32;
                        if !overlay.is_tombstoned(doc_id) && pred(doc_id, d) {
                            return Ok(true);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    /// Build a [`BaseSegment`] from `graph`, parallelizing per-node trigram extraction across CPU
    /// cores when the graph exceeds `PARALLEL_BUILD_THRESHOLD`.
    fn build(graph: &SemanticGraph) -> Self {
        const fn varint_u32_len(mut value: u32) -> usize {
            let mut len = 1usize;
            while value >= 0x80 {
                value >>= 7;
                len += 1;
            }
            len
        }

        struct ChunkPosting {
            count: u32,
            first_doc: u32,
            last_doc: u32,
            tail_bytes: Vec<u8>,
        }

        struct RawDocInfo {
            kind_bits: u32,
            scope_id: Option<String>,
            flags: u8,
            body_only_sig_refs: Vec<NodeId>,
        }

        struct ChunkOutput {
            doc_infos: Vec<RawDocInfo>,
            postings: HashMap<u32, ChunkPosting>,
        }

        fn extract_raw_doc_info(
            node: &SemanticNode,
            graph: &SemanticGraph,
            tg_scratch: &mut Vec<u32>,
        ) -> (RawDocInfo, bool) {
            let mut flags = 0u8;
            let mut scope_id = None;
            let mut body_only_sig_refs = Vec::new();
            if node.is_opaque_scope() {
                flags |= FLAG_OPAQUE_SCOPE;
                scope_id = node.confidentiality_scope().map(str::to_owned);
            } else if node.is_body_only() {
                flags |= FLAG_BODY_ONLY;
                body_only_sig_refs =
                    extract_contract_refs(&node.contract, node.is_span_indexed());
            } else if node.kind.is_secret() {
                flags |= FLAG_SECRET;
                if let Some(ref meta) = node.secret_metadata {
                    flags |= FLAG_HAS_SECRET_META_SCOPE;
                    scope_id = Some(meta.scope_id.clone());
                }
            }
            let kind_bits = compute_kind_bits(node);

            if let Ok(rendered) = render_safe_node_code_cow(node, graph) {
                if !node.is_opaque_scope()
                    && !node.is_body_only()
                    && !node.kind.is_secret()
                    && rendered.as_ref() == node.body.as_str()
                {
                    flags |= FLAG_RENDER_MATCHES_BODY;
                }
                extract_node_trigrams(
                    &node.module,
                    &node.name,
                    &node.contract.signature,
                    rendered.as_ref(),
                    tg_scratch,
                );
                (
                    RawDocInfo {
                        kind_bits,
                        scope_id,
                        flags,
                        body_only_sig_refs,
                    },
                    true,
                )
            } else {
                flags |= FLAG_HAS_RENDER_ERROR;
                tg_scratch.clear();
                (
                    RawDocInfo {
                        kind_bits,
                        scope_id,
                        flags,
                        body_only_sig_refs,
                    },
                    false,
                )
            }
        }

        fn append_chunk_posting(map: &mut HashMap<u32, ChunkPosting>, tg: u32, doc_id: u32) {
            if let Some(entry) = map.get_mut(&tg) {
                let delta = doc_id - entry.last_doc;
                write_varint_u32(delta, &mut entry.tail_bytes);
                entry.last_doc = doc_id;
                entry.count += 1;
            } else {
                map.insert(
                    tg,
                    ChunkPosting {
                        count: 1,
                        first_doc: doc_id,
                        last_doc: doc_id,
                        tail_bytes: Vec::new(),
                    },
                );
            }
        }

        let t_sort = std::time::Instant::now();
        let base_merkle_root = graph.merkle_root_hex();
        let mut sorted_nodes = graph.nodes.values_arc();
        sorted_nodes.sort_unstable_by(|a, b| {
            a.module
                .cmp(&b.module)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        let doc_count = sorted_nodes.len();
        let bitset_word_len = doc_count.div_ceil(64);
        ket_core::startup_profile_span(
            "search.build_sort",
            t_sort,
            &format!("docs={doc_count}"),
        );
        let t_trigrams = std::time::Instant::now();

        let num_threads = if doc_count < PARALLEL_BUILD_THRESHOLD {
            1
        } else {
            thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .clamp(1, MAX_BUILD_THREADS)
        };

        let chunks: Vec<ChunkOutput> = if num_threads == 1 {
            let mut doc_infos = Vec::with_capacity(doc_count);
            let mut postings: HashMap<u32, ChunkPosting> = HashMap::new();
            let mut tg_scratch = Vec::with_capacity(512);
            for (idx, node) in sorted_nodes.iter().enumerate() {
                let doc_id = idx as u32;
                let (info, rendered_ok) = extract_raw_doc_info(node, graph, &mut tg_scratch);
                if rendered_ok {
                    for &tg in &tg_scratch {
                        append_chunk_posting(&mut postings, tg, doc_id);
                    }
                }
                doc_infos.push(info);
            }
            vec![ChunkOutput {
                doc_infos,
                postings,
            }]
        } else {
            let slice = sorted_nodes.as_slice();
            let total_weight: u64 = slice
                .iter()
                .map(|n| (n.body.len() + n.contract.signature.len() + 256) as u64)
                .sum();
            let target_per_range = (total_weight / (num_threads as u64)).max(1);
            let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(num_threads);
            let mut cur_start = 0usize;
            let mut cur_weight = 0u64;
            for (idx, n) in slice.iter().enumerate() {
                cur_weight += (n.body.len() + n.contract.signature.len() + 256) as u64;
                if ranges.len() + 1 < num_threads && cur_weight >= target_per_range {
                    ranges.push((cur_start, idx + 1));
                    cur_start = idx + 1;
                    cur_weight = 0;
                }
            }
            if cur_start < doc_count {
                ranges.push((cur_start, doc_count));
            }
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(ranges.len());
                for (start, end) in ranges {
                    handles.push(scope.spawn(move || {
                        let mut doc_infos = Vec::with_capacity(end - start);
                        let mut postings: HashMap<u32, ChunkPosting> =
                            HashMap::with_capacity((end - start).min(65_536));
                        let mut tg_scratch = Vec::with_capacity(512);
                        for (rel_idx, node) in slice[start..end].iter().enumerate() {
                            let doc_id = (start + rel_idx) as u32;
                            let (info, rendered_ok) =
                                extract_raw_doc_info(node, graph, &mut tg_scratch);
                            if rendered_ok {
                                for &tg in &tg_scratch {
                                    append_chunk_posting(&mut postings, tg, doc_id);
                                }
                            }
                            doc_infos.push(info);
                        }
                        ChunkOutput {
                            doc_infos,
                            postings,
                        }
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("search index builder worker panicked"))
                    .collect()
            })
        };

        let mut raw_docs: Vec<RawDocInfo> = Vec::with_capacity(doc_count);
        let mut chunk_postings: Vec<HashMap<u32, ChunkPosting>> = Vec::with_capacity(chunks.len());
        for ch in chunks {
            raw_docs.extend(ch.doc_infos);
            chunk_postings.push(ch.postings);
        }
        ket_core::startup_profile_span(
            "search.build_trigrams",
            t_trigrams,
            &format!("threads={num_threads}"),
        );
        let t_merge = std::time::Instant::now();

        let mut mod_groups: BTreeMap<(String, ket_core::SharedStr), (Vec<u32>, bool)> =
            BTreeMap::new();
        let mut file_groups: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut scope_intern: BTreeMap<String, u32> = BTreeMap::new();
        let mut opaque_scopes_set: BTreeSet<u32> = BTreeSet::new();
        let mut secret_scopes_set: BTreeSet<u32> = BTreeSet::new();
        let mut render_error_docs: Vec<u32> = Vec::new();
        let mut body_only_sig_dependents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        let mut opaque_doc_count = 0u32;

        let mut doc_scope_idx: Vec<u32> = Vec::with_capacity(doc_count);
        let mut idx = 0usize;
        while idx < doc_count {
            let run_mod = &sorted_nodes[idx].module;
            let run_start = idx;
            let mut run_has_acl = false;
            while idx < doc_count && sorted_nodes[idx].module == *run_mod {
                let doc_id = idx as u32;
                let node = &sorted_nodes[idx];
                let info = &raw_docs[idx];
                if (info.flags & (FLAG_OPAQUE_SCOPE | FLAG_SECRET)) == 0 {
                    run_has_acl = true;
                }
                if let Some(fp) = ket_core::effective_file_path_for_node_cow(node) {
                    if let Some(list) = file_groups.get_mut(fp.as_ref()) {
                        list.push(doc_id);
                    } else {
                        file_groups.insert(fp.into_owned(), vec![doc_id]);
                    }
                }
                let s_idx = if let Some(ref sc) = info.scope_id {
                    let assigned = if let Some(&existing) = scope_intern.get(sc.as_str()) {
                        existing
                    } else {
                        let next_id = scope_intern.len() as u32;
                        scope_intern.insert(sc.clone(), next_id);
                        next_id
                    };
                    if (info.flags & FLAG_OPAQUE_SCOPE) != 0 {
                        opaque_scopes_set.insert(assigned);
                    } else if (info.flags & FLAG_HAS_SECRET_META_SCOPE) != 0 {
                        secret_scopes_set.insert(assigned);
                    }
                    assigned
                } else {
                    NONE_IDX
                };
                if (info.flags & FLAG_OPAQUE_SCOPE) != 0 {
                    opaque_doc_count += 1;
                }
                if (info.flags & FLAG_HAS_RENDER_ERROR) != 0 {
                    render_error_docs.push(doc_id);
                }
                for target_id in &info.body_only_sig_refs {
                    body_only_sig_dependents
                        .entry(target_id.clone())
                        .or_default()
                        .push(node.id.clone());
                }
                doc_scope_idx.push(s_idx);
                idx += 1;
            }
            let mod_slash = run_mod.replace("__", "/");
            let dids: Vec<u32> = (run_start as u32..idx as u32).collect();
            let entry = mod_groups
                .entry((mod_slash, run_mod.clone()))
                .or_insert_with(|| (Vec::new(), false));
            if entry.0.is_empty() {
                entry.0 = dids;
            } else {
                entry.0.extend(dids);
            }
            if run_has_acl {
                entry.1 = true;
            }
        }
        for deps in body_only_sig_dependents.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }

        let exact_arena_len: usize = mod_groups
            .keys()
            .map(|(mod_slash, raw_mod)| {
                raw_mod.len()
                    + if mod_slash.as_str() == raw_mod.as_str() {
                        0
                    } else {
                        mod_slash.len()
                    }
            })
            .sum::<usize>()
            + file_groups.keys().map(String::len).sum::<usize>()
            + scope_intern.keys().map(String::len).sum::<usize>()
            + sorted_nodes
                .iter()
                .map(|node| node.id.len() + node.name.len())
                .sum::<usize>();
        let mut string_arena: Vec<u8> = Vec::with_capacity(exact_arena_len);
        let intern_str = |arena: &mut Vec<u8>, s: &str| -> (u32, u32) {
            let off = arena.len() as u32;
            arena.extend_from_slice(s.as_bytes());
            (off, s.len() as u32)
        };

        let mut modules: Vec<ModuleBucket> = Vec::with_capacity(mod_groups.len());
        let mut module_doc_ids: Vec<u32> = Vec::with_capacity(doc_count);
        let mut doc_module_idx: Vec<u32> = vec![0; doc_count];
        for ((mod_slash, raw_mod), (dids, has_acl)) in mod_groups {
            let m_idx = modules.len() as u32;
            let (raw_off, raw_len) = intern_str(&mut string_arena, &raw_mod);
            let (slash_off, slash_len) = if mod_slash.as_str() == raw_mod.as_str() {
                (raw_off, raw_len)
            } else {
                intern_str(&mut string_arena, &mod_slash)
            };
            let doc_ids_off = module_doc_ids.len() as u32;
            let doc_ids_len = dids.len() as u32;
            for did in dids {
                doc_module_idx[did as usize] = m_idx;
                module_doc_ids.push(did);
            }
            modules.push(ModuleBucket {
                raw_off,
                raw_len,
                slash_off,
                slash_len,
                doc_ids_off,
                doc_ids_len,
                has_module_acl_nodes: has_acl,
            });
        }

        let mut files: Vec<FileBucket> = Vec::with_capacity(file_groups.len());
        let mut file_doc_ids: Vec<u32> = Vec::with_capacity(doc_count);
        let mut doc_file_idx: Vec<u32> = vec![NONE_IDX; doc_count];
        for (fp, dids) in file_groups {
            let f_idx = files.len() as u32;
            let (path_off, path_len) = intern_str(&mut string_arena, &fp);
            let doc_ids_off = file_doc_ids.len() as u32;
            let doc_ids_len = dids.len() as u32;
            for did in dids {
                doc_file_idx[did as usize] = f_idx;
                file_doc_ids.push(did);
            }
            files.push(FileBucket {
                path_off,
                path_len,
                doc_ids_off,
                doc_ids_len,
            });
        }

        let mut scopes: Vec<String> = vec![String::new(); scope_intern.len()];
        for (sc, idx) in scope_intern {
            scopes[idx as usize] = sc;
        }

        let mut docs: Vec<BaseDocMeta> = Vec::with_capacity(doc_count);
        for (idx, (node, info)) in sorted_nodes.iter().zip(raw_docs.iter()).enumerate() {
            let (node_id_off, node_id_len) = intern_str(&mut string_arena, &node.id);
            let (name_off, name_len) = intern_str(&mut string_arena, &node.name);
            docs.push(BaseDocMeta {
                node_id_off,
                node_id_len,
                name_off,
                name_len,
                module_idx: doc_module_idx[idx],
                file_idx: doc_file_idx[idx],
                kind_bits: info.kind_bits,
                scope_idx: doc_scope_idx[idx],
                flags: info.flags,
            });
        }
        drop(raw_docs);
        drop(doc_module_idx);
        drop(doc_file_idx);
        drop(doc_scope_idx);

        let mut all_trigrams: Vec<u32> = if chunk_postings.len() == 1 {
            chunk_postings[0].keys().copied().collect()
        } else {
            let mut seen: HashSet<u32> = HashSet::with_capacity(
                chunk_postings.iter().map(HashMap::len).max().unwrap_or(0) * 2,
            );
            for map in &chunk_postings {
                seen.extend(map.keys().copied());
            }
            seen.into_iter().collect()
        };
        all_trigrams.sort_unstable();

        let merge_slice = |tgs: &[u32]| -> (Vec<TrigramEntry>, Vec<u8>, Vec<u64>) {
            let mut local_bitsets = 0usize;
            let mut local_bytes = 0usize;
            for &tg in tgs {
                let mut total_count = 0u32;
                for map in &chunk_postings {
                    if let Some(cp) = map.get(&tg) {
                        total_count += cp.count;
                    }
                }
                let use_bitset =
                    doc_count >= BITSET_MIN_DOCS && (total_count as usize) * 8 >= doc_count;
                if use_bitset {
                    local_bitsets += 1;
                } else {
                    let mut prev_last: Option<u32> = None;
                    for map in &chunk_postings {
                        if let Some(cp) = map.get(&tg) {
                            let first_delta = match prev_last {
                                None => cp.first_doc,
                                Some(prev) => cp.first_doc - prev,
                            };
                            local_bytes += varint_u32_len(first_delta) + cp.tail_bytes.len();
                            prev_last = Some(cp.last_doc);
                        }
                    }
                }
            }
            let mut entries: Vec<TrigramEntry> = Vec::with_capacity(tgs.len());
            let mut pbytes: Vec<u8> = Vec::with_capacity(local_bytes);
            let mut bwords: Vec<u64> =
                Vec::with_capacity(local_bitsets.saturating_mul(bitset_word_len));
            for &tg in tgs {
                let mut total_count = 0u32;
                for map in &chunk_postings {
                    if let Some(cp) = map.get(&tg) {
                        total_count += cp.count;
                    }
                }
                let use_bitset =
                    doc_count >= BITSET_MIN_DOCS && (total_count as usize) * 8 >= doc_count;
                if use_bitset {
                    let word_offset = bwords.len() as u64;
                    bwords.resize(bwords.len() + bitset_word_len, 0u64);
                    let target = &mut bwords[word_offset as usize..];
                    for map in &chunk_postings {
                        if let Some(cp) = map.get(&tg) {
                            let mut doc = cp.first_doc;
                            target[(doc as usize) >> 6] |= 1u64 << ((doc as usize) & 63);
                            let mut pos = 0usize;
                            for _ in 1..cp.count {
                                if let Some(delta) = read_varint_u32(&cp.tail_bytes, &mut pos) {
                                    doc += delta;
                                    target[(doc as usize) >> 6] |= 1u64 << ((doc as usize) & 63);
                                }
                            }
                        }
                    }
                    entries.push(TrigramEntry {
                        trigram: tg,
                        count: total_count,
                        is_bitset: 1,
                        offset: word_offset,
                        byte_len: 0,
                    });
                } else {
                    let byte_offset = pbytes.len() as u64;
                    let mut prev_last: Option<u32> = None;
                    for map in &chunk_postings {
                        if let Some(cp) = map.get(&tg) {
                            let first_delta = match prev_last {
                                None => cp.first_doc,
                                Some(prev) => cp.first_doc - prev,
                            };
                            write_varint_u32(first_delta, &mut pbytes);
                            pbytes.extend_from_slice(&cp.tail_bytes);
                            prev_last = Some(cp.last_doc);
                        }
                    }
                    let byte_len = (pbytes.len() as u64 - byte_offset) as u32;
                    entries.push(TrigramEntry {
                        trigram: tg,
                        count: total_count,
                        is_bitset: 0,
                        offset: byte_offset,
                        byte_len,
                    });
                }
            }
            (entries, pbytes, bwords)
        };

        let (mut trigram_entries, mut posting_bytes, mut bitset_words) =
            if num_threads <= 1 || all_trigrams.len() < 4096 {
                merge_slice(&all_trigrams)
            } else {
                let merge_threads = num_threads.min(all_trigrams.len().div_ceil(2048));
                let tg_chunk = all_trigrams.len().div_ceil(merge_threads);
                let parts: Vec<(Vec<TrigramEntry>, Vec<u8>, Vec<u64>)> = thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for slice in all_trigrams.chunks(tg_chunk) {
                        handles.push(scope.spawn(move || merge_slice(slice)));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("search merge worker panicked"))
                        .collect()
                });
                let total_entries: usize = parts.iter().map(|p| p.0.len()).sum();
                let total_pbytes: usize = parts.iter().map(|p| p.1.len()).sum();
                let total_bwords: usize = parts.iter().map(|p| p.2.len()).sum();
                let mut entries = Vec::with_capacity(total_entries);
                let mut pbytes = Vec::with_capacity(total_pbytes);
                let mut bwords = Vec::with_capacity(total_bwords);
                for (mut pe, pb, bw) in parts {
                    let p_off = pbytes.len() as u64;
                    let b_off = bwords.len() as u64;
                    for e in &mut pe {
                        if e.is_bitset != 0 {
                            e.offset += b_off;
                        } else {
                            e.offset += p_off;
                        }
                    }
                    entries.extend(pe);
                    pbytes.extend_from_slice(&pb);
                    bwords.extend_from_slice(&bw);
                }
                (entries, pbytes, bwords)
            };

        drop(chunk_postings);
        string_arena.shrink_to_fit();
        docs.shrink_to_fit();
        ket_core::startup_profile_span(
            "search.build_merge",
            t_merge,
            &format!("trigrams={}", trigram_entries.len()),
        );
        modules.shrink_to_fit();
        module_doc_ids.shrink_to_fit();
        files.shrink_to_fit();
        file_doc_ids.shrink_to_fit();
        scopes.shrink_to_fit();
        render_error_docs.shrink_to_fit();
        trigram_entries.shrink_to_fit();
        posting_bytes.shrink_to_fit();
        bitset_words.shrink_to_fit();

        let opaque_scope_indices: Vec<u32> = opaque_scopes_set.into_iter().collect();
        let secret_scope_indices: Vec<u32> = secret_scopes_set.into_iter().collect();

        let doc_nodes_lock = OnceLock::new();
        if graph.is_file_backed() {
            drop(sorted_nodes);
        } else {
            let _ = doc_nodes_lock.set(sorted_nodes.into_iter().map(Some).collect());
        }

        Self {
            base_merkle_root,
            doc_count,
            bitset_word_len,
            scopes,
            opaque_scope_indices,
            secret_scope_indices,
            opaque_doc_count,
            render_error_docs,
            body_only_sig_dependents,
            storage: BaseSegmentStorage::InMemory(Box::new(InMemoryBaseSegment {
                string_arena,
                docs,
                modules,
                module_doc_ids,
                files,
                file_doc_ids,
                trigram_entries,
                posting_bytes,
                bitset_words,
                bitset_word_len,
                node_id_to_doc: OnceLock::new(),
                doc_nodes: doc_nodes_lock,
            })),
        }
    }

    #[cfg(test)]
    fn write_payload(&self, w: &mut impl Write) -> io::Result<()> {
        let BaseSegmentStorage::InMemory(ref mem) = self.storage else {
            return Err(io::Error::other("write_payload requires in-memory BaseSegment"));
        };
        let mut arena_ext = mem.string_arena.clone();
        let mut scope_entries = Vec::with_capacity(self.scopes.len());
        for sc in &self.scopes {
            let off = arena_ext.len() as u32;
            arena_ext.extend_from_slice(sc.as_bytes());
            scope_entries.push(ScopeEntry {
                off,
                len: sc.len() as u32,
            });
        }
        write_str(w, &self.base_merkle_root)?;
        write_u32(w, mem.docs.len() as u32)?;
        write_u64(w, arena_ext.len() as u64)?;
        w.write_all(&arena_ext)?;

        for d in &mem.docs {
            write_u32(w, d.node_id_off)?;
            write_u32(w, d.node_id_len)?;
            write_u32(w, d.name_off)?;
            write_u32(w, d.name_len)?;
            write_u32(w, d.module_idx)?;
            write_u32(w, d.file_idx)?;
            write_u32(w, d.kind_bits)?;
            write_u32(w, d.scope_idx)?;
            write_u8(w, d.flags)?;
        }

        write_u32(w, mem.modules.len() as u32)?;
        for m in &mem.modules {
            write_u32(w, m.raw_off)?;
            write_u32(w, m.raw_len)?;
            write_u32(w, m.slash_off)?;
            write_u32(w, m.slash_len)?;
            write_u32(w, m.doc_ids_off)?;
            write_u32(w, m.doc_ids_len)?;
            write_u8(w, u8::from(m.has_module_acl_nodes))?;
        }
        write_u32_vec(w, &mem.module_doc_ids)?;

        write_u32(w, mem.files.len() as u32)?;
        for f in &mem.files {
            write_u32(w, f.path_off)?;
            write_u32(w, f.path_len)?;
            write_u32(w, f.doc_ids_off)?;
            write_u32(w, f.doc_ids_len)?;
        }
        write_u32_vec(w, &mem.file_doc_ids)?;

        write_u32(w, scope_entries.len() as u32)?;
        for s in &scope_entries {
            write_u32(w, s.off)?;
            write_u32(w, s.len)?;
        }
        write_u32_vec(w, &self.opaque_scope_indices)?;
        write_u32_vec(w, &self.secret_scope_indices)?;
        write_u32(w, self.opaque_doc_count)?;
        write_u32_vec(w, &self.render_error_docs)?;

        write_u32(w, self.body_only_sig_dependents.len() as u32)?;
        for (target, deps) in &self.body_only_sig_dependents {
            write_str(w, target)?;
            write_u32(w, deps.len() as u32)?;
            for dep in deps {
                write_str(w, dep)?;
            }
        }

        write_u32(w, mem.trigram_entries.len() as u32)?;
        for te in &mem.trigram_entries {
            write_u32(w, te.trigram)?;
            write_u32(w, te.count)?;
            write_u8(w, te.is_bitset)?;
            write_u64(w, te.offset)?;
            write_u32(w, te.byte_len)?;
        }

        write_u64(w, mem.posting_bytes.len() as u64)?;
        w.write_all(&mem.posting_bytes)?;

        write_u64(w, mem.bitset_words.len() as u64)?;
        for &word in &mem.bitset_words {
            write_u64(w, word)?;
        }
        Ok(())
    }

    fn save_to_file(&self, path: &Path) -> Result<(), String> {
        let BaseSegmentStorage::InMemory(ref mem) = self.storage else {
            return Ok(());
        };
        save_v5_segment(
            path,
            &self.base_merkle_root,
            &mem.string_arena,
            &mem.docs,
            &mem.modules,
            &mem.module_doc_ids,
            &mem.files,
            &mem.file_doc_ids,
            &self.scopes,
            &self.opaque_scope_indices,
            &self.secret_scope_indices,
            self.opaque_doc_count,
            &self.render_error_docs,
            &self.body_only_sig_dependents,
            &mem.trigram_entries,
            &mem.posting_bytes,
            &mem.bitset_words,
            self.bitset_word_len,
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn save_to_file_v5_with_config(
        &self,
        path: &Path,
        cfg: PartitionConfig,
    ) -> Result<PathBuf, String> {
        let BaseSegmentStorage::InMemory(ref mem) = self.storage else {
            return Err("save_to_file_v5_with_config requires in-memory BaseSegment".into());
        };
        save_v5_segment_with_config(
            path,
            &self.base_merkle_root,
            &mem.string_arena,
            &mem.docs,
            &mem.modules,
            &mem.module_doc_ids,
            &mem.files,
            &mem.file_doc_ids,
            &self.scopes,
            &self.opaque_scope_indices,
            &self.secret_scope_indices,
            self.opaque_doc_count,
            &self.render_error_docs,
            &self.body_only_sig_dependents,
            &mem.trigram_entries,
            &mem.posting_bytes,
            &mem.bitset_words,
            self.bitset_word_len,
            cfg,
        )
    }

    #[cfg(test)]
    fn save_to_file_v4_with_config(&self, path: &Path, cfg: PartitionConfig) -> Result<PathBuf, String> {
        let BaseSegmentStorage::InMemory(ref mem) = self.storage else {
            return Err("save_to_file_v4_with_config requires in-memory BaseSegment".into());
        };
        save_v4_segment_with_config(
            path,
            &self.base_merkle_root,
            &mem.string_arena,
            &mem.docs,
            &mem.modules,
            &mem.module_doc_ids,
            &mem.files,
            &mem.file_doc_ids,
            &self.scopes,
            &self.opaque_scope_indices,
            &self.secret_scope_indices,
            self.opaque_doc_count,
            &self.render_error_docs,
            &self.body_only_sig_dependents,
            &mem.trigram_entries,
            &mem.posting_bytes,
            &mem.bitset_words,
            self.bitset_word_len,
            cfg,
        )
    }

    #[cfg(test)]
    fn save_to_file_v3(&self, path: &Path) -> Result<PathBuf, String> {
        let BaseSegmentStorage::InMemory(ref mem) = self.storage else {
            return Err("save_to_file_v3 requires in-memory BaseSegment".into());
        };
        save_v3_segment_for_test(
            path,
            &self.base_merkle_root,
            &mem.string_arena,
            &mem.docs,
            &mem.modules,
            &mem.module_doc_ids,
            &mem.files,
            &mem.file_doc_ids,
            &self.scopes,
            &self.opaque_scope_indices,
            &self.secret_scope_indices,
            self.opaque_doc_count,
            &self.render_error_docs,
            &self.body_only_sig_dependents,
            &mem.trigram_entries,
            &mem.posting_bytes,
            &mem.bitset_words,
            self.bitset_word_len,
        )
    }

    #[cfg(test)]
    fn save_to_file_v2(&self, path: &Path) -> Result<(), String> {
        const STREAM_BATCH_BLOCKS: usize = 8;
        type CompressedBlock = (Vec<u8>, u32);

        struct StreamingBlockCompressor {
            workers: usize,
            pending: Vec<Vec<u8>>,
            current: Vec<u8>,
            compressed_blocks: Vec<CompressedBlock>,
            uncompressed_len: u64,
            error: Option<String>,
        }

        impl StreamingBlockCompressor {
            fn new() -> Self {
                let workers = thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(MAX_BUILD_THREADS);
                Self {
                    workers,
                    pending: Vec::with_capacity(STREAM_BATCH_BLOCKS),
                    current: Vec::with_capacity(SEARCH_ZSTD_BLOCK_BYTES),
                    compressed_blocks: Vec::new(),
                    uncompressed_len: 0,
                    error: None,
                }
            }

            fn flush_batch(&mut self) -> io::Result<()> {
                if self.pending.is_empty() {
                    return Ok(());
                }
                let batch = std::mem::take(&mut self.pending);
                let workers = self.workers.min(batch.len());
                let res: Result<Vec<CompressedBlock>, String> = if workers <= 1 {
                    batch
                        .iter()
                        .map(|block| {
                            let comp = ket_lang::zstd_compress_block(block, SEARCH_ZSTD_LEVEL)?;
                            Ok((comp, block.len() as u32))
                        })
                        .collect()
                } else {
                    let chunk_size = batch.len().div_ceil(workers);
                    thread::scope(|scope| {
                        let handles: Vec<_> = batch
                            .chunks(chunk_size)
                            .map(|worker_blocks| {
                                scope.spawn(move || {
                                    worker_blocks
                                        .iter()
                                        .map(|block| {
                                            let comp = ket_lang::zstd_compress_block(
                                                block,
                                                SEARCH_ZSTD_LEVEL,
                                            )?;
                                            Ok::<_, String>((comp, block.len() as u32))
                                        })
                                        .collect::<Result<Vec<_>, _>>()
                                })
                            })
                            .collect();
                        let mut all = Vec::with_capacity(batch.len());
                        for handle in handles {
                            let part = handle.join().map_err(|_| {
                                "Search index compression thread panicked".to_string()
                            })??;
                            all.extend(part);
                        }
                        Ok(all)
                    })
                };
                match res {
                    Ok(blocks) => {
                        self.compressed_blocks.extend(blocks);
                        Ok(())
                    }
                    Err(e) => {
                        self.error = Some(e);
                        Err(io::Error::other("search index block compression failed"))
                    }
                }
            }

            fn finish(mut self) -> Result<(Vec<CompressedBlock>, u64), String> {
                if !self.current.is_empty() {
                    let last = std::mem::take(&mut self.current);
                    self.pending.push(last);
                }
                if self.flush_batch().is_err() {
                    return Err(self
                        .error
                        .unwrap_or_else(|| "Search index block compression failed".to_string()));
                }
                Ok((self.compressed_blocks, self.uncompressed_len))
            }
        }

        impl Write for StreamingBlockCompressor {
            fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
                let total = buf.len();
                self.uncompressed_len = self.uncompressed_len.saturating_add(total as u64);
                while !buf.is_empty() {
                    let space = SEARCH_ZSTD_BLOCK_BYTES - self.current.len();
                    let take = space.min(buf.len());
                    self.current.extend_from_slice(&buf[..take]);
                    buf = &buf[take..];
                    if self.current.len() == SEARCH_ZSTD_BLOCK_BYTES {
                        let next_buf = Vec::with_capacity(SEARCH_ZSTD_BLOCK_BYTES);
                        let full = std::mem::replace(&mut self.current, next_buf);
                        self.pending.push(full);
                        if self.pending.len() >= STREAM_BATCH_BLOCKS {
                            self.flush_batch()?;
                        }
                    }
                }
                Ok(total)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut encoder = StreamingBlockCompressor::new();
        self.write_payload(&mut encoder)
            .map_err(|e| format!("Encode search index {}: {e}", path.display()))?;
        let (compressed_blocks, uncompressed_len) = encoder.finish()?;

        write_hashed_atomic(path, |w| {
            w.write_all(INDEX_MAGIC)?;
            write_u32(w, BASE_FORMAT_VERSION_V2)?;
            write_u32(w, SEARCH_FLAG_ZSTD)?;
            write_u64(w, uncompressed_len)?;
            write_u32(w, compressed_blocks.len() as u32)?;
            write_u32(w, 0)?;
            for (comp, raw_len) in &compressed_blocks {
                write_u32(w, comp.len() as u32)?;
                write_u32(w, *raw_len)?;
            }
            for (comp, _) in &compressed_blocks {
                w.write_all(comp)?;
            }
            Ok(())
        })
    }

    fn load_from_file(path: &Path) -> Option<Self> {
        let mut f = File::open(path).ok()?;
        let mut hdr = [0u8; 12];
        f.read_exact(&mut hdr).ok()?;
        if &hdr[..8] != INDEX_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        drop(f);
        match version {
            FORMAT_VERSION => Self::load_from_file_v1(path),
            BASE_FORMAT_VERSION_V2 => Self::load_from_file_v2(path),
            BASE_FORMAT_VERSION_V3 | BASE_FORMAT_VERSION_V4 | BASE_FORMAT_VERSION_V5 => {
                Self::load_from_file_backed(path)
            }
            _ => None,
        }
    }

    fn load_from_file_backed(path: &Path) -> Option<Self> {
        let opened = open_backed_from_manifest(path)?;
        Some(Self {
            base_merkle_root: opened.base_merkle_root,
            doc_count: opened.doc_count,
            bitset_word_len: opened.bitset_word_len,
            scopes: opened.scopes,
            opaque_scope_indices: opened.opaque_scope_indices,
            secret_scope_indices: opened.secret_scope_indices,
            opaque_doc_count: opened.opaque_doc_count,
            render_error_docs: opened.render_error_docs,
            body_only_sig_dependents: opened.body_only_sig_dependents,
            storage: BaseSegmentStorage::FileBacked(opened.backed),
        })
    }

    fn load_from_file_v2(path: &Path) -> Option<Self> {
        const STREAM_BATCH_BLOCKS: usize = 8;

        struct V2BlockStream {
            file: File,
            hasher: ket_crypto::FastSha256,
            block_specs: Vec<(usize, usize)>,
            next_block: usize,
            use_zstd: bool,
            workers: usize,
            remaining_uncompressed: usize,
            batch_buf: Vec<u8>,
            batch_pos: usize,
        }

        impl V2BlockStream {
            fn refill(&mut self) -> Option<()> {
                self.batch_buf.clear();
                self.batch_pos = 0;
                if self.next_block >= self.block_specs.len() {
                    return None;
                }
                let batch_end = (self.next_block + STREAM_BATCH_BLOCKS).min(self.block_specs.len());
                let slice = &self.block_specs[self.next_block..batch_end];
                self.next_block = batch_end;

                let mut comp_total = 0usize;
                let mut raw_total = 0usize;
                for &(clen, rlen) in slice {
                    comp_total = comp_total.checked_add(clen)?;
                    raw_total = raw_total.checked_add(rlen)?;
                }

                let mut comp_buf = vec![0u8; comp_total];
                self.file.read_exact(&mut comp_buf).ok()?;
                self.hasher.update(&comp_buf);

                if !self.use_zstd {
                    if comp_total != raw_total {
                        return None;
                    }
                    self.batch_buf = comp_buf;
                    return Some(());
                }

                let mut ranges = Vec::with_capacity(slice.len());
                let mut c_off = 0usize;
                let mut r_off = 0usize;
                for &(clen, rlen) in slice {
                    ranges.push((c_off, c_off + clen, r_off, r_off + rlen));
                    c_off += clen;
                    r_off += rlen;
                }

                self.batch_buf.resize(raw_total, 0);
                let workers = self.workers.min(ranges.len());
                let decomp_ok = if workers <= 1 {
                    let Ok(mut decompressor) = ket_lang::ZstdBlockDecompressor::new() else {
                        return None;
                    };
                    let mut scratch = Vec::with_capacity(SEARCH_ZSTD_BLOCK_BYTES);
                    let mut ok = true;
                    for &(cs, ce, rs, re) in &ranges {
                        if decompressor
                            .decompress_into(&comp_buf[cs..ce], &mut scratch, re - rs)
                            .is_err()
                        {
                            ok = false;
                            break;
                        }
                        self.batch_buf[rs..re].copy_from_slice(&scratch);
                    }
                    ok
                } else {
                    let chunk_size = ranges.len().div_ceil(workers);
                    let comp_ref = comp_buf.as_slice();
                    let mut dst_rest = self.batch_buf.as_mut_slice();
                    thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(workers);
                        for specs in ranges.chunks(chunk_size) {
                            let base_raw = specs[0].2;
                            let end_raw = specs[specs.len() - 1].3;
                            let (dst_chunk, next_rest) = dst_rest.split_at_mut(end_raw - base_raw);
                            dst_rest = next_rest;
                            handles.push(scope.spawn(move || -> bool {
                                let Ok(mut decompressor) = ket_lang::ZstdBlockDecompressor::new()
                                else {
                                    return false;
                                };
                                let mut scratch = Vec::with_capacity(SEARCH_ZSTD_BLOCK_BYTES);
                                for &(cs, ce, rs, re) in specs {
                                    let ls = rs - base_raw;
                                    let le = re - base_raw;
                                    if decompressor
                                        .decompress_into(&comp_ref[cs..ce], &mut scratch, le - ls)
                                        .is_err()
                                    {
                                        return false;
                                    }
                                    dst_chunk[ls..le].copy_from_slice(&scratch);
                                }
                                true
                            }));
                        }
                        let mut all_ok = true;
                        for h in handles {
                            if !h.join().unwrap_or(false) {
                                all_ok = false;
                            }
                        }
                        all_ok
                    })
                };
                if !decomp_ok {
                    return None;
                }
                Some(())
            }

            const fn remaining(&self) -> usize {
                self.remaining_uncompressed
            }

            fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> Option<()> {
                if dst.len() > self.remaining_uncompressed {
                    return None;
                }
                self.remaining_uncompressed -= dst.len();
                while !dst.is_empty() {
                    if self.batch_pos >= self.batch_buf.len() {
                        self.refill()?;
                    }
                    let avail = self.batch_buf.len() - self.batch_pos;
                    let take = avail.min(dst.len());
                    dst[..take]
                        .copy_from_slice(&self.batch_buf[self.batch_pos..self.batch_pos + take]);
                    self.batch_pos += take;
                    dst = &mut dst[take..];
                }
                Some(())
            }

            fn read_u32(&mut self) -> Option<u32> {
                let mut b = [0u8; 4];
                self.read_exact_bytes(&mut b)?;
                Some(u32::from_le_bytes(b))
            }

            fn read_u64(&mut self) -> Option<u64> {
                let mut b = [0u8; 8];
                self.read_exact_bytes(&mut b)?;
                Some(u64::from_le_bytes(b))
            }

            fn read_vec(&mut self, len: usize) -> Option<Vec<u8>> {
                if len > self.remaining_uncompressed {
                    return None;
                }
                let mut out = vec![0u8; len];
                self.read_exact_bytes(&mut out)?;
                Some(out)
            }

            fn read_string(&mut self) -> Option<String> {
                let len = self.read_u32()? as usize;
                let bytes = self.read_vec(len)?;
                String::from_utf8(bytes).ok()
            }

            fn read_u32_vec(&mut self) -> Option<Vec<u32>> {
                let len = self.read_u32()? as usize;
                let byte_len = len.checked_mul(4)?;
                if byte_len > self.remaining_uncompressed {
                    return None;
                }
                let mut out = Vec::with_capacity(len);
                let mut buf = [0u8; 4096];
                let mut left = len;
                while left > 0 {
                    let count = left.min(buf.len() / 4);
                    let bytes = &mut buf[..count * 4];
                    self.read_exact_bytes(bytes)?;
                    for chunk in bytes.as_chunks::<4>().0 {
                        out.push(u32::from_le_bytes(*chunk));
                    }
                    left -= count;
                }
                Some(out)
            }

            fn read_u64_vec(&mut self, len: usize) -> Option<Vec<u64>> {
                let byte_len = len.checked_mul(8)?;
                if byte_len > self.remaining_uncompressed {
                    return None;
                }
                let mut out = Vec::with_capacity(len);
                let mut buf = [0u8; 4096];
                let mut left = len;
                while left > 0 {
                    let count = left.min(buf.len() / 8);
                    let bytes = &mut buf[..count * 8];
                    self.read_exact_bytes(bytes)?;
                    for chunk in bytes.as_chunks::<8>().0 {
                        out.push(u64::from_le_bytes(*chunk));
                    }
                    left -= count;
                }
                Some(out)
            }

            fn verify_trailing_sha256(mut self) -> bool {
                if self.remaining_uncompressed != 0 || self.next_block != self.block_specs.len() {
                    return false;
                }
                let mut expected = [0u8; 32];
                if self.file.read_exact(&mut expected).is_err() {
                    return false;
                }
                let mut extra = [0u8; 1];
                if self.file.read(&mut extra).unwrap_or(1) != 0 {
                    return false;
                }
                self.hasher.finalize() == expected
            }
        }

        let mut file = File::open(path).ok()?;
        let file_len = usize::try_from(file.metadata().ok()?.len()).ok()?;
        if file_len < 32 + 32 {
            return None;
        }
        let mut header = [0u8; 32];
        file.read_exact(&mut header).ok()?;
        if &header[..8] != INDEX_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        if version != BASE_FORMAT_VERSION_V2 {
            return None;
        }
        let flags = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        if (flags & !SEARCH_FLAG_ZSTD) != 0 {
            return None;
        }
        let uncompressed_len = usize::try_from(u64::from_le_bytes([
            header[16], header[17], header[18], header[19], header[20], header[21], header[22],
            header[23],
        ]))
        .ok()?;
        if uncompressed_len > MAX_SEARCH_INDEX_UNCOMPRESSED_BYTES {
            return None;
        }
        let block_count = u32::from_le_bytes([header[24], header[25], header[26], header[27]]) as usize;
        let reserved = u32::from_le_bytes([header[28], header[29], header[30], header[31]]);
        if reserved != 0 {
            return None;
        }

        let table_bytes_len = block_count.checked_mul(8)?;
        let data_start = 32usize.checked_add(table_bytes_len)?;
        let payload_end = file_len.checked_sub(32)?;
        if data_start > payload_end {
            return None;
        }

        let mut table_bytes = vec![0u8; table_bytes_len];
        file.read_exact(&mut table_bytes).ok()?;
        let mut hasher = ket_crypto::FastSha256::new();
        hasher.update(&header);
        hasher.update(&table_bytes);

        let mut block_specs: Vec<(usize, usize)> = Vec::with_capacity(block_count);
        let mut comp_cursor = data_start;
        let mut raw_cursor = 0usize;
        for chunk in table_bytes.as_chunks::<8>().0 {
            let comp_len = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
            let raw_len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) as usize;
            comp_cursor = comp_cursor.checked_add(comp_len)?;
            raw_cursor = raw_cursor.checked_add(raw_len)?;
            if comp_cursor > payload_end || raw_cursor > uncompressed_len {
                return None;
            }
            block_specs.push((comp_len, raw_len));
        }
        if comp_cursor != payload_end || raw_cursor != uncompressed_len {
            return None;
        }
        drop(table_bytes);

        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_BUILD_THREADS);
        let mut r = V2BlockStream {
            file,
            hasher,
            block_specs,
            next_block: 0,
            use_zstd: (flags & SEARCH_FLAG_ZSTD) != 0,
            workers,
            remaining_uncompressed: uncompressed_len,
            batch_buf: Vec::new(),
            batch_pos: 0,
        };

        let base_merkle_root = r.read_string()?;
        let doc_count = r.read_u32()? as usize;
        let bitset_word_len = doc_count.div_ceil(64);
        let arena_len = usize::try_from(r.read_u64()?).ok()?;
        let string_arena = r.read_vec(arena_len)?;
        let arena_str = std::str::from_utf8(&string_arena).ok()?;

        let docs_byte_len = doc_count.checked_mul(33)?;
        if docs_byte_len > r.remaining() {
            return None;
        }
        let mut docs = Vec::with_capacity(doc_count);
        let mut doc_chunk = [0u8; 33];
        for _ in 0..doc_count {
            r.read_exact_bytes(&mut doc_chunk)?;
            let node_id_off = u32::from_le_bytes([doc_chunk[0], doc_chunk[1], doc_chunk[2], doc_chunk[3]]);
            let node_id_len = u32::from_le_bytes([doc_chunk[4], doc_chunk[5], doc_chunk[6], doc_chunk[7]]);
            let name_off = u32::from_le_bytes([doc_chunk[8], doc_chunk[9], doc_chunk[10], doc_chunk[11]]);
            let name_len = u32::from_le_bytes([doc_chunk[12], doc_chunk[13], doc_chunk[14], doc_chunk[15]]);
            let module_idx = u32::from_le_bytes([doc_chunk[16], doc_chunk[17], doc_chunk[18], doc_chunk[19]]);
            let file_idx = u32::from_le_bytes([doc_chunk[20], doc_chunk[21], doc_chunk[22], doc_chunk[23]]);
            let kind_bits = u32::from_le_bytes([doc_chunk[24], doc_chunk[25], doc_chunk[26], doc_chunk[27]]);
            let scope_idx = u32::from_le_bytes([doc_chunk[28], doc_chunk[29], doc_chunk[30], doc_chunk[31]]);
            let flags_byte = doc_chunk[32];
            check_arena_str_utf8(arena_str, node_id_off, node_id_len)?;
            check_arena_str_utf8(arena_str, name_off, name_len)?;
            docs.push(BaseDocMeta {
                node_id_off,
                node_id_len,
                name_off,
                name_len,
                module_idx,
                file_idx,
                kind_bits,
                scope_idx,
                flags: flags_byte,
            });
        }

        let mod_count = r.read_u32()? as usize;
        if mod_count.checked_mul(25)? > r.remaining() {
            return None;
        }
        let mut modules = Vec::with_capacity(mod_count);
        let mut mod_chunk = [0u8; 25];
        for _ in 0..mod_count {
            r.read_exact_bytes(&mut mod_chunk)?;
            let raw_off = u32::from_le_bytes([mod_chunk[0], mod_chunk[1], mod_chunk[2], mod_chunk[3]]);
            let raw_len = u32::from_le_bytes([mod_chunk[4], mod_chunk[5], mod_chunk[6], mod_chunk[7]]);
            let slash_off = u32::from_le_bytes([mod_chunk[8], mod_chunk[9], mod_chunk[10], mod_chunk[11]]);
            let slash_len = u32::from_le_bytes([mod_chunk[12], mod_chunk[13], mod_chunk[14], mod_chunk[15]]);
            let doc_ids_off = u32::from_le_bytes([mod_chunk[16], mod_chunk[17], mod_chunk[18], mod_chunk[19]]);
            let doc_ids_len = u32::from_le_bytes([mod_chunk[20], mod_chunk[21], mod_chunk[22], mod_chunk[23]]);
            let has_module_acl_nodes = mod_chunk[24] != 0;
            check_arena_str_utf8(arena_str, raw_off, raw_len)?;
            check_arena_str_utf8(arena_str, slash_off, slash_len)?;
            modules.push(ModuleBucket {
                raw_off,
                raw_len,
                slash_off,
                slash_len,
                doc_ids_off,
                doc_ids_len,
                has_module_acl_nodes,
            });
        }
        let module_doc_ids = r.read_u32_vec()?;
        for m in &modules {
            let end = (m.doc_ids_off as usize).checked_add(m.doc_ids_len as usize)?;
            if end > module_doc_ids.len() {
                return None;
            }
        }
        if module_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
            return None;
        }

        let file_count = r.read_u32()? as usize;
        if file_count.checked_mul(16)? > r.remaining() {
            return None;
        }
        let mut files = Vec::with_capacity(file_count);
        let mut file_chunk = [0u8; 16];
        for _ in 0..file_count {
            r.read_exact_bytes(&mut file_chunk)?;
            let path_off = u32::from_le_bytes([file_chunk[0], file_chunk[1], file_chunk[2], file_chunk[3]]);
            let path_len = u32::from_le_bytes([file_chunk[4], file_chunk[5], file_chunk[6], file_chunk[7]]);
            let doc_ids_off = u32::from_le_bytes([file_chunk[8], file_chunk[9], file_chunk[10], file_chunk[11]]);
            let doc_ids_len = u32::from_le_bytes([file_chunk[12], file_chunk[13], file_chunk[14], file_chunk[15]]);
            check_arena_str_utf8(arena_str, path_off, path_len)?;
            files.push(FileBucket {
                path_off,
                path_len,
                doc_ids_off,
                doc_ids_len,
            });
        }
        let file_doc_ids = r.read_u32_vec()?;
        for f in &files {
            let end = (f.doc_ids_off as usize).checked_add(f.doc_ids_len as usize)?;
            if end > file_doc_ids.len() {
                return None;
            }
        }
        if file_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
            return None;
        }

        let scope_count = r.read_u32()? as usize;
        if scope_count.checked_mul(8)? > r.remaining() {
            return None;
        }
        let mut scopes = Vec::with_capacity(scope_count);
        let mut scope_chunk = [0u8; 8];
        for _ in 0..scope_count {
            r.read_exact_bytes(&mut scope_chunk)?;
            let off = u32::from_le_bytes([scope_chunk[0], scope_chunk[1], scope_chunk[2], scope_chunk[3]]);
            let len = u32::from_le_bytes([scope_chunk[4], scope_chunk[5], scope_chunk[6], scope_chunk[7]]);
            check_arena_str_utf8(arena_str, off, len)?;
            scopes.push(ScopeEntry { off, len });
        }
        let opaque_scope_indices = r.read_u32_vec()?;
        let secret_scope_indices = r.read_u32_vec()?;
        let opaque_doc_count = r.read_u32()?;
        let render_error_docs = r.read_u32_vec()?;
        if opaque_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
            || secret_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
            || render_error_docs.iter().any(|&d| (d as usize) >= doc_count)
        {
            return None;
        }

        for d in &docs {
            if (d.module_idx as usize) >= modules.len() {
                return None;
            }
            if d.file_idx != NONE_IDX && (d.file_idx as usize) >= files.len() {
                return None;
            }
            if d.scope_idx != NONE_IDX && (d.scope_idx as usize) >= scopes.len() {
                return None;
            }
        }

        let dep_map_len = r.read_u32()? as usize;
        let mut body_only_sig_dependents = BTreeMap::new();
        for _ in 0..dep_map_len {
            let target = r.read_string()?;
            let dep_count = r.read_u32()? as usize;
            let mut deps = Vec::with_capacity(dep_count.min(r.remaining() / 4));
            for _ in 0..dep_count {
                deps.push(r.read_string()?);
            }
            body_only_sig_dependents.insert(target, deps);
        }

        let tg_count = r.read_u32()? as usize;
        if tg_count.checked_mul(21)? > r.remaining() {
            return None;
        }
        let mut trigram_entries = Vec::with_capacity(tg_count);
        let mut tg_chunk = [0u8; 21];
        for _ in 0..tg_count {
            r.read_exact_bytes(&mut tg_chunk)?;
            let trigram = u32::from_le_bytes([tg_chunk[0], tg_chunk[1], tg_chunk[2], tg_chunk[3]]);
            let count = u32::from_le_bytes([tg_chunk[4], tg_chunk[5], tg_chunk[6], tg_chunk[7]]);
            let is_bitset = tg_chunk[8];
            let offset = u64::from_le_bytes([
                tg_chunk[9], tg_chunk[10], tg_chunk[11], tg_chunk[12], tg_chunk[13], tg_chunk[14],
                tg_chunk[15], tg_chunk[16],
            ]);
            let byte_len = u32::from_le_bytes([tg_chunk[17], tg_chunk[18], tg_chunk[19], tg_chunk[20]]);
            trigram_entries.push(TrigramEntry {
                trigram,
                count,
                is_bitset,
                offset,
                byte_len,
            });
        }

        let posting_len = usize::try_from(r.read_u64()?).ok()?;
        let posting_bytes = r.read_vec(posting_len)?;

        let bitset_len = usize::try_from(r.read_u64()?).ok()?;
        let bitset_words = r.read_u64_vec(bitset_len)?;

        if !r.verify_trailing_sha256() {
            return None;
        }
        for te in &trigram_entries {
            let off = usize::try_from(te.offset).ok()?;
            if te.is_bitset != 0 {
                if off.checked_add(bitset_word_len)? > bitset_words.len() {
                    return None;
                }
            } else if off.checked_add(te.byte_len as usize)? > posting_bytes.len() {
                return None;
            }
        }

        let scope_strings: Vec<String> = scopes
            .iter()
            .map(|s| {
                let st = s.off as usize;
                let en = st + s.len as usize;
                arena_str[st..en].to_owned()
            })
            .collect();

        Some(Self {
            base_merkle_root,
            doc_count,
            bitset_word_len,
            scopes: scope_strings,
            opaque_scope_indices,
            secret_scope_indices,
            opaque_doc_count,
            render_error_docs,
            body_only_sig_dependents,
            storage: BaseSegmentStorage::InMemory(Box::new(InMemoryBaseSegment {
                string_arena,
                docs,
                modules,
                module_doc_ids,
                files,
                file_doc_ids,
                trigram_entries,
                posting_bytes,
                bitset_words,
                bitset_word_len,
                node_id_to_doc: OnceLock::new(),
                doc_nodes: OnceLock::new(),
            })),
        })
    }

    fn load_from_file_v1(path: &Path) -> Option<Self> {
        let mut r = StreamingFastHashReader::open(path, *INDEX_MAGIC)?;

        let version = r.read_u32()?;
        if version != FORMAT_VERSION {
            return None;
        }
        let base_merkle_root = r.read_string()?;
        let doc_count = r.read_u32()? as usize;
        let bitset_word_len = doc_count.div_ceil(64);
        let arena_len = usize::try_from(r.read_u64()?).ok()?;
        let string_arena = r.read_vec(arena_len)?;
        let arena_str = std::str::from_utf8(&string_arena).ok()?;

        let docs_byte_len = doc_count.checked_mul(33)?;
        let docs_bytes = r.read_vec(docs_byte_len)?;
        let mut docs = Vec::with_capacity(doc_count);
        for chunk in docs_bytes.as_chunks::<33>().0 {
            let node_id_off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let node_id_len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let name_off = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let name_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            let module_idx = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
            let file_idx = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
            let kind_bits = u32::from_le_bytes([chunk[24], chunk[25], chunk[26], chunk[27]]);
            let scope_idx = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
            let flags = chunk[32];
            check_arena_str_utf8(arena_str, node_id_off, node_id_len)?;
            check_arena_str_utf8(arena_str, name_off, name_len)?;
            docs.push(BaseDocMeta {
                node_id_off,
                node_id_len,
                name_off,
                name_len,
                module_idx,
                file_idx,
                kind_bits,
                scope_idx,
                flags,
            });
        }
        drop(docs_bytes);

        let mod_count = r.read_u32()? as usize;
        let mods_bytes = r.read_vec(mod_count.checked_mul(25)?)?;
        let mut modules = Vec::with_capacity(mod_count);
        for chunk in mods_bytes.as_chunks::<25>().0 {
            let raw_off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let raw_len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let slash_off = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let slash_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            let doc_ids_off = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
            let doc_ids_len = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
            let has_module_acl_nodes = chunk[24] != 0;
            check_arena_str_utf8(arena_str, raw_off, raw_len)?;
            check_arena_str_utf8(arena_str, slash_off, slash_len)?;
            modules.push(ModuleBucket {
                raw_off,
                raw_len,
                slash_off,
                slash_len,
                doc_ids_off,
                doc_ids_len,
                has_module_acl_nodes,
            });
        }
        drop(mods_bytes);
        let module_doc_ids = r.read_u32_vec()?;
        for m in &modules {
            let end = (m.doc_ids_off as usize).checked_add(m.doc_ids_len as usize)?;
            if end > module_doc_ids.len() {
                return None;
            }
        }
        if module_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
            return None;
        }

        let file_count = r.read_u32()? as usize;
        let files_bytes = r.read_vec(file_count.checked_mul(16)?)?;
        let mut files = Vec::with_capacity(file_count);
        for chunk in files_bytes.as_chunks::<16>().0 {
            let path_off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let path_len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let doc_ids_off = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let doc_ids_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            check_arena_str_utf8(arena_str, path_off, path_len)?;
            files.push(FileBucket {
                path_off,
                path_len,
                doc_ids_off,
                doc_ids_len,
            });
        }
        drop(files_bytes);
        let file_doc_ids = r.read_u32_vec()?;
        for f in &files {
            let end = (f.doc_ids_off as usize).checked_add(f.doc_ids_len as usize)?;
            if end > file_doc_ids.len() {
                return None;
            }
        }
        if file_doc_ids.iter().any(|&d| (d as usize) >= doc_count) {
            return None;
        }

        let scope_count = r.read_u32()? as usize;
        let scopes_bytes = r.read_vec(scope_count.checked_mul(8)?)?;
        let mut scopes = Vec::with_capacity(scope_count);
        for chunk in scopes_bytes.as_chunks::<8>().0 {
            let off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let len = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            check_arena_str_utf8(arena_str, off, len)?;
            scopes.push(ScopeEntry { off, len });
        }
        drop(scopes_bytes);
        let opaque_scope_indices = r.read_u32_vec()?;
        let secret_scope_indices = r.read_u32_vec()?;
        let opaque_doc_count = r.read_u32()?;
        let render_error_docs = r.read_u32_vec()?;
        if opaque_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
            || secret_scope_indices.iter().any(|&i| (i as usize) >= scope_count)
            || render_error_docs.iter().any(|&d| (d as usize) >= doc_count)
        {
            return None;
        }

        for d in &docs {
            if (d.module_idx as usize) >= modules.len() {
                return None;
            }
            if d.file_idx != NONE_IDX && (d.file_idx as usize) >= files.len() {
                return None;
            }
            if d.scope_idx != NONE_IDX && (d.scope_idx as usize) >= scopes.len() {
                return None;
            }
        }

        let dep_map_len = r.read_u32()? as usize;
        let mut body_only_sig_dependents = BTreeMap::new();
        for _ in 0..dep_map_len {
            let target = r.read_string()?;
            let dep_count = r.read_u32()? as usize;
            let mut deps = Vec::with_capacity(dep_count.min(r.remaining() / 4));
            for _ in 0..dep_count {
                deps.push(r.read_string()?);
            }
            body_only_sig_dependents.insert(target, deps);
        }

        let tg_count = r.read_u32()? as usize;
        let tg_bytes = r.read_vec(tg_count.checked_mul(21)?)?;
        let mut trigram_entries = Vec::with_capacity(tg_count);
        for chunk in tg_bytes.as_chunks::<21>().0 {
            let trigram = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let count = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let is_bitset = chunk[8];
            let offset = u64::from_le_bytes([
                chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
                chunk[16],
            ]);
            let byte_len = u32::from_le_bytes([chunk[17], chunk[18], chunk[19], chunk[20]]);
            trigram_entries.push(TrigramEntry {
                trigram,
                count,
                is_bitset,
                offset,
                byte_len,
            });
        }
        drop(tg_bytes);

        let posting_len = usize::try_from(r.read_u64()?).ok()?;
        let posting_bytes = r.read_vec(posting_len)?;

        let bitset_len = usize::try_from(r.read_u64()?).ok()?;
        let bitset_words = r.read_u64_vec(bitset_len)?;

        if !r.finish_and_verify() {
            return None;
        }
        for te in &trigram_entries {
            let off = usize::try_from(te.offset).ok()?;
            if te.is_bitset != 0 {
                if off.checked_add(bitset_word_len)? > bitset_words.len() {
                    return None;
                }
            } else if off.checked_add(te.byte_len as usize)? > posting_bytes.len() {
                return None;
            }
        }

        let scope_strings: Vec<String> = scopes
            .iter()
            .map(|s| {
                let st = s.off as usize;
                let en = st + s.len as usize;
                arena_str[st..en].to_owned()
            })
            .collect();

        Some(Self {
            base_merkle_root,
            doc_count,
            bitset_word_len,
            scopes: scope_strings,
            opaque_scope_indices,
            secret_scope_indices,
            opaque_doc_count,
            render_error_docs,
            body_only_sig_dependents,
            storage: BaseSegmentStorage::InMemory(Box::new(InMemoryBaseSegment {
                string_arena,
                docs,
                modules,
                module_doc_ids,
                files,
                file_doc_ids,
                trigram_entries,
                posting_bytes,
                bitset_words,
                bitset_word_len,
                node_id_to_doc: OnceLock::new(),
                doc_nodes: OnceLock::new(),
            })),
        })
    }
}


#[derive(Debug, Clone)]
struct OverlayDoc {
    insert_before_doc_id: u32,
    node_id: NodeId,
    module: String,
    name: String,
    file_path: Option<String>,
    kind_bits: u32,
    flags: u8,
    scope_id: Option<String>,
    body_only_sig_refs: Vec<NodeId>,
    /// Sorted unique trigrams extracted from this overlay doc.
    trigrams: Vec<u32>,
}

impl OverlayDoc {
    fn from_node(
        node: &SemanticNode,
        graph: &SemanticGraph,
        base: &BaseSegment,
    ) -> Result<Self, String> {
        let mut flags = 0u8;
        let mut scope_id = None;
        let mut body_only_sig_refs = Vec::new();
        if node.is_opaque_scope() {
            flags |= FLAG_OPAQUE_SCOPE;
            scope_id = node.confidentiality_scope().map(str::to_owned);
        } else if node.is_body_only() {
            flags |= FLAG_BODY_ONLY;
            body_only_sig_refs = extract_contract_refs(&node.contract, node.is_span_indexed());
        } else if node.kind.is_secret() {
            flags |= FLAG_SECRET;
            if let Some(ref meta) = node.secret_metadata {
                flags |= FLAG_HAS_SECRET_META_SCOPE;
                scope_id = Some(meta.scope_id.clone());
            }
        }
        let kind_bits = compute_kind_bits(node);
        let file_path = effective_file_path(node);
        let mut trigrams = Vec::new();
        match render_safe_node_code_cow(node, graph) {
            Ok(rendered) => {
                if !node.is_opaque_scope()
                    && !node.is_body_only()
                    && !node.kind.is_secret()
                    && rendered.as_ref() == node.body.as_str()
                {
                    flags |= FLAG_RENDER_MATCHES_BODY;
                }
                extract_node_trigrams(
                    &node.module,
                    &node.name,
                    &node.contract.signature,
                    rendered.as_ref(),
                    &mut trigrams,
                );
            }
            Err(_) => {
                flags |= FLAG_HAS_RENDER_ERROR;
            }
        }
        let insert_before_doc_id =
            base.canonical_insert_position(&node.module, &node.name, &node.id)?;
        Ok(Self {
            insert_before_doc_id,
            node_id: node.id.clone(),
            module: node.module.as_str().to_owned(),
            name: node.name.clone(),
            file_path,
            kind_bits,
            flags,
            scope_id,
            body_only_sig_refs,
            trigrams,
        })
    }

    #[inline]
    fn contains_trigram(&self, tg: u32) -> bool {
        self.trigrams.binary_search(&tg).is_ok()
    }
}

#[derive(Debug, Clone)]
struct DeltaOverlay {
    current_merkle_root: String,
    tombstone_words: Vec<u64>,
    tombstoned_ids: Vec<u32>,
    /// Overlay docs kept sorted by `(insert_before_doc_id, module, name, node_id)`.
    docs: Vec<OverlayDoc>,
    /// Reverse index from target node ID -> `BodyOnly` overlay node IDs referencing it in signature.
    body_only_sig_dependents: BTreeMap<NodeId, Vec<NodeId>>,
}

impl DeltaOverlay {
    fn empty(base: &BaseSegment) -> Self {
        Self {
            current_merkle_root: base.base_merkle_root.clone(),
            tombstone_words: vec![0u64; base.bitset_word_len],
            tombstoned_ids: Vec::new(),
            docs: Vec::new(),
            body_only_sig_dependents: BTreeMap::new(),
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.tombstoned_ids.is_empty() && self.docs.is_empty()
    }

    #[inline]
    const fn mutation_count(&self) -> usize {
        self.tombstoned_ids.len() + self.docs.len()
    }

    #[inline]
    fn is_tombstoned(&self, doc_id: u32) -> bool {
        let w = (doc_id as usize) >> 6;
        let b = (doc_id as usize) & 63;
        w < self.tombstone_words.len() && ((self.tombstone_words[w] >> b) & 1) != 0
    }

    fn set_tombstone(&mut self, doc_id: u32) {
        let w = (doc_id as usize) >> 6;
        let b = (doc_id as usize) & 63;
        if w < self.tombstone_words.len() && ((self.tombstone_words[w] >> b) & 1) == 0 {
            self.tombstone_words[w] |= 1u64 << b;
            self.tombstoned_ids.push(doc_id);
        }
    }

    fn rebuild_body_only_dependents(&mut self) {
        self.body_only_sig_dependents.clear();
        for doc in &self.docs {
            for target in &doc.body_only_sig_refs {
                self.body_only_sig_dependents
                    .entry(target.clone())
                    .or_default()
                    .push(doc.node_id.clone());
            }
        }
        for deps in self.body_only_sig_dependents.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
    }

    fn sort_docs(&mut self) {
        self.docs.sort_unstable_by(|a, b| {
            a.insert_before_doc_id
                .cmp(&b.insert_before_doc_id)
                .then_with(|| a.module.cmp(&b.module))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
    }

    fn save_to_file(&self, base_merkle_root: &str, path: &Path) -> Result<(), String> {
        write_hashed_atomic(path, |w| {
            w.write_all(DELTA_MAGIC)?;
            write_u32(w, FORMAT_VERSION)?;
            write_str(w, base_merkle_root)?;
            write_str(w, &self.current_merkle_root)?;
            write_u32_vec(w, &self.tombstoned_ids)?;
            write_u32(w, self.docs.len() as u32)?;
            for doc in &self.docs {
                write_u32(w, doc.insert_before_doc_id)?;
                write_str(w, &doc.node_id)?;
                write_str(w, &doc.module)?;
                write_str(w, &doc.name)?;
                match &doc.file_path {
                    Some(fp) => {
                        write_u8(w, 1)?;
                        write_str(w, fp)?;
                    }
                    None => write_u8(w, 0)?,
                }
                write_u32(w, doc.kind_bits)?;
                write_u8(w, doc.flags)?;
                match &doc.scope_id {
                    Some(sc) => {
                        write_u8(w, 1)?;
                        write_str(w, sc)?;
                    }
                    None => write_u8(w, 0)?,
                }
                write_u32(w, doc.body_only_sig_refs.len() as u32)?;
                for r in &doc.body_only_sig_refs {
                    write_str(w, r)?;
                }
                write_u32_vec(w, &doc.trigrams)?;
            }
            Ok(())
        })
    }

    fn load_from_file(base: &BaseSegment, path: &Path) -> Option<Self> {
        let raw = fs::read(path).ok()?;
        let payload = verify_hashed_payload(&raw, *DELTA_MAGIC)?;
        let mut r = SliceReader::new(payload);

        let version = r.read_u32()?;
        if version != FORMAT_VERSION {
            return None;
        }
        let base_merkle = r.read_string()?;
        if base_merkle != base.base_merkle_root {
            return None;
        }
        let current_merkle_root = r.read_string()?;
        let tombstoned_ids = r.read_u32_vec()?;
        let mut tombstone_words = vec![0u64; base.bitset_word_len];
        for &doc_id in &tombstoned_ids {
            if (doc_id as usize) >= base.doc_count() {
                return None;
            }
            tombstone_words[(doc_id as usize) >> 6] |= 1u64 << ((doc_id as usize) & 63);
        }

        let doc_count = r.read_u32()? as usize;
        let mut docs = Vec::with_capacity(doc_count);
        for _ in 0..doc_count {
            let insert_before_doc_id = r.read_u32()?;
            if (insert_before_doc_id as usize) > base.doc_count() {
                return None;
            }
            let node_id = r.read_string()?;
            let module = r.read_string()?;
            let name = r.read_string()?;
            let file_path = if r.read_u8()? != 0 {
                Some(r.read_string()?)
            } else {
                None
            };
            let kind_bits = r.read_u32()?;
            let flags = r.read_u8()?;
            let scope_id = if r.read_u8()? != 0 {
                Some(r.read_string()?)
            } else {
                None
            };
            let ref_count = r.read_u32()? as usize;
            let mut body_only_sig_refs = Vec::with_capacity(ref_count);
            for _ in 0..ref_count {
                body_only_sig_refs.push(r.read_string()?);
            }
            let trigrams = r.read_u32_vec()?;
            docs.push(OverlayDoc {
                insert_before_doc_id,
                node_id,
                module,
                name,
                file_path,
                kind_bits,
                flags,
                scope_id,
                body_only_sig_refs,
                trigrams,
            });
        }
        if r.remaining() != 0 {
            return None;
        }
        let mut overlay = Self {
            current_merkle_root,
            tombstone_words,
            tombstoned_ids,
            docs,
            body_only_sig_dependents: BTreeMap::new(),
        };
        overlay.sort_docs();
        overlay.rebuild_body_only_dependents();
        Some(overlay)
    }
}


/// Complete in-memory semantic search index for a specific graph Merkle root.
#[derive(Debug)]
pub(crate) struct SearchIndex {
    base: Arc<BaseSegment>,
    overlay: DeltaOverlay,
    /// `O(1)` structurally-shared handle to the indexed `SemanticGraph` for fast incremental diffing.
    indexed_graph: Option<SemanticGraph>,
    /// One sparse posting per immutable snapshot, populated only from unrestricted
    /// literal scans. Recheck candidates and merge overlay matches on every request.
    short_posting: RwLock<Option<ShortPosting>>,
}

const MAX_SHORT_HITS: usize = 4096;

#[derive(Debug)]
struct ShortPosting {
    literal: String,
    case_sensitive: bool,
    docs: Vec<u32>,
}

impl SearchIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> Self {
        let base = Arc::new(BaseSegment::build(graph));
        let overlay = DeltaOverlay::empty(&base);
        Self {
            base,
            overlay,
            short_posting: RwLock::default(),
            indexed_graph: Some(graph.clone()),
        }
    }

    pub(crate) fn merkle_root(&self) -> &str {
        &self.overlay.current_merkle_root
    }

    /// Incrementally update `self` from `old_graph` to `new_graph`, returning a new `SearchIndex`
    /// and a boolean indicating whether a full base compaction occurred (`true` = write `index.bin`,
    /// `false` = write only `delta.bin`).
    fn update_incremental(&self, old_graph: &SemanticGraph, new_graph: &SemanticGraph) -> (Self, bool) {
        let diff_ids = old_graph.diff_node_ids(new_graph);
        let mut affected_ids: BTreeSet<NodeId> = diff_ids.clone();
        let mut force_compact = false;

        for id in &diff_ids {
            let old_node = old_graph.get_node_arc(id);
            let new_node = new_graph.get_node_arc(id);
            let old_conf = old_node
                .as_deref()
                .map(|n| (n.confidentiality_mode(), n.kind.is_secret()));
            let new_conf = new_node
                .as_deref()
                .map(|n| (n.confidentiality_mode(), n.kind.is_secret()));
            if old_conf != new_conf
                && (old_node
                    .as_deref()
                    .is_some_and(|n| n.is_confidential() || n.kind.is_secret())
                    || new_node
                        .as_deref()
                        .is_some_and(|n| n.is_confidential() || n.kind.is_secret()))
            {
                force_compact = true;
            }
            let old_name = old_node.as_deref().map(|n| n.name.as_str());
            let new_name = new_node.as_deref().map(|n| n.name.as_str());
            if old_name != new_name {
                for r in old_graph.incoming_referrers(id) {
                    affected_ids.insert(r);
                }
                for r in new_graph.incoming_referrers(id) {
                    affected_ids.insert(r);
                }
                if let Some(deps) = self.base.body_only_sig_dependents.get(id) {
                    for dep in deps {
                        affected_ids.insert(dep.clone());
                    }
                }
                if let Some(deps) = self.overlay.body_only_sig_dependents.get(id) {
                    for dep in deps {
                        affected_ids.insert(dep.clone());
                    }
                }
            }
        }

        let projected_mutations = self.overlay.mutation_count() + affected_ids.len();
        let compact_threshold = COMPACTION_MAX_MUTATIONS.max(self.base.doc_count() / 8);
        if force_compact || projected_mutations > compact_threshold {
            return (Self::build(new_graph), true);
        }

        let mut next_overlay = self.overlay.clone();
        next_overlay.current_merkle_root = new_graph.merkle_root_hex();

        let affected_set: BTreeSet<&str> = affected_ids.iter().map(String::as_str).collect();
        next_overlay
            .docs
            .retain(|d| !affected_set.contains(d.node_id.as_str()));

        for id in &affected_ids {
            let old_node = old_graph.get_node_arc(id);
            match self.base.lookup_doc_id_for_edit(id, old_node.as_deref()) {
                Ok(Some(base_doc_id)) => next_overlay.set_tombstone(base_doc_id),
                Ok(None) => {}
                Err(_) => return (Self::build(new_graph), true),
            }
            if let Some(new_node) = new_graph.get_node_arc(id) {
                match OverlayDoc::from_node(&new_node, new_graph, &self.base) {
                    Ok(ov) => next_overlay.docs.push(ov),
                    Err(_) => return (Self::build(new_graph), true),
                }
            }
        }
        next_overlay.sort_docs();
        next_overlay.rebuild_body_only_dependents();

        (
            Self {
                base: Arc::clone(&self.base),
                overlay: next_overlay,
                short_posting: RwLock::default(),
                indexed_graph: Some(new_graph.clone()),
            },
            false,
        )
    }

    /// Approximate in-memory footprint in bytes (excluding `SemanticGraph` nodes owned by the repo).
    #[cfg(test)]
    pub(crate) fn approx_memory_bytes(&self) -> usize {
        let base_bytes = match &self.base.storage {
            BaseSegmentStorage::InMemory(m) => {
                m.string_arena.len()
                    + m.docs.len() * std::mem::size_of::<BaseDocMeta>()
                    + m.modules.len() * std::mem::size_of::<ModuleBucket>()
                    + m.module_doc_ids.len() * 4
                    + m.files.len() * std::mem::size_of::<FileBucket>()
                    + m.file_doc_ids.len() * 4
                    + m.trigram_entries.len() * std::mem::size_of::<TrigramEntry>()
                    + m.posting_bytes.len()
                    + m.bitset_words.len() * 8
            }
            BaseSegmentStorage::FileBacked(b) => b.approx_memory_bytes(),
        };
        base_bytes + self.overlay.tombstone_words.len() * 8
    }

    #[cfg(test)]
    pub(crate) fn is_file_backed(&self) -> bool {
        self.base.is_file_backed()
    }
}

#[derive(Debug)]
struct CacheInner {
    current: Option<Arc<SearchIndex>>,
    budgets: WorkspaceCacheBudgets,
    pool: Option<Arc<ket_core::WorkspaceCachePool>>,
}

impl Default for CacheInner {
    fn default() -> Self {
        Self {
            current: None,
            budgets: WorkspaceCacheBudgets::from_env(),
            pool: None,
        }
    }
}

/// Thread-safe, lazily-initialized and optionally disk-persisted search index cache.
#[derive(Debug, Clone)]
pub struct SearchIndexCache {
    persist_dir: Option<PathBuf>,
    inner: Arc<RwLock<CacheInner>>,
}

impl SearchIndexCache {
    pub fn new(persist_dir: Option<PathBuf>) -> Self {
        Self {
            persist_dir,
            inner: Arc::new(RwLock::new(CacheInner::default())),
        }
    }

    pub fn set_budgets(&self, budgets: WorkspaceCacheBudgets) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.budgets = budgets;
        if let Some(ref idx) = guard.current {
            if let BaseSegmentStorage::FileBacked(ref b) = idx.base.storage {
                if let Some(ref pool) = guard.pool {
                    b.attach_cache_pool(pool);
                } else {
                    b.apply_cache_budgets(&budgets);
                }
            }
        }
    }

    pub fn attach_cache_pool(&self, pool: &Arc<ket_core::WorkspaceCachePool>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pool = Some(Arc::clone(pool));
        if let Some(ref idx) = guard.current {
            if let BaseSegmentStorage::FileBacked(ref b) = idx.base.storage {
                b.attach_cache_pool(pool);
            }
        }
    }

    pub fn invalidate(&self) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref idx) = guard.current {
            if let BaseSegmentStorage::FileBacked(ref b) = idx.base.storage {
                b.invalidate_caches();
            }
        }
        guard.current = None;
    }

    pub(crate) fn read_telemetry(&self) -> SearchReadTelemetry {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref idx) = guard.current {
            if let BaseSegmentStorage::FileBacked(ref b) = idx.base.storage {
                return b.read_telemetry();
            }
        }
        SearchReadTelemetry::default()
    }

    pub(crate) fn cache_metrics(&self) -> Vec<CacheMetricsSnapshot> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shared = Arc::strong_count(&self.inner);
        if let Some(ref idx) = guard.current {
            if let BaseSegmentStorage::FileBacked(ref b) = idx.base.storage {
                return b.cache_metrics(shared.max(Arc::strong_count(b)));
            }
        }
        let b = guard.budgets;
        vec![
            CacheMetricsSnapshot {
                name: "search_doc_blocks".into(),
                budget_bytes: b.search_doc_block_bytes as u64,
                shared_holders: shared,
                ..CacheMetricsSnapshot::default()
            },
            CacheMetricsSnapshot {
                name: "search_trigram_blocks".into(),
                budget_bytes: b.search_trigram_block_bytes as u64,
                shared_holders: shared,
                ..CacheMetricsSnapshot::default()
            },
            CacheMetricsSnapshot {
                name: "search_buckets".into(),
                budget_bytes: b.search_bucket_bytes as u64,
                shared_holders: shared,
                ..CacheMetricsSnapshot::default()
            },
        ]
    }

    pub(crate) fn directory_bytes(&self) -> u64 {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(ref idx) = guard.current else {
            return 0;
        };
        let base_dir = match &idx.base.storage {
            BaseSegmentStorage::FileBacked(b) => b.directory_bytes(),
            BaseSegmentStorage::InMemory(m) => {
                (m.string_arena.capacity()
                    + m.docs.capacity() * std::mem::size_of::<BaseDocMeta>()
                    + m.modules.capacity() * std::mem::size_of::<ModuleBucket>()
                    + m.module_doc_ids.capacity() * 4
                    + m.files.capacity() * std::mem::size_of::<FileBucket>()
                    + m.file_doc_ids.capacity() * 4
                    + m.trigram_entries.capacity() * std::mem::size_of::<TrigramEntry>()
                    + m.posting_bytes.capacity()
                    + m.bitset_words.capacity() * 8) as u64
            }
        };
        let overlay_bytes = (idx.overlay.tombstone_words.capacity() * 8
            + idx.overlay.docs.capacity() * 256) as u64;
        base_dir.saturating_add(overlay_bytes)
    }

    /// Obtain an [`Arc<SearchIndex>`] matching `graph`'s Merkle root, loading from disk,
    /// incrementally updating from an earlier in-memory or retained snapshot, or building fresh.
    pub(crate) fn get_or_update<'a, F>(
        &self,
        graph: &'a SemanticGraph,
        find_snapshot_by_merkle: F,
    ) -> Arc<SearchIndex>
    where
        F: Fn(&str) -> Option<&'a SemanticGraph>,
    {
        let target_merkle = graph.merkle_root_hex();

        {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref idx) = guard.current {
                if idx.merkle_root() == target_merkle {
                    return Arc::clone(idx);
                }
            }
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref idx) = guard.current {
            if idx.merkle_root() == target_merkle {
                return Arc::clone(idx);
            }
        }

        let budgets = guard.budgets;
        let pool = guard.pool.clone();
        if let Some(ref prev) = guard.current {
            let old_graph_ref = prev
                .indexed_graph
                .as_ref()
                .or_else(|| find_snapshot_by_merkle(prev.merkle_root()));
            if let Some(old_graph) = old_graph_ref {
                let (updated, compacted) = prev.update_incremental(old_graph, graph);
                let arc = self.persist_and_maybe_reopen_backed(
                    updated,
                    compacted,
                    budgets,
                    pool.as_ref(),
                );
                guard.current = Some(Arc::clone(&arc));
                return arc;
            }
        }

        if let Some(ref dir) = self.persist_dir {
            let index_path = dir.join(INDEX_FILE_NAME);
            let delta_path = dir.join(DELTA_FILE_NAME);
            if let Some(loaded_base) = BaseSegment::load_from_file(&index_path) {
                let base_arc = if loaded_base.is_file_backed() {
                    Arc::new(loaded_base)
                } else if loaded_base.save_to_file(&index_path).is_ok() {
                    BaseSegment::load_from_file(&index_path)
                        .map_or_else(|| Arc::new(loaded_base), Arc::new)
                } else {
                    Arc::new(loaded_base)
                };
                if let BaseSegmentStorage::FileBacked(ref b) = base_arc.storage {
                    if let Some(ref pool) = guard.pool {
                        b.attach_cache_pool(pool);
                    } else {
                        b.apply_cache_budgets(&budgets);
                    }
                }
                if base_arc.base_merkle_root == target_merkle {
                    let loaded = Arc::new(SearchIndex {
                        overlay: DeltaOverlay::empty(&base_arc),
                        base: base_arc,
                        short_posting: RwLock::default(),
                        indexed_graph: Some(graph.clone()),
                    });
                    guard.current = Some(Arc::clone(&loaded));
                    return loaded;
                }
                if let Some(delta) = DeltaOverlay::load_from_file(&base_arc, &delta_path) {
                    if delta.current_merkle_root == target_merkle {
                        let loaded = Arc::new(SearchIndex {
                            base: base_arc,
                            overlay: delta,
                            short_posting: RwLock::default(),
                            indexed_graph: Some(graph.clone()),
                        });
                        guard.current = Some(Arc::clone(&loaded));
                        return loaded;
                    }
                    if let Some(snap_graph) = find_snapshot_by_merkle(&delta.current_merkle_root) {
                        let base_loaded = SearchIndex {
                            base: base_arc,
                            overlay: delta,
                            short_posting: RwLock::default(),
                            indexed_graph: Some(snap_graph.clone()),
                        };
                        let (updated, compacted) = base_loaded.update_incremental(snap_graph, graph);
                        let arc = self.persist_and_maybe_reopen_backed(
                            updated,
                            compacted,
                            budgets,
                            pool.as_ref(),
                        );
                        guard.current = Some(Arc::clone(&arc));
                        return arc;
                    }
                }
                if let Some(snap_graph) = find_snapshot_by_merkle(&base_arc.base_merkle_root) {
                    let base_loaded = SearchIndex {
                        overlay: DeltaOverlay::empty(&base_arc),
                        base: base_arc,
                        short_posting: RwLock::default(),
                        indexed_graph: Some(snap_graph.clone()),
                    };
                    let (updated, compacted) = base_loaded.update_incremental(snap_graph, graph);
                    let arc = self.persist_and_maybe_reopen_backed(
                        updated,
                        compacted,
                        budgets,
                        pool.as_ref(),
                    );
                    guard.current = Some(Arc::clone(&arc));
                    return arc;
                }
            }
        }

        let built = SearchIndex::build(graph);
        let arc = self.persist_and_maybe_reopen_backed(built, true, budgets, pool.as_ref());
        guard.current = Some(Arc::clone(&arc));
        arc
    }

    /// Prebuild and persist the v3 file-backed search index from `graph` without retaining
    /// `graph` in memory so callers can immediately swap to a file-backed [`SemanticGraph`].
    pub(crate) fn prewarm_from_graph(&self, graph: &SemanticGraph) {
        let (budgets, pool) = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.budgets, guard.pool.clone())
        };
        let mut built = SearchIndex::build(graph);
        built.indexed_graph = None;
        let arc = self.persist_and_maybe_reopen_backed(built, true, budgets, pool.as_ref());
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.current = Some(arc);
    }

    /// Build and durably write the v3 file-backed search index to disk for a short-lived
    /// genesis worker, propagating write/disk-exhaustion errors without reopening in-process.
    ///
    /// When `skip_drop` is true (dedicated worker process about to exit), leaks the transient
    /// in-memory index so the OS reclaims the address space in `O(1)` instead of walking
    /// millions of heap nodes during teardown.
    pub(crate) fn prewarm_to_disk_strict(
        &self,
        graph: &SemanticGraph,
        skip_drop: bool,
    ) -> Result<(), String> {
        let Some(ref dir) = self.persist_dir else {
            return Ok(());
        };
        let built = SearchIndex::build(graph);
        fs::create_dir_all(dir)
            .map_err(|e| format!("Create search index directory {}: {e}", dir.display()))?;
        let index_path = dir.join(INDEX_FILE_NAME);
        let delta_path = dir.join(DELTA_FILE_NAME);
        let t_save = std::time::Instant::now();
        let save_res = built.base.save_to_file(&index_path);
        ket_core::startup_profile_span("search.save_v3", t_save, "");
        if skip_drop {
            std::mem::forget(built);
        }
        save_res?;
        if delta_path.exists() {
            let _ = fs::remove_file(&delta_path);
        }
        Ok(())
    }

    /// Build and durably write the v4 file-backed search index by streaming directly from
    /// `.kpack` with 16-way monotonic range-partitioned trigram spilling into `staging_dir`.
    ///
    /// Never calls `graph.nodes.values_arc()` or holds full node bodies or all trigram
    /// postings simultaneously in memory, keeping peak RAM bounded under `budget`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prewarm_from_kpack_streaming_strict(
        &self,
        pack_path: &Path,
        pack_id: &str,
        base_merkle_root: &str,
        file_backed_graph: &SemanticGraph,
        doc_order: &[(ket_core::SharedStr, String, String)],
        staging_dir: &Path,
        budget: &ket_core::IngestBudgetConfig,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(), String> {
        const NUM_PARTITIONS: usize = 63;

        const fn trigram_partition(tg: u32) -> usize {
            let b0 = ((tg >> 16) & 0xff) as usize;
            let b1 = ((tg >> 8) & 0xff) as usize;
            match b0 {
                0x00..=0x1f => 0,
                0x20 => match b1 {
                    0x00..=0x2f => 1,
                    0x30..=0x65 => 2,
                    0x66..=0x72 => 3,
                    _ => 4,
                },
                0x21..=0x2f => 5,
                0x30..=0x39 => 6,
                0x3a..=0x5e => 7,
                0x5f => 8,
                0x60 => 9,
                0x61..=0x7a => 10 + (b0 - 0x61) * 2 + if b1 >= 0x6e { 1 } else { 0 },
                _ => 62,
            }
        }

        struct SpillPartition {
            pairs: Vec<(u32, u32)>,
            spill_path: PathBuf,
            spill_file: Option<File>,
            spilled_runs: usize,
        }

        impl Drop for SpillPartition {
            fn drop(&mut self) {
                self.spill_file = None;
                let _ = fs::remove_file(&self.spill_path);
            }
        }

        impl SpillPartition {
            /// Keep runs in arrival order. Trigrams are already unique within each
            /// document and the encoder sorts the combined partition once.
            fn spill_to_disk(&mut self) -> Result<usize, String> {
                if self.pairs.is_empty() {
                    return Ok(0);
                }
                let freed_bytes = self.pairs.len() * std::mem::size_of::<(u32, u32)>();
                let mut raw = Vec::with_capacity(self.pairs.len() * 8);
                for &(tg, doc_id) in &self.pairs {
                    raw.extend_from_slice(&tg.to_le_bytes());
                    raw.extend_from_slice(&doc_id.to_le_bytes());
                }
                let comp = ket_lang::zstd_compress_block(&raw, 1)
                    .map_err(|e| format!("Compress search spill partition: {e}"))?;
                let comp_len = u32::try_from(comp.len())
                    .map_err(|_| "Search spill run exceeds u32".to_string())?;
                let uncomp_len = u32::try_from(raw.len())
                    .map_err(|_| "Search spill uncompressed run exceeds u32".to_string())?;
                if self.spill_file.is_none() {
                    let mut opts = fs::OpenOptions::new();
                    opts.read(true).write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let f = opts.open(&self.spill_path).map_err(|e| {
                        format!(
                            "Create search trigram spill {}: {e}",
                            self.spill_path.display()
                        )
                    })?;
                    self.spill_file = Some(f);
                }
                let f = self.spill_file.as_mut().expect("spill file open");
                let err = |e: io::Error| {
                    format!(
                        "Write search trigram spill {}: {e}",
                        self.spill_path.display()
                    )
                };
                f.write_all(&comp_len.to_le_bytes()).map_err(err)?;
                f.write_all(&uncomp_len.to_le_bytes()).map_err(err)?;
                f.write_all(&comp).map_err(err)?;
                self.spilled_runs += 1;
                self.pairs = Vec::new();
                Ok(freed_bytes)
            }

            fn load_all_and_delete(&mut self) -> Result<Vec<(u32, u32)>, String> {
                let mut all = std::mem::take(&mut self.pairs);
                if self.spilled_runs > 0 {
                    if let Some(mut f) = self.spill_file.take() {
                        use std::io::Seek as _;
                        let err = |e: io::Error| {
                            format!(
                                "Read search trigram spill {}: {e}",
                                self.spill_path.display()
                            )
                        };
                        f.flush().map_err(err)?;
                        f.seek(io::SeekFrom::Start(0)).map_err(err)?;
                        let mut decompressor = ket_lang::ZstdBlockDecompressor::new()?;
                        let mut comp_buf = Vec::new();
                        let mut raw_buf = Vec::new();
                        for _ in 0..self.spilled_runs {
                            let mut hdr = [0u8; 8];
                            f.read_exact(&mut hdr).map_err(err)?;
                            let comp_len =
                                u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                            let uncomp_len =
                                u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                            comp_buf.resize(comp_len, 0);
                            f.read_exact(&mut comp_buf).map_err(err)?;
                            decompressor.decompress_into(&comp_buf, &mut raw_buf, uncomp_len)?;
                            all.reserve(uncomp_len / 8);
                            for chunk in raw_buf.as_chunks::<8>().0 {
                                let tg = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                                let doc_id =
                                    u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                                all.push((tg, doc_id));
                            }
                        }
                    }
                    let _ = fs::remove_file(&self.spill_path);
                    self.spilled_runs = 0;
                }
                Ok(all)
            }
        }

        #[derive(Default)]
        struct StreamDocInfo {
            kind_bits: u32,
            scope_id: Option<String>,
            flags: u8,
            body_only_sig_refs: Vec<NodeId>,
            effective_file: Option<String>,
        }

        struct BlockSearchOut {
            docs: Vec<(u32, StreamDocInfo)>,
            part_pairs: [Vec<(u32, u32)>; NUM_PARTITIONS],
            total_pairs: usize,
        }

        let Some(ref dir) = self.persist_dir else {
            return Ok(());
        };
        fs::create_dir_all(dir)
            .map_err(|e| format!("Create search index directory {}: {e}", dir.display()))?;
        let index_path = dir.join(INDEX_FILE_NAME);
        let delta_path = dir.join(DELTA_FILE_NAME);

        let doc_count = doc_order.len();
        let bitset_word_len = doc_count.div_ceil(64);
        let mut id_to_doc: HashMap<&str, u32> = HashMap::with_capacity(doc_count);
        for (idx, (_, _, id)) in doc_order.iter().enumerate() {
            id_to_doc.insert(id.as_str(), idx as u32);
        }

        let mut raw_docs: Vec<StreamDocInfo> = (0..doc_count)
            .map(|_| StreamDocInfo::default())
            .collect();
        let mut partitions: Vec<SpillPartition> = (0..NUM_PARTITIONS)
            .map(|p| SpillPartition {
                pairs: Vec::new(),
                spill_path: staging_dir.join(format!("search-tg-part-{p:02}.bin")),
                spill_file: None,
                spilled_runs: 0,
            })
            .collect();
        let spill_budget = budget.search_spill_buffer_bytes.max(256 * 1024);
        let mut buffered_bytes: usize = 0;

        let id_to_doc_ref = &id_to_doc;
        crate::object_pack::stream_kpack_blocks_wave_parallel(
            pack_path,
            pack_id,
            budget.max_workers,
            cancel,
            |nodes| {
                let mut local_docs = Vec::with_capacity(nodes.len());
                let mut local_parts: [Vec<(u32, u32)>; NUM_PARTITIONS] =
                    std::array::from_fn(|_| Vec::new());
                let mut tg_scratch: Vec<u32> = Vec::with_capacity(512);
                let mut total_pairs = 0usize;

                for node in nodes {
                    let Some(&doc_id) = id_to_doc_ref.get(node.id.as_str()) else {
                        continue;
                    };
                    let mut flags = 0u8;
                    let mut scope_id = None;
                    let mut body_only_sig_refs = Vec::new();
                    if node.is_opaque_scope() {
                        flags |= FLAG_OPAQUE_SCOPE;
                        scope_id = node.confidentiality_scope().map(str::to_owned);
                    } else if node.is_body_only() {
                        flags |= FLAG_BODY_ONLY;
                        body_only_sig_refs =
                            extract_contract_refs(&node.contract, node.is_span_indexed());
                    } else if node.kind.is_secret() {
                        flags |= FLAG_SECRET;
                        if let Some(ref meta) = node.secret_metadata {
                            flags |= FLAG_HAS_SECRET_META_SCOPE;
                            scope_id = Some(meta.scope_id.clone());
                        }
                    }
                    let kind_bits = compute_kind_bits(node);
                    let effective_file =
                        ket_core::effective_file_path_for_node_cow(node).map(Cow::into_owned);

                    if let Ok(rendered) = render_safe_node_code_cow_with_names(
                        node,
                        |nid| id_to_doc_ref.get(nid).map(|&d| doc_order[d as usize].1.as_str()),
                        file_backed_graph,
                    ) {
                        if !node.is_opaque_scope()
                            && !node.is_body_only()
                            && !node.kind.is_secret()
                            && rendered.as_ref() == node.body.as_str()
                        {
                            flags |= FLAG_RENDER_MATCHES_BODY;
                        }
                        extract_node_trigrams(
                            &node.module,
                            &node.name,
                            &node.contract.signature,
                            rendered.as_ref(),
                            &mut tg_scratch,
                        );
                        for &tg in &tg_scratch {
                            let p = trigram_partition(tg);
                            local_parts[p].push((tg, doc_id));
                        }
                        total_pairs += tg_scratch.len();
                    } else {
                        flags |= FLAG_HAS_RENDER_ERROR;
                    }

                    local_docs.push((
                        doc_id,
                        StreamDocInfo {
                            kind_bits,
                            scope_id,
                            flags,
                            body_only_sig_refs,
                            effective_file,
                        },
                    ));
                }
                Ok(BlockSearchOut {
                    docs: local_docs,
                    part_pairs: local_parts,
                    total_pairs,
                })
            },
            |block_out| {
                for (doc_id, info) in block_out.docs {
                    raw_docs[doc_id as usize] = info;
                }
                for (p, mut pairs) in block_out.part_pairs.into_iter().enumerate() {
                    if !pairs.is_empty() {
                        partitions[p].pairs.append(&mut pairs);
                    }
                }
                buffered_bytes = buffered_bytes
                    .saturating_add(block_out.total_pairs * std::mem::size_of::<(u32, u32)>());

                while buffered_bytes >= spill_budget {
                    let Some((largest_idx, _)) = partitions
                        .iter()
                        .enumerate()
                        .max_by_key(|(_, part)| part.pairs.len())
                    else {
                        break;
                    };
                    if partitions[largest_idx].pairs.len() < 1024 {
                        break;
                    }
                    let freed = partitions[largest_idx].spill_to_disk()?;
                    buffered_bytes = buffered_bytes.saturating_sub(freed);
                }
                Ok(())
            },
        )?;
        drop(id_to_doc);

        let mut mod_groups: BTreeMap<(String, ket_core::SharedStr), (Vec<u32>, bool)> =
            BTreeMap::new();
        let mut file_groups: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut scope_intern: BTreeMap<String, u32> = BTreeMap::new();
        let mut opaque_scopes_set: BTreeSet<u32> = BTreeSet::new();
        let mut secret_scopes_set: BTreeSet<u32> = BTreeSet::new();
        let mut render_error_docs: Vec<u32> = Vec::new();
        let mut body_only_sig_dependents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        let mut opaque_doc_count = 0u32;

        let mut doc_scope_idx: Vec<u32> = Vec::with_capacity(doc_count);
        let mut idx = 0usize;
        while idx < doc_count {
            let run_mod = &doc_order[idx].0;
            let run_start = idx;
            let mut run_has_acl = false;
            while idx < doc_count && doc_order[idx].0 == *run_mod {
                let doc_id = idx as u32;
                let info = &mut raw_docs[idx];
                if (info.flags & (FLAG_OPAQUE_SCOPE | FLAG_SECRET)) == 0 {
                    run_has_acl = true;
                }
                if let Some(fp) = info.effective_file.take() {
                    if let Some(list) = file_groups.get_mut(fp.as_str()) {
                        list.push(doc_id);
                    } else {
                        file_groups.insert(fp, vec![doc_id]);
                    }
                }
                let s_idx = if let Some(ref sc) = info.scope_id {
                    let assigned = if let Some(&existing) = scope_intern.get(sc.as_str()) {
                        existing
                    } else {
                        let next_id = scope_intern.len() as u32;
                        scope_intern.insert(sc.clone(), next_id);
                        next_id
                    };
                    if (info.flags & FLAG_OPAQUE_SCOPE) != 0 {
                        opaque_scopes_set.insert(assigned);
                    } else if (info.flags & FLAG_HAS_SECRET_META_SCOPE) != 0 {
                        secret_scopes_set.insert(assigned);
                    }
                    assigned
                } else {
                    NONE_IDX
                };
                if (info.flags & FLAG_OPAQUE_SCOPE) != 0 {
                    opaque_doc_count += 1;
                }
                if (info.flags & FLAG_HAS_RENDER_ERROR) != 0 {
                    render_error_docs.push(doc_id);
                }
                for target_id in &info.body_only_sig_refs {
                    body_only_sig_dependents
                        .entry(target_id.clone())
                        .or_default()
                        .push(doc_order[idx].2.clone());
                }
                doc_scope_idx.push(s_idx);
                idx += 1;
            }
            let mod_slash = run_mod.replace("__", "/");
            let dids: Vec<u32> = (run_start as u32..idx as u32).collect();
            let entry = mod_groups
                .entry((mod_slash, run_mod.clone()))
                .or_insert_with(|| (Vec::new(), false));
            if entry.0.is_empty() {
                entry.0 = dids;
            } else {
                entry.0.extend(dids);
            }
            if run_has_acl {
                entry.1 = true;
            }
        }
        for deps in body_only_sig_dependents.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }

        let exact_arena_len: usize = mod_groups
            .keys()
            .map(|(mod_slash, raw_mod)| {
                raw_mod.len()
                    + if mod_slash.as_str() == raw_mod.as_str() {
                        0
                    } else {
                        mod_slash.len()
                    }
            })
            .sum::<usize>()
            + file_groups.keys().map(String::len).sum::<usize>()
            + scope_intern.keys().map(String::len).sum::<usize>()
            + doc_order
                .iter()
                .map(|(_, name, id)| id.len() + name.len())
                .sum::<usize>();
        let mut string_arena: Vec<u8> = Vec::with_capacity(exact_arena_len);
        let intern_str = |arena: &mut Vec<u8>, s: &str| -> (u32, u32) {
            let off = arena.len() as u32;
            arena.extend_from_slice(s.as_bytes());
            (off, s.len() as u32)
        };

        let mut modules: Vec<ModuleBucket> = Vec::with_capacity(mod_groups.len());
        let mut module_doc_ids: Vec<u32> = Vec::with_capacity(doc_count);
        let mut doc_module_idx: Vec<u32> = vec![0; doc_count];
        for ((mod_slash, raw_mod), (dids, has_acl)) in mod_groups {
            let m_idx = modules.len() as u32;
            let (raw_off, raw_len) = intern_str(&mut string_arena, &raw_mod);
            let (slash_off, slash_len) = if mod_slash.as_str() == raw_mod.as_str() {
                (raw_off, raw_len)
            } else {
                intern_str(&mut string_arena, &mod_slash)
            };
            let doc_ids_off = module_doc_ids.len() as u32;
            let doc_ids_len = dids.len() as u32;
            for did in dids {
                doc_module_idx[did as usize] = m_idx;
                module_doc_ids.push(did);
            }
            modules.push(ModuleBucket {
                raw_off,
                raw_len,
                slash_off,
                slash_len,
                doc_ids_off,
                doc_ids_len,
                has_module_acl_nodes: has_acl,
            });
        }

        let mut files: Vec<FileBucket> = Vec::with_capacity(file_groups.len());
        let mut file_doc_ids: Vec<u32> = Vec::with_capacity(doc_count);
        let mut doc_file_idx: Vec<u32> = vec![NONE_IDX; doc_count];
        for (fp, dids) in file_groups {
            let f_idx = files.len() as u32;
            let (path_off, path_len) = intern_str(&mut string_arena, &fp);
            let doc_ids_off = file_doc_ids.len() as u32;
            let doc_ids_len = dids.len() as u32;
            for did in dids {
                doc_file_idx[did as usize] = f_idx;
                file_doc_ids.push(did);
            }
            files.push(FileBucket {
                path_off,
                path_len,
                doc_ids_off,
                doc_ids_len,
            });
        }

        let mut scopes: Vec<String> = vec![String::new(); scope_intern.len()];
        for (sc, s_idx) in scope_intern {
            scopes[s_idx as usize] = sc;
        }
        let opaque_scope_indices: Vec<u32> = opaque_scopes_set.into_iter().collect();
        let secret_scope_indices: Vec<u32> = secret_scopes_set.into_iter().collect();

        let mut docs: Vec<BaseDocMeta> = Vec::with_capacity(doc_count);
        for (i, ((_, name, id), info)) in doc_order.iter().zip(raw_docs.iter()).enumerate() {
            let (node_id_off, node_id_len) = intern_str(&mut string_arena, id);
            let (name_off, name_len) = intern_str(&mut string_arena, name);
            docs.push(BaseDocMeta {
                node_id_off,
                node_id_len,
                name_off,
                name_len,
                module_idx: doc_module_idx[i],
                file_idx: doc_file_idx[i],
                kind_bits: info.kind_bits,
                scope_idx: doc_scope_idx[i],
                flags: info.flags,
            });
        }
        drop(raw_docs);
        drop(doc_module_idx);
        drop(doc_file_idx);
        drop(doc_scope_idx);

        let t_save = std::time::Instant::now();
        save_v5_segment_streaming(
            &index_path,
            staging_dir,
            base_merkle_root,
            &string_arena,
            &docs,
            &modules,
            &module_doc_ids,
            &files,
            &file_doc_ids,
            &scopes,
            &opaque_scope_indices,
            &secret_scope_indices,
            opaque_doc_count,
            &render_error_docs,
            &body_only_sig_dependents,
            bitset_word_len,
            budget.max_workers,
            |sink| {
                type EncodedTrigramPartition = (Vec<TrigramEntry>, Vec<u8>, Vec<u64>);
                let encode_partition = |part: &mut SpillPartition| -> Result<
                    Option<EncodedTrigramPartition>,
                    String,
                > {
                    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                        return Err("Ingestion cancelled while writing search trigrams".into());
                    }
                    let mut pairs = part.load_all_and_delete()?;
                    if pairs.is_empty() {
                        return Ok(None);
                    }
                    pairs.sort_unstable();
                    pairs.dedup();
                    let mut entries: Vec<TrigramEntry> = Vec::new();
                    let mut posting_bytes: Vec<u8> = Vec::new();
                    let mut bitset_words: Vec<u64> = Vec::new();
                    let mut pos = 0usize;
                    while pos < pairs.len() {
                        let tg = pairs[pos].0;
                        let start = pos;
                        while pos < pairs.len() && pairs[pos].0 == tg {
                            pos += 1;
                        }
                        let run = &pairs[start..pos];
                        let count = run.len() as u32;
                        let use_bitset = doc_count >= BITSET_MIN_DOCS
                            && (count as usize) * 8 >= doc_count;
                        if use_bitset {
                            let word_offset = bitset_words.len() as u64;
                            bitset_words.resize(bitset_words.len() + bitset_word_len, 0u64);
                            let target = &mut bitset_words[word_offset as usize..];
                            for &(_, did) in run {
                                target[(did as usize) >> 6] |= 1u64 << ((did as usize) & 63);
                            }
                            entries.push(TrigramEntry {
                                trigram: tg,
                                count,
                                is_bitset: 1,
                                offset: word_offset,
                                byte_len: 0,
                            });
                        } else {
                            let byte_offset = posting_bytes.len() as u64;
                            let mut prev_doc = 0u32;
                            for (i, &(_, did)) in run.iter().enumerate() {
                                let delta = if i == 0 { did } else { did - prev_doc };
                                write_varint_u32(delta, &mut posting_bytes);
                                prev_doc = did;
                            }
                            let byte_len = (posting_bytes.len() as u64 - byte_offset) as u32;
                            entries.push(TrigramEntry {
                                trigram: tg,
                                count,
                                is_bitset: 0,
                                offset: byte_offset,
                                byte_len,
                            });
                        }
                    }
                    drop(pairs);
                    Ok(Some((entries, posting_bytes, bitset_words)))
                };

                let wave_size = if budget.max_workers <= 4 { 2 } else { 4 };
                for wave in partitions.chunks_mut(wave_size) {
                    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                        return Err("Ingestion cancelled while writing search trigrams".into());
                    }
                    let encoded_wave: Vec<Option<EncodedTrigramPartition>> =
                        if wave.len() <= 1 || budget.max_workers <= 1 {
                            wave.iter_mut()
                                .map(encode_partition)
                                .collect::<Result<Vec<_>, _>>()?
                        } else {
                            std::thread::scope(|scope| {
                                let mut handles = Vec::with_capacity(wave.len());
                                for part in wave.iter_mut() {
                                    handles.push(scope.spawn(|| encode_partition(part)));
                                }
                                let mut all = Vec::with_capacity(handles.len());
                                for h in handles {
                                    all.push(
                                        h.join()
                                            .map_err(|_| "Search trigram partition worker panicked".to_string())??,
                                    );
                                }
                                Ok::<_, String>(all)
                            })?
                        };
                    for item in encoded_wave.into_iter().flatten() {
                        let (entries, posting_bytes, bitset_words) = item;
                        sink.push_sorted_partition(&entries, &posting_bytes, &bitset_words)?;
                    }
                }
                Ok(())
            },
        )?;
        ket_core::startup_profile_span("search.save_v5_streaming", t_save, "");

        if delta_path.exists() {
            let _ = fs::remove_file(&delta_path);
        }
        Ok(())
    }

    /// Attach the lightweight (typically file-backed) `SemanticGraph` snapshot to a prewarmed
    /// search index entry so subsequent edits can compute incremental diffs in `O(|diff|)`.
    pub(crate) fn attach_indexed_graph(&self, graph: &SemanticGraph) {
        let target_merkle = graph.merkle_root_hex();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref current) = guard.current {
            if current.merkle_root() == target_merkle {
                let updated = Arc::new(SearchIndex {
                    base: Arc::clone(&current.base),
                    overlay: current.overlay.clone(),
                    short_posting: RwLock::default(),
                    indexed_graph: Some(graph.clone()),
                });
                guard.current = Some(updated);
            }
        }
    }

    pub(crate) fn rebuild_fresh(&self, graph: &SemanticGraph) -> Arc<SearchIndex> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let budgets = guard.budgets;
        let pool = guard.pool.clone();
        let built = SearchIndex::build(graph);
        let arc = self.persist_and_maybe_reopen_backed(built, true, budgets, pool.as_ref());
        guard.current = Some(Arc::clone(&arc));
        arc
    }

    fn persist_and_maybe_reopen_backed(
        &self,
        mut index: SearchIndex,
        write_full_base: bool,
        budgets: WorkspaceCacheBudgets,
        pool: Option<&Arc<ket_core::WorkspaceCachePool>>,
    ) -> Arc<SearchIndex> {
        let Some(ref dir) = self.persist_dir else {
            return Arc::new(index);
        };
        if fs::create_dir_all(dir).is_err() {
            return Arc::new(index);
        }
        let index_path = dir.join(INDEX_FILE_NAME);
        let delta_path = dir.join(DELTA_FILE_NAME);
        if write_full_base {
            let t_save = std::time::Instant::now();
            if index.base.save_to_file(&index_path).is_ok() {
                ket_core::startup_profile_span("search.save_v3", t_save, "");
                if index.overlay.is_empty() {
                    let _ = fs::remove_file(&delta_path);
                } else {
                    let _ = index
                        .overlay
                        .save_to_file(&index.base.base_merkle_root, &delta_path);
                }
                let t_reopen = std::time::Instant::now();
                if let Some(reopened) = BaseSegment::load_from_file(&index_path) {
                    if reopened.is_file_backed()
                        && reopened.base_merkle_root == index.base.base_merkle_root
                    {
                        if let BaseSegmentStorage::FileBacked(ref b) = reopened.storage {
                            if let Some(p) = pool {
                                b.attach_cache_pool(p);
                            } else {
                                b.apply_cache_budgets(&budgets);
                            }
                        }
                        index.base = Arc::new(reopened);
                    }
                }
                ket_core::startup_profile_span("search.reopen_v3", t_reopen, "");
            }
        } else if !index.overlay.is_empty() {
            let _ = index
                .overlay
                .save_to_file(&index.base.base_merkle_root, &delta_path);
        }
        Arc::new(index)
    }
}


pub(crate) enum SearchExecError {
    Query(String),
    IndexCorrupt(String),
}

struct PolicyMasks<'a> {
    policy: &'a CapabilityPolicy,
    all_modules_allowed: bool,
    allowed_scopes: Vec<bool>,
    module_cache: HashMap<u32, bool>,
}

impl<'a> PolicyMasks<'a> {
    fn new(base: &BaseSegment, policy: &'a CapabilityPolicy) -> Self {
        let all_modules_allowed = policy.allowed_read_modules.iter().any(|p| p == "*");
        let allowed_scopes = (0..base.scopes.len())
            .map(|i| policy.allows_secret_scope(base.scope_str(i)))
            .collect();
        Self {
            policy,
            all_modules_allowed,
            allowed_scopes,
            module_cache: HashMap::new(),
        }
    }

    #[inline]
    fn allows_module(&mut self, module_idx: u32, doc_module_raw: &str) -> bool {
        if self.all_modules_allowed {
            return true;
        }
        if let Some(&allowed) = self.module_cache.get(&module_idx) {
            return allowed;
        }
        let allowed = self.policy.allows_read_module(doc_module_raw);
        self.module_cache.insert(module_idx, allowed);
        allowed
    }

    #[inline]
    fn base_doc_denied(&mut self, doc: &BaseDocMeta, doc_module_raw: &str) -> bool {
        if (doc.flags & FLAG_OPAQUE_SCOPE) != 0 {
            return doc.scope_idx == NONE_IDX || !self.allowed_scopes[doc.scope_idx as usize];
        }
        if (doc.flags & FLAG_BODY_ONLY) != 0 {
            return !self.allows_module(doc.module_idx, doc_module_raw);
        }
        if (doc.flags & FLAG_SECRET) != 0 {
            if (doc.flags & FLAG_HAS_SECRET_META_SCOPE) != 0 {
                return doc.scope_idx == NONE_IDX || !self.allowed_scopes[doc.scope_idx as usize];
            }
            return false;
        }
        !self.allows_module(doc.module_idx, doc_module_raw)
    }
}

fn overlay_doc_denied(doc: &OverlayDoc, policy: Option<&CapabilityPolicy>) -> bool {
    if (doc.flags & FLAG_OPAQUE_SCOPE) != 0 {
        return match (policy, doc.scope_id.as_deref()) {
            (Some(p), Some(sc)) => !p.allows_secret_scope(sc),
            _ => true,
        };
    }
    let Some(p) = policy else {
        return false;
    };
    if (doc.flags & FLAG_BODY_ONLY) != 0 {
        return !p.allows_read_module(&doc.module);
    }
    if (doc.flags & FLAG_SECRET) != 0 {
        if (doc.flags & FLAG_HAS_SECRET_META_SCOPE) != 0 {
            return doc
                .scope_id
                .as_deref()
                .is_some_and(|sc| !p.allows_secret_scope(sc));
        }
        return false;
    }
    !p.allows_read_module(&doc.module)
}

/// Compute `filtered_by_acl` identically to exhaustive `execute_search` when no `callersOf` /
/// `calleesOf` graph traversal is active.
fn compute_filtered_by_acl(
    index: &SearchIndex,
    legacy_modules: Option<&ModulesView<'_>>,
    policy: Option<&CapabilityPolicy>,
    policy_masks: Option<&PolicyMasks<'_>>,
) -> Result<bool, String> {
    let (Some(pol), Some(masks)) = (policy, policy_masks) else {
        return Ok(false);
    };

    if index
        .overlay
        .docs
        .iter()
        .any(|d| overlay_doc_denied(d, Some(pol)))
    {
        return Ok(true);
    }

    let has_tombstones = !index.overlay.tombstoned_ids.is_empty();
    let base = &index.base;

    for &s_idx in &base.opaque_scope_indices {
        if !masks.allowed_scopes[s_idx as usize] {
            if !has_tombstones {
                return Ok(true);
            }
            if base.any_live_doc_matching(&index.overlay, |_, d| {
                d.scope_idx == s_idx && (d.flags & FLAG_OPAQUE_SCOPE) != 0
            })? {
                return Ok(true);
            }
        }
    }

    for &s_idx in &base.secret_scope_indices {
        if !masks.allowed_scopes[s_idx as usize] {
            if !has_tombstones {
                return Ok(true);
            }
            if base.any_live_doc_matching(&index.overlay, |_, d| {
                d.scope_idx == s_idx && (d.flags & FLAG_HAS_SECRET_META_SCOPE) != 0
            })? {
                return Ok(true);
            }
        }
    }

    if masks.all_modules_allowed {
        return Ok(false);
    }

    let mut cursor = DocMetaCursor::new(base);
    if let BaseSegmentStorage::FileBacked(ref backed) = base.storage {
        if let Some(found) = backed.any_denied_live_module_doc_partitioned(
            has_tombstones,
            pol,
            |did| {
                if index.overlay.is_tombstoned(did) {
                    return Ok(false);
                }
                let (meta, _) = cursor.get(did)?;
                Ok((meta.flags & (FLAG_OPAQUE_SCOPE | FLAG_SECRET)) == 0)
            },
        )? {
            return Ok(found);
        }
    }

    let Some(mods) = legacy_modules else {
        return Ok(false);
    };
    for (m_idx, m) in mods.buckets().iter().enumerate() {
        if m.has_module_acl_nodes && !pol.allows_read_module(mods.module_raw(m_idx)) {
            if !has_tombstones {
                return Ok(true);
            }
            for &did in mods.module_docs(m_idx) {
                if !index.overlay.is_tombstoned(did) {
                    let (meta, _) = cursor.get(did)?;
                    if (meta.flags & (FLAG_OPAQUE_SCOPE | FLAG_SECRET)) == 0 {
                        return Ok(true);
                    }
                }
            }
        }
    }

    Ok(false)
}

enum BucketIndexMatcher {
    Range { start: u32, end_incl: u32 },
    SmallSorted,
    Set(HashSet<u32>),
}

enum BucketFilter {
    All,
    /// Only documents whose `file_idx != NONE_IDX` pass (e.g., `file: "/"`).
    AnyPresent,
    Empty,
    Single {
        idx: u32,
        doc_count: usize,
    },
    Many {
        indices: Vec<u32>,
        matcher: BucketIndexMatcher,
        doc_count: usize,
    },
}

impl BucketFilter {
    fn from_sorted_indices(indices: Vec<u32>, doc_count: usize) -> Self {
        match indices.len() {
            0 => Self::Empty,
            1 => Self::Single {
                idx: indices[0],
                doc_count,
            },
            len => {
                let first = indices[0];
                let last = indices[len - 1];
                let matcher = if u64::from(last) - u64::from(first) + 1 == len as u64 {
                    BucketIndexMatcher::Range {
                        start: first,
                        end_incl: last,
                    }
                } else if len <= 16 {
                    BucketIndexMatcher::SmallSorted
                } else {
                    BucketIndexMatcher::Set(indices.iter().copied().collect())
                };
                Self::Many {
                    indices,
                    matcher,
                    doc_count,
                }
            }
        }
    }

    fn from_partitioned(plan: &PartitionedFilterPlan) -> Self {
        match plan {
            PartitionedFilterPlan::All => Self::All,
            PartitionedFilterPlan::AnyPresent => Self::AnyPresent,
            PartitionedFilterPlan::Empty => Self::Empty,
            PartitionedFilterPlan::SingleFile { idx, doc_count, .. }
            | PartitionedFilterPlan::SingleModule { idx, doc_count, .. } => Self::Single {
                idx: *idx,
                doc_count: *doc_count as usize,
            },
            PartitionedFilterPlan::Many { indices, doc_count } => {
                Self::from_sorted_indices(indices.clone(), *doc_count)
            }
        }
    }

    #[inline]
    fn matches_module(&self, module_idx: u32) -> bool {
        match self {
            Self::All | Self::AnyPresent => true,
            Self::Empty => false,
            Self::Single { idx, .. } => module_idx == *idx,
            Self::Many {
                indices, matcher, ..
            } => match matcher {
                BucketIndexMatcher::Range { start, end_incl } => {
                    module_idx >= *start && module_idx <= *end_incl
                }
                BucketIndexMatcher::SmallSorted => indices.binary_search(&module_idx).is_ok(),
                BucketIndexMatcher::Set(set) => set.contains(&module_idx),
            },
        }
    }

    #[inline]
    fn matches_file(&self, file_idx: u32) -> bool {
        match self {
            Self::All => true,
            Self::AnyPresent => file_idx != NONE_IDX,
            Self::Empty => false,
            Self::Single { idx, .. } => file_idx != NONE_IDX && file_idx == *idx,
            Self::Many {
                indices, matcher, ..
            } => {
                file_idx != NONE_IDX
                    && match matcher {
                        BucketIndexMatcher::Range { start, end_incl } => {
                            file_idx >= *start && file_idx <= *end_incl
                        }
                        BucketIndexMatcher::SmallSorted => indices.binary_search(&file_idx).is_ok(),
                        BucketIndexMatcher::Set(set) => set.contains(&file_idx),
                    }
            }
        }
    }
}

fn plan_module_filter(modules: Option<&ModulesView<'_>>, pattern: Option<&str>) -> BucketFilter {
    let Some(pat_raw_in) = pattern else {
        return BucketFilter::All;
    };
    let pat_raw = pat_raw_in.trim();
    if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
        return BucketFilter::All;
    }
    let Some(mods) = modules else {
        return BucketFilter::All;
    };
    let pat_slash = pat_raw.replace("::", "/").replace("__", "/");
    let mut indices: Vec<u32> = Vec::new();
    let mut doc_count = 0usize;
    let buckets = mods.buckets();

    if pat_raw.contains('*') || pat_raw.contains('?') {
        for (m_idx, bucket) in buckets.iter().enumerate() {
            if matches_module_filter(pat_raw, mods.module_raw(m_idx)) {
                indices.push(m_idx as u32);
                doc_count += bucket.doc_ids_len as usize;
            }
        }
    } else {
        let trimmed = pat_slash.trim_end_matches('/');
        if trimmed.is_empty() {
            return BucketFilter::All;
        }
        let mut idx = buckets.partition_point(|m| mods.arena_str(m.slash_off, m.slash_len) < trimmed);
        while idx < buckets.len() && mods.module_slash(idx) == trimmed {
            indices.push(idx as u32);
            doc_count += buckets[idx].doc_ids_len as usize;
            idx += 1;
        }
        let prefix = format!("{trimmed}/");
        let mut p_idx =
            buckets.partition_point(|m| mods.arena_str(m.slash_off, m.slash_len) < prefix.as_str());
        while p_idx < buckets.len() && mods.module_slash(p_idx).starts_with(&prefix) {
            indices.push(p_idx as u32);
            doc_count += buckets[p_idx].doc_ids_len as usize;
            p_idx += 1;
        }
    }

    BucketFilter::from_sorted_indices(indices, doc_count)
}

fn plan_file_filter(files: Option<&FilesView<'_>>, pattern: Option<&str>) -> BucketFilter {
    let Some(pat_in) = pattern else {
        return BucketFilter::All;
    };
    let pat_raw = normalize_rel_path(pat_in);
    if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
        return BucketFilter::All;
    }
    let Some(fview) = files else {
        return BucketFilter::All;
    };
    let buckets = fview.buckets();

    let mut indices: Vec<u32> = Vec::new();
    let mut doc_count = 0usize;

    if pat_raw.contains('*') || pat_raw.contains('?') {
        let can_narrow = pat_raw.contains('/')
            && !pat_raw.starts_with('/')
            && !pat_raw.contains("//")
            && !buckets
                .iter()
                .enumerate()
                .any(|(i, _)| {
                    let p = fview.file_path(i);
                    p.starts_with('/') || p.contains("//")
                });
        let stop_prefix: Option<&str> = if can_narrow {
            let first_wild = pat_raw.find(['*', '?']).unwrap_or(0);
            let lit = pat_raw[..first_wild].trim_end_matches('/');
            (!lit.is_empty()).then_some(lit)
        } else {
            None
        };
        let scan_start = stop_prefix.map_or(0, |lit| {
            buckets.partition_point(|f| fview.arena_str(f.path_off, f.path_len) < lit)
        });
        for (f_idx, bucket) in buckets.iter().enumerate().skip(scan_start) {
            let p = fview.file_path(f_idx);
            if let Some(pref) = stop_prefix {
                if !p.starts_with(pref) {
                    break;
                }
            }
            if matches_file_filter(&pat_raw, Some(p)) {
                indices.push(f_idx as u32);
                doc_count += bucket.doc_ids_len as usize;
            }
        }
    } else {
        let trimmed = pat_raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return BucketFilter::AnyPresent;
        }
        if !pat_raw.ends_with('/') {
            if let Ok(exact_idx) = buckets
                .binary_search_by(|f| fview.arena_str(f.path_off, f.path_len).cmp(trimmed))
            {
                indices.push(exact_idx as u32);
                doc_count += buckets[exact_idx].doc_ids_len as usize;
            }
        }
        let prefix = format!("{trimmed}/");
        let mut p_idx =
            buckets.partition_point(|f| fview.arena_str(f.path_off, f.path_len) < prefix.as_str());
        while p_idx < buckets.len() && fview.file_path(p_idx).starts_with(&prefix) {
            indices.push(p_idx as u32);
            doc_count += buckets[p_idx].doc_ids_len as usize;
            p_idx += 1;
        }
    }

    BucketFilter::from_sorted_indices(indices, doc_count)
}

/// Candidate base document stream produced by the query planner (strictly ascending `doc_id`s).
enum BaseCandidateSet<'a> {
    Empty,
    All,
    BitsetRef(&'a [u64]),
    BitsetBacked(BackedTrigramPosting),
    BitsetOwned(Vec<u64>),
    SortedVec(Vec<u32>),
}

/// Intersect a sorted `Vec<u32>` against a delta-varint posting list in-place.
fn intersect_vec_with_varint(a: &mut Vec<u32>, bytes: &[u8], count: u32) {
    if a.is_empty() || count == 0 {
        a.clear();
        return;
    }
    let mut write = 0usize;
    let mut ia = 0usize;
    let mut pos = 0usize;
    let Some(mut doc) = read_varint_u32(bytes, &mut pos) else {
        a.clear();
        return;
    };
    let mut remaining = count;
    while ia < a.len() {
        let va = a[ia];
        match va.cmp(&doc) {
            std::cmp::Ordering::Less => ia += 1,
            std::cmp::Ordering::Greater => {
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
                let Some(delta) = read_varint_u32(bytes, &mut pos) else {
                    break;
                };
                doc = doc.saturating_add(delta);
            }
            std::cmp::Ordering::Equal => {
                a[write] = va;
                write += 1;
                ia += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
                let Some(delta) = read_varint_u32(bytes, &mut pos) else {
                    break;
                };
                doc = doc.saturating_add(delta);
            }
        }
    }
    a.truncate(write);
}


/// Parameters for indexed search execution (already validated and snapshot-resolved).
pub(crate) struct IndexedSearchParams<'a> {
    pub(crate) graph: &'a SemanticGraph,
    pub(crate) frontier: &'a str,
    pub(crate) live_frontier: &'a str,
    pub(crate) merkle_root: &'a str,
    pub(crate) pinned_snapshot: bool,
    pub(crate) offset: usize,
    pub(crate) limit: usize,
    pub(crate) query_hash: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) use_regex: bool,
    pub(crate) case_sensitive: bool,
    pub(crate) matcher: Option<&'a QueryMatcher>,
    pub(crate) module_filter: Option<&'a str>,
    pub(crate) file_filter: Option<&'a str>,
    pub(crate) kind_filter: Option<&'a str>,
    pub(crate) policy: Option<&'a CapabilityPolicy>,
}

/// Execute a non-graph `ket_search` query using `cache`, automatically recovering from
/// corrupted or truncated file-backed search segments by rebuilding once from `params.graph`.
pub(crate) fn execute_indexed_search_with_cache<'a, F>(
    cache: &SearchIndexCache,
    graph: &'a SemanticGraph,
    params: &IndexedSearchParams<'_>,
    find_snapshot_by_merkle: F,
) -> Result<Value, String>
where
    F: Fn(&str) -> Option<&'a SemanticGraph>,
{
    let idx = cache.get_or_update(graph, find_snapshot_by_merkle);
    match execute_indexed_search(&idx, params) {
        Ok(val) => Ok(val),
        Err(SearchExecError::Query(err)) => Err(err),
        Err(SearchExecError::IndexCorrupt(_)) => {
            let rebuilt = cache.rebuild_fresh(graph);
            match execute_indexed_search(&rebuilt, params) {
                Ok(val) => Ok(val),
                Err(SearchExecError::Query(e) | SearchExecError::IndexCorrupt(e)) => Err(e),
            }
        }
    }
}

/// Execute a non-graph `ket_search` query using `index`, preserving 100% parity with exhaustive
/// `execute_search`.
pub(crate) fn execute_indexed_search(
    index: &SearchIndex,
    params: &IndexedSearchParams<'_>,
) -> Result<Value, SearchExecError> {
    let base = &index.base;
    let overlay = &index.overlay;
    let graph = params.graph;
    let policy = params.policy;

    let mut policy_masks = policy.map(|p| PolicyMasks::new(base, p));
    let need_module_filter = params
        .module_filter
        .is_some_and(|p| !matches!(p.trim(), "" | "*" | "**"));
    let need_acl_modules = policy_masks
        .as_ref()
        .is_some_and(|m| !m.all_modules_allowed);
    let is_partitioned = base.is_partitioned();

    let legacy_modules = if !is_partitioned && (need_module_filter || need_acl_modules) {
        Some(base.load_modules().map_err(SearchExecError::IndexCorrupt)?)
    } else {
        None
    };

    let need_file_filter = params.file_filter.is_some_and(|p| {
        let norm = normalize_rel_path(p);
        !matches!(norm.as_str(), "" | "*" | "**") && !norm.trim_end_matches('/').is_empty()
    });
    let legacy_files = if !is_partitioned && need_file_filter {
        Some(base.load_files().map_err(SearchExecError::IndexCorrupt)?)
    } else {
        None
    };

    let filtered_by_acl = compute_filtered_by_acl(
        index,
        legacy_modules.as_ref(),
        policy,
        policy_masks.as_ref(),
    )
    .map_err(SearchExecError::IndexCorrupt)?;

    let (mod_filter, mod_partitioned_plan) = if is_partitioned {
        let BaseSegmentStorage::FileBacked(ref backed) = base.storage else {
            unreachable!();
        };
        let plan = backed
            .plan_module_filter_partitioned(params.module_filter)
            .map_err(SearchExecError::IndexCorrupt)?
            .unwrap();
        let filter = BucketFilter::from_partitioned(&plan);
        (filter, Some(plan))
    } else {
        (
            plan_module_filter(legacy_modules.as_ref(), params.module_filter),
            None,
        )
    };

    let (file_filter, file_partitioned_plan) = if is_partitioned {
        let BaseSegmentStorage::FileBacked(ref backed) = base.storage else {
            unreachable!();
        };
        let plan = backed
            .plan_file_filter_partitioned(params.file_filter)
            .map_err(SearchExecError::IndexCorrupt)?
            .unwrap();
        let filter = BucketFilter::from_partitioned(&plan);
        (filter, Some(plan))
    } else {
        let filter = if let Some(pat) = params.file_filter {
            let norm = normalize_rel_path(pat);
            if !matches!(norm.as_str(), "" | "*" | "**") && norm.trim_end_matches('/').is_empty() {
                BucketFilter::AnyPresent
            } else {
                plan_file_filter(legacy_files.as_ref(), params.file_filter)
            }
        } else {
            BucketFilter::All
        };
        (filter, None)
    };
    let kind_mask = params.kind_filter.map(compile_kind_filter_mask);

    if params.matcher.is_some() {
        check_render_errors(
            index,
            graph,
            policy,
            policy_masks.as_mut(),
            &mod_filter,
            &file_filter,
            kind_mask,
            params.module_filter,
            params.file_filter,
            params.kind_filter,
        )?;
    }

    let (required_trigrams, exact_3byte_ci) = match (params.query, params.use_regex) {
        (Some(q), false) if q.len() >= 3 => {
            let mut tgs = Vec::new();
            push_trigrams(q.as_bytes(), &mut tgs);
            tgs.sort_unstable();
            tgs.dedup();
            let is_exact = !params.case_sensitive && q.len() == 3 && tgs.len() == 1;
            (Some(tgs), is_exact)
        }
        (Some(q), true) => {
            let tgs = extract_regex_required_trigrams(q, params.case_sensitive);
            if tgs.is_empty() {
                (None, false)
            } else {
                (Some(tgs), false)
            }
        }
        _ => (None, false),
    };

    if exact_3byte_ci
        && params.module_filter.is_none()
        && params.file_filter.is_none()
        && params.kind_filter.is_none()
        && policy.is_none()
        && base.opaque_doc_count == 0
        && overlay.is_empty()
    {
        let tg = required_trigrams.as_ref().unwrap()[0];
        let (total_matching, page_doc_ids) = match base
            .lookup_trigram(tg)
            .map_err(SearchExecError::IndexCorrupt)?
        {
            None => (0usize, Vec::new()),
            Some(posting) => {
                let total = posting.entry().count as usize;
                let page = collect_page_from_entry(&posting, params.offset, params.limit);
                (total, page)
            }
        };
        let results = format_base_page_matches(
            base,
            graph,
            &page_doc_ids,
            params.matcher,
            policy,
        )?;
        return Ok(build_search_response(
            params,
            filtered_by_acl,
            total_matching,
            &results,
        ));
    }

    let cacheable = !params.use_regex
        && params.query.is_some_and(|q| q.len() < 3)
        && params.module_filter.is_none()
        && params.file_filter.is_none()
        && params.kind_filter.is_none()
        && !need_acl_modules
        && base.opaque_doc_count == 0
        && base.secret_scope_indices.is_empty();
    let cached = if cacheable {
        index.short_posting.read().ok().and_then(|slot| {
            slot.as_ref()
                .filter(|p| {
                    Some(p.literal.as_str()) == params.query
                        && p.case_sensitive == params.case_sensitive
                })
                .map(|p| p.docs.clone())
        })
    } else {
        None
    };
    let mut collect_short = cacheable && cached.is_none();
    let mut short_hits = Vec::new();
    let (base_candidates, all_trigrams_applied) = if let Some(docs) = cached {
        (BaseCandidateSet::SortedVec(docs), false)
    } else {
        plan_base_candidates(
            base,
            legacy_modules.as_ref(),
            legacy_files.as_ref(),
            mod_partitioned_plan.as_ref(),
            file_partitioned_plan.as_ref(),
            &mod_filter,
            &file_filter,
            kind_mask,
            required_trigrams.as_deref(),
        )
        .map_err(SearchExecError::IndexCorrupt)?
    };

    let overlay_candidates: Vec<&OverlayDoc> = if overlay.docs.is_empty() {
        Vec::new()
    } else {
        overlay
            .docs
            .iter()
            .filter(|doc| {
                if overlay_doc_denied(doc, policy) {
                    return false;
                }
                if let Some(m) = params.module_filter {
                    if !matches_module_filter(m, &doc.module) {
                        return false;
                    }
                }
                if let Some(f) = params.file_filter {
                    if !matches_file_filter(f, doc.file_path.as_deref()) {
                        return false;
                    }
                }
                if let Some(mask) = kind_mask {
                    if (doc.kind_bits & mask) == 0 {
                        return false;
                    }
                }
                if let Some(ref tgs) = required_trigrams {
                    if !tgs.iter().all(|&tg| doc.contains_trigram(tg)) {
                        return false;
                    }
                }
                true
            })
            .collect()
    };

    let need_verify = params.matcher.is_some() && !(exact_3byte_ci && all_trigrams_applied);
    let estimated_base_verify = if need_verify {
        match &base_candidates {
            BaseCandidateSet::Empty => 0,
            BaseCandidateSet::SortedVec(v) => v.len(),
            BaseCandidateSet::All => base.doc_count(),
            BaseCandidateSet::BitsetRef(_)
            | BaseCandidateSet::BitsetBacked(_)
            | BaseCandidateSet::BitsetOwned(_) => LAZY_DOC_NODES_THRESHOLD + 1,
        }
    } else {
        0
    };
    let doc_nodes_slice =
        base.doc_nodes_if_in_memory(graph, estimated_base_verify > LAZY_DOC_NODES_THRESHOLD);

    let mut total_matching = 0usize;
    let mut page_matches: Vec<PageMatch> = Vec::with_capacity(params.limit.min(64));
    let mut ov_idx = 0usize;
    let mut doc_cursor = DocMetaCursor::new(base);

    let process_overlay = |ov_slot: usize,
                           ov: &OverlayDoc,
                           total_matching: &mut usize,
                           page_matches: &mut Vec<PageMatch>|
     -> Result<(), SearchExecError> {
        let Some(meta) = graph
            .try_get_node_meta(&ov.node_id)
            .map_err(SearchExecError::Query)?
        else {
            return Ok(());
        };
        if need_verify {
            let matcher = params.matcher.unwrap();
            let rmb = (ov.flags & FLAG_RENDER_MATCHES_BODY) != 0;
            if !meta_matches_query_fast(&meta, graph, matcher, rmb)
                .map_err(SearchExecError::Query)?
            {
                return Ok(());
            }
        }
        let match_idx = *total_matching;
        *total_matching += 1;
        if match_idx >= params.offset && page_matches.len() < params.limit {
            page_matches.push(PageMatch::Overlay(ov_slot));
        }
        Ok(())
    };

    let mut process_base_doc = |doc_id: u32,
                                ov_idx: &mut usize,
                                total_matching: &mut usize,
                                page_matches: &mut Vec<PageMatch>|
     -> Result<(), SearchExecError> {
        while *ov_idx < overlay_candidates.len()
            && overlay_candidates[*ov_idx].insert_before_doc_id <= doc_id
        {
            let slot = *ov_idx;
            let ov = overlay_candidates[slot];
            *ov_idx += 1;
            process_overlay(slot, ov, total_matching, page_matches)?;
        }

        if overlay.is_tombstoned(doc_id) {
            return Ok(());
        }
        let (meta, doc_node_id, doc_module_raw) = doc_cursor
            .get_with_module(doc_id)
            .map_err(SearchExecError::IndexCorrupt)?;
        if let Some(ref mut masks) = policy_masks {
            if masks.base_doc_denied(&meta, doc_module_raw) {
                return Ok(());
            }
        } else if (meta.flags & FLAG_OPAQUE_SCOPE) != 0 {
            return Ok(());
        }
        if let Some(mask) = kind_mask {
            if (meta.kind_bits & mask) == 0 {
                return Ok(());
            }
        }
        if !mod_filter.matches_module(meta.module_idx) {
            return Ok(());
        }
        if !file_filter.matches_file(meta.file_idx) {
            return Ok(());
        }

        if need_verify {
            let matcher = params.matcher.unwrap();
            let rmb = (meta.flags & FLAG_RENDER_MATCHES_BODY) != 0;
            if let Some(n) = doc_nodes_slice.and_then(|s| s[doc_id as usize].as_ref()) {
                if !node_matches_query_fast(n, graph, matcher, rmb)
                    .map_err(SearchExecError::Query)?
                {
                    return Ok(());
                }
            } else {
                let Some(node_meta) = graph
                    .try_get_node_meta(doc_node_id)
                    .map_err(SearchExecError::Query)?
                else {
                    return Ok(());
                };
                if !meta_matches_query_fast(&node_meta, graph, matcher, rmb)
                    .map_err(SearchExecError::Query)?
                {
                    return Ok(());
                }
            }
        }
        if collect_short {
            if short_hits.len() == MAX_SHORT_HITS {
                collect_short = false;
            } else {
                short_hits.push(doc_id);
            }
        }
        let match_idx = *total_matching;
        *total_matching += 1;
        if match_idx >= params.offset && page_matches.len() < params.limit {
            page_matches.push(PageMatch::BaseDoc(doc_id));
        }
        Ok(())
    };

    match &base_candidates {
        BaseCandidateSet::Empty => {}
        BaseCandidateSet::All => {
            for doc_id in 0..base.doc_count() as u32 {
                process_base_doc(doc_id, &mut ov_idx, &mut total_matching, &mut page_matches)?;
            }
        }
        BaseCandidateSet::SortedVec(vec) => {
            for &doc_id in vec {
                process_base_doc(doc_id, &mut ov_idx, &mut total_matching, &mut page_matches)?;
            }
        }
        BaseCandidateSet::BitsetRef(words) => {
            for (w_idx, &word_raw) in words.iter().enumerate() {
                let mut word = word_raw;
                let base_id = (w_idx as u32) << 6;
                while word != 0 {
                    let tz = word.trailing_zeros();
                    let doc_id = base_id + tz;
                    process_base_doc(doc_id, &mut ov_idx, &mut total_matching, &mut page_matches)?;
                    word &= word - 1;
                }
            }
        }
        BaseCandidateSet::BitsetBacked(posting) => {
            for (w_idx, &word_raw) in posting.bitset_words().iter().enumerate() {
                let mut word = word_raw;
                let base_id = (w_idx as u32) << 6;
                while word != 0 {
                    let tz = word.trailing_zeros();
                    let doc_id = base_id + tz;
                    process_base_doc(doc_id, &mut ov_idx, &mut total_matching, &mut page_matches)?;
                    word &= word - 1;
                }
            }
        }
        BaseCandidateSet::BitsetOwned(words) => {
            for (w_idx, &word_raw) in words.iter().enumerate() {
                let mut word = word_raw;
                let base_id = (w_idx as u32) << 6;
                while word != 0 {
                    let tz = word.trailing_zeros();
                    let doc_id = base_id + tz;
                    process_base_doc(doc_id, &mut ov_idx, &mut total_matching, &mut page_matches)?;
                    word &= word - 1;
                }
            }
        }
    }

    while ov_idx < overlay_candidates.len() {
        let slot = ov_idx;
        let ov = overlay_candidates[slot];
        ov_idx += 1;
        process_overlay(slot, ov, &mut total_matching, &mut page_matches)?;
    }

    let mut results = Vec::with_capacity(page_matches.len());
    for pm in page_matches {
        match pm {
            PageMatch::BaseDoc(doc_id) => {
                if let Some(n) = doc_nodes_slice.and_then(|s| s[doc_id as usize].as_ref()) {
                    let meta = SemanticNodeMeta::from_node(n);
                    results.push(
                        format_single_match_from_meta(
                            &meta,
                            Some(n.as_ref()),
                            graph,
                            params.matcher,
                            policy,
                        )
                        .map_err(SearchExecError::Query)?,
                    );
                } else {
                    let (_, nid) = doc_cursor
                        .get(doc_id)
                        .map_err(SearchExecError::IndexCorrupt)?;
                    let Some(meta) = graph
                        .try_get_node_meta(nid)
                        .map_err(SearchExecError::Query)?
                    else {
                        continue;
                    };
                    results.push(
                        format_single_match_from_meta(&meta, None, graph, params.matcher, policy)
                            .map_err(SearchExecError::Query)?,
                    );
                }
            }
            PageMatch::Overlay(slot) => {
                let Some(meta) = graph
                    .try_get_node_meta(&overlay_candidates[slot].node_id)
                    .map_err(SearchExecError::Query)?
                else {
                    continue;
                };
                results.push(
                    format_single_match_from_meta(&meta, None, graph, params.matcher, policy)
                        .map_err(SearchExecError::Query)?,
                );
            }
        }
    }

    if collect_short {
        if let Ok(mut slot) = index.short_posting.write() {
            *slot = Some(ShortPosting {
                literal: params.query.unwrap().to_owned(),
                case_sensitive: params.case_sensitive,
                docs: short_hits,
            });
        }
    }
    Ok(build_search_response(
        params,
        filtered_by_acl,
        total_matching,
        &results,
    ))
}

enum PageMatch {
    BaseDoc(u32),
    Overlay(usize),
}

#[allow(clippy::too_many_arguments)]
fn check_render_errors(
    index: &SearchIndex,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    mut policy_masks: Option<&mut PolicyMasks<'_>>,
    mod_filter: &BucketFilter,
    file_filter: &BucketFilter,
    kind_mask: Option<u32>,
    module_filter: Option<&str>,
    file_filter_raw: Option<&str>,
    kind_filter_raw: Option<&str>,
) -> Result<(), SearchExecError> {
    let base = &index.base;
    let overlay = &index.overlay;
    if base.render_error_docs.is_empty()
        && !overlay
            .docs
            .iter()
            .any(|d| (d.flags & FLAG_HAS_RENDER_ERROR) != 0)
    {
        return Ok(());
    }

    let mut cursor = DocMetaCursor::new(base);
    for &doc_id in &base.render_error_docs {
        if overlay.is_tombstoned(doc_id) {
            continue;
        }
        let (meta, doc_node_id, doc_module_raw) = cursor
            .get_with_module(doc_id)
            .map_err(SearchExecError::IndexCorrupt)?;
        if let Some(ref mut masks) = policy_masks {
            if masks.base_doc_denied(&meta, doc_module_raw) {
                continue;
            }
        } else if (meta.flags & FLAG_OPAQUE_SCOPE) != 0 {
            continue;
        }
        if let Some(mask) = kind_mask {
            if (meta.kind_bits & mask) == 0 {
                continue;
            }
        }
        if !mod_filter.matches_module(meta.module_idx) {
            continue;
        }
        if !file_filter.matches_file(meta.file_idx) {
            continue;
        }
        if let Some(node) = graph.get_node_arc(doc_node_id) {
            let _ = render_safe_node_code(&node, graph).map_err(SearchExecError::Query)?;
        }
    }

    for ov in &overlay.docs {
        if (ov.flags & FLAG_HAS_RENDER_ERROR) == 0 || overlay_doc_denied(ov, policy) {
            continue;
        }
        if let Some(m) = module_filter {
            if !matches_module_filter(m, &ov.module) {
                continue;
            }
        }
        if let Some(f) = file_filter_raw {
            if !matches_file_filter(f, ov.file_path.as_deref()) {
                continue;
            }
        }
        if let Some(node) = graph.get_node_arc(&ov.node_id) {
            if let Some(k) = kind_filter_raw {
                if !matches_kind_filter(k, &node) {
                    continue;
                }
            }
            let _ = render_safe_node_code(&node, graph).map_err(SearchExecError::Query)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn plan_base_candidates<'a>(
    base: &'a BaseSegment,
    legacy_modules: Option<&ModulesView<'_>>,
    legacy_files: Option<&FilesView<'_>>,
    mod_partitioned: Option<&PartitionedFilterPlan>,
    file_partitioned: Option<&PartitionedFilterPlan>,
    mod_filter: &BucketFilter,
    file_filter: &BucketFilter,
    kind_mask: Option<u32>,
    required_trigrams: Option<&[u32]>,
) -> Result<(BaseCandidateSet<'a>, bool), String> {
    if base.doc_count() == 0 || kind_mask == Some(0) {
        return Ok((BaseCandidateSet::Empty, true));
    }

    let mod_est = match mod_filter {
        BucketFilter::All | BucketFilter::AnyPresent => base.doc_count(),
        BucketFilter::Empty => return Ok((BaseCandidateSet::Empty, true)),
        BucketFilter::Single { doc_count, .. } | BucketFilter::Many { doc_count, .. } => {
            if *doc_count == 0 {
                return Ok((BaseCandidateSet::Empty, true));
            }
            *doc_count
        }
    };
    let file_est = match file_filter {
        BucketFilter::All | BucketFilter::AnyPresent => base.doc_count(),
        BucketFilter::Empty => return Ok((BaseCandidateSet::Empty, true)),
        BucketFilter::Single { doc_count, .. } | BucketFilter::Many { doc_count, .. } => {
            if *doc_count == 0 {
                return Ok((BaseCandidateSet::Empty, true));
            }
            *doc_count
        }
    };

    let mut tg_entries: Vec<TrigramPosting<'a>> = Vec::new();
    if let Some(tgs) = required_trigrams {
        for &tg in tgs {
            let Some(posting) = base.lookup_trigram(tg)? else {
                return Ok((BaseCandidateSet::Empty, true));
            };
            tg_entries.push(posting);
        }
        tg_entries.sort_unstable_by_key(|p| p.entry().count);
    }
    let tg_est = tg_entries
        .first()
        .map_or_else(|| base.doc_count(), |p| p.entry().count as usize);

    let min_bucket = mod_est.min(file_est);
    if min_bucket < base.doc_count() && min_bucket <= tg_est {
        let mut docs = if file_est <= mod_est {
            if let (BaseSegmentStorage::FileBacked(backed), Some(plan)) =
                (&base.storage, file_partitioned)
            {
                backed.materialize_file_docs_partitioned(plan)?
            } else {
                materialize_file_docs(legacy_files.unwrap(), file_filter)
            }
        } else if let (BaseSegmentStorage::FileBacked(backed), Some(plan)) =
            (&base.storage, mod_partitioned)
        {
            backed.materialize_module_docs_partitioned(plan)?
        } else {
            materialize_module_docs(legacy_modules.unwrap(), mod_filter)
        };
        let mut all_applied = true;
        for posting in tg_entries {
            if docs.is_empty() {
                return Ok((BaseCandidateSet::Empty, true));
            }
            let entry = posting.entry();
            if entry.is_bitset != 0 {
                let words = posting.bitset_words();
                docs.retain(|&d| BaseSegment::bitset_contains(words, d));
            } else if (entry.count as usize) < docs.len() * 4 {
                intersect_vec_with_varint(&mut docs, posting.varint_bytes(), entry.count);
            } else {
                all_applied = false;
            }
        }
        return Ok(if docs.is_empty() {
            (BaseCandidateSet::Empty, true)
        } else {
            (BaseCandidateSet::SortedVec(docs), all_applied)
        });
    }

    if tg_entries.is_empty() {
        return Ok((BaseCandidateSet::All, true));
    }

    if tg_entries.len() == 1 {
        let posting = tg_entries.pop().unwrap();
        let entry = posting.entry();
        return Ok(if entry.is_bitset != 0 {
            match posting {
                TrigramPosting::InMemory { mem, entry } => {
                    (BaseCandidateSet::BitsetRef(mem.posting_bitset(&entry)), true)
                }
                TrigramPosting::Backed(b) => (BaseCandidateSet::BitsetBacked(b), true),
            }
        } else {
            (BaseCandidateSet::SortedVec(posting.decode_to_vec()), true)
        });
    }

    let first = &tg_entries[0];
    if first.entry().is_bitset != 0 {
        let mut acc = first.bitset_words().to_vec();
        for posting in &tg_entries[1..] {
            let other = posting.bitset_words();
            let mut any_set = false;
            for (dst, &src) in acc.iter_mut().zip(other.iter()) {
                *dst &= src;
                any_set |= *dst != 0;
            }
            if !any_set {
                return Ok((BaseCandidateSet::Empty, true));
            }
        }
        return Ok((BaseCandidateSet::BitsetOwned(acc), true));
    }

    let mut docs = first.decode_to_vec();
    let mut all_applied = true;
    for posting in &tg_entries[1..] {
        if docs.is_empty() {
            return Ok((BaseCandidateSet::Empty, true));
        }
        let entry = posting.entry();
        if entry.is_bitset != 0 {
            let words = posting.bitset_words();
            docs.retain(|&d| BaseSegment::bitset_contains(words, d));
        } else {
            if docs.len() <= 32 && (entry.count as usize) > 4096 {
                all_applied = false;
                continue;
            }
            intersect_vec_with_varint(&mut docs, posting.varint_bytes(), entry.count);
        }
    }
    Ok(if docs.is_empty() {
        (BaseCandidateSet::Empty, true)
    } else {
        (BaseCandidateSet::SortedVec(docs), all_applied)
    })
}

fn materialize_file_docs(files: &FilesView<'_>, filter: &BucketFilter) -> Vec<u32> {
    match filter {
        BucketFilter::Single { idx, .. } => files.file_docs(*idx as usize).to_vec(),
        BucketFilter::Many {
            indices, doc_count, ..
        } => {
            let mut out = Vec::with_capacity(*doc_count);
            for &idx in indices {
                out.extend_from_slice(files.file_docs(idx as usize));
            }
            out.sort_unstable();
            out
        }
        _ => Vec::new(),
    }
}

fn materialize_module_docs(modules: &ModulesView<'_>, filter: &BucketFilter) -> Vec<u32> {
    match filter {
        BucketFilter::Single { idx, .. } => modules.module_docs(*idx as usize).to_vec(),
        BucketFilter::Many {
            indices, doc_count, ..
        } => {
            let mut out = Vec::with_capacity(*doc_count);
            for &idx in indices {
                out.extend_from_slice(modules.module_docs(idx as usize));
            }
            out.sort_unstable();
            out
        }
        _ => Vec::new(),
    }
}

fn collect_page_from_entry(
    posting: &TrigramPosting<'_>,
    offset: usize,
    limit: usize,
) -> Vec<u32> {
    let entry = posting.entry();
    if limit == 0 || offset >= entry.count as usize {
        return Vec::new();
    }
    let mut page = Vec::with_capacity(limit.min(entry.count as usize - offset));
    let mut seen = 0usize;
    if entry.is_bitset != 0 {
        let words = posting.bitset_words();
        for (w_idx, &word_raw) in words.iter().enumerate() {
            if word_raw == 0 {
                continue;
            }
            let ones = word_raw.count_ones() as usize;
            if seen + ones <= offset {
                seen += ones;
                continue;
            }
            let mut word = word_raw;
            let base_id = (w_idx as u32) << 6;
            while word != 0 {
                let tz = word.trailing_zeros();
                if seen >= offset {
                    page.push(base_id + tz);
                    if page.len() >= limit {
                        return page;
                    }
                }
                seen += 1;
                word &= word - 1;
            }
        }
    } else {
        let bytes = posting.varint_bytes();
        let mut pos = 0usize;
        if let Some(first) = read_varint_u32(bytes, &mut pos) {
            let mut doc = first;
            for i in 0..entry.count as usize {
                if i > 0 {
                    let Some(delta) = read_varint_u32(bytes, &mut pos) else {
                        break;
                    };
                    doc = doc.saturating_add(delta);
                }
                if i >= offset {
                    page.push(doc);
                    if page.len() >= limit {
                        break;
                    }
                }
            }
        }
    }
    page
}

fn format_base_page_matches(
    base: &BaseSegment,
    graph: &SemanticGraph,
    page_doc_ids: &[u32],
    matcher: Option<&QueryMatcher>,
    policy: Option<&CapabilityPolicy>,
) -> Result<Vec<Value>, SearchExecError> {
    let mut cursor = DocMetaCursor::new(base);
    let mut results = Vec::with_capacity(page_doc_ids.len());
    for &doc_id in page_doc_ids {
        let (_, nid) = cursor
            .get(doc_id)
            .map_err(SearchExecError::IndexCorrupt)?;
        let Some(meta) = graph
            .try_get_node_meta(nid)
            .map_err(SearchExecError::Query)?
        else {
            continue;
        };
        results.push(
            format_single_match_from_meta(&meta, None, graph, matcher, policy)
                .map_err(SearchExecError::Query)?,
        );
    }
    Ok(results)
}

fn format_single_match_from_meta(
    meta: &SemanticNodeMeta,
    preloaded_node: Option<&SemanticNode>,
    graph: &SemanticGraph,
    matcher: Option<&QueryMatcher>,
    policy: Option<&CapabilityPolicy>,
) -> Result<Value, String> {
    let access = classify_node_meta_read_access(meta, policy);
    let file = effective_file_path_meta(meta);
    let symbol = format!("{}::{}", meta.module, meta.name);
    let mut matched_in = Vec::new();
    let mut matched_lines = Vec::new();
    let mut context_lines = Vec::new();

    if let Some(re) = matcher {
        if re.is_match_fast(&meta.name) || re.is_match_fast(&symbol) {
            matched_in.push("symbol");
        }
        if re.is_match_fast(&meta.contract.signature) {
            matched_in.push("signature");
        }
        let rendered_cow: Cow<'_, str> =
            if let Some(stub_or_redacted) = render_safe_node_code_from_meta(meta, graph)? {
                Cow::Owned(stub_or_redacted)
            } else if let Some(node) = preloaded_node {
                render_safe_node_code_cow(node, graph)?
            } else {
                let node_arc = graph
                    .try_get_node_arc(&meta.id)?
                    .ok_or_else(|| format!("Node not found: {}", meta.id))?;
                Cow::Owned(render_safe_node_code_cow(&node_arc, graph)?.into_owned())
            };
        let (line_nums, ctx) = collect_code_context_lines(rendered_cow.as_ref(), re);
        if !line_nums.is_empty() {
            matched_in.push("code");
            matched_lines = line_nums;
            context_lines = ctx;
        }
    }

    let mut item = json!({
        "nodeId": meta.id,
        "symbol": symbol,
        "module": meta.module,
        "name": meta.name,
        "file": file,
        "kind": meta.kind,
        "language": meta.language,
        "signature": meta.contract.signature,
    });
    if !matched_in.is_empty() {
        item["matchedIn"] = json!(matched_in);
        item["matchedLines"] = json!(matched_lines);
        item["contextLines"] = json!(context_lines);
    }
    if access == NodeReadAccess::ContractStub {
        item["redacted"] = json!(true);
        item["confidentialityMode"] = json!(meta.confidentiality_mode().as_str());
    } else if access == NodeReadAccess::RedactedSecret {
        item["redacted"] = json!(true);
    }
    Ok(item)
}

fn build_search_response(
    params: &IndexedSearchParams<'_>,
    filtered_by_acl: bool,
    total_matching: usize,
    results: &[Value],
) -> Value {
    let next_offset = params.offset.saturating_add(results.len());
    let truncated = next_offset < total_matching;
    let next_cursor = truncated.then(|| {
        super::discovery::SnapshotCursor::new(
            params.frontier,
            params.merkle_root,
            params.query_hash,
            next_offset,
        )
        .encode()
    });
    let mut out = json!({
        "ok": true,
        "frontier": params.frontier,
        "merkleRoot": params.merkle_root,
        "pinnedSnapshot": params.pinned_snapshot,
        "offset": params.offset,
        "limit": params.limit,
        "count": results.len(),
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "filtered": filtered_by_acl,
        "matches": results,
    });
    if params.pinned_snapshot {
        out["currentFrontier"] = json!(params.live_frontier);
    }
    out
}


struct HashingWriter<W: Write> {
    inner: W,
    hasher: ket_crypto::FastSha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: ket_crypto::FastSha256::new(),
        }
    }

    fn finish(mut self) -> io::Result<W> {
        let digest = self.hasher.finalize();
        self.inner.write_all(&digest)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_hashed_atomic<F>(path: &Path, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut HashingWriter<BufWriter<&mut tempfile::NamedTempFile>>) -> io::Result<()>,
{
    let dir = path
        .parent()
        .ok_or_else(|| format!("Invalid search index path {}", path.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("Create temp file in {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
    }
    {
        let buf = BufWriter::with_capacity(256 * 1024, &mut tmp);
        let mut hw = HashingWriter::new(buf);
        write_fn(&mut hw).map_err(|e| format!("Write {}: {e}", path.display()))?;
        let mut buf = hw
            .finish()
            .map_err(|e| format!("Finalize {}: {e}", path.display()))?;
        buf.flush()
            .map_err(|e| format!("Flush {}: {e}", path.display()))?;
    }
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Sync {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("Persist {}: {}", path.display(), e.error))?;
    Ok(())
}

fn verify_hashed_payload(raw: &[u8], magic: [u8; 8]) -> Option<&[u8]> {
    if raw.len() < magic.len() + 32 {
        return None;
    }
    if raw[..magic.len()] != magic {
        return None;
    }
    let payload_end = raw.len() - 32;
    let digest = ket_crypto::fast_sha256(&raw[..payload_end]);
    if digest.as_slice() != &raw[payload_end..] {
        return None;
    }
    Some(&raw[magic.len()..payload_end])
}

/// Inspect derived search index files under `.ket/search/` without touching authoritative state.
///
/// Returns `(valid, corrupt, stale_temp, pruned)`. When `repair` is `true`, corrupt index/delta
/// files and stale temp segments are removed so the next `ket_search` rebuilds cleanly.
pub(crate) fn inspect_search_index_dir(dir: &Path, repair: bool) -> (usize, usize, usize, usize) {
    let mut valid = 0usize;
    let mut corrupt = 0usize;
    let mut stale_temp = 0usize;
    let mut pruned = 0usize;

    let Ok(read_dir) = fs::read_dir(dir) else {
        return (0, 0, 0, 0);
    };
    let mut entries: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
    entries.sort();

    for path in &entries {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if super::maintenance::is_temp_artifact_name(name)
            && fs::symlink_metadata(path).is_ok_and(|m| !m.is_symlink())
        {
            stale_temp += 1;
            if repair && fs::remove_file(path).is_ok() {
                pruned += 1;
            }
        }
    }

    let index_path = dir.join(INDEX_FILE_NAME);
    let delta_path = dir.join(DELTA_FILE_NAME);
    let mut loaded_base = None;
    if index_path.is_file() && !index_path.is_symlink() {
        if let Some(base) = BaseSegment::load_from_file(&index_path) {
            valid += 1;
            loaded_base = Some(base);
        } else {
            corrupt += 1;
            if repair {
                if fs::remove_file(&index_path).is_ok() {
                    pruned += 1;
                }
                if delta_path.is_file() && !delta_path.is_symlink() && fs::remove_file(&delta_path).is_ok() {
                    pruned += 1;
                }
                for path in &entries {
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    if is_search_segment_filename(name)
                        && !path.is_symlink()
                        && fs::remove_file(path).is_ok()
                    {
                        pruned += 1;
                    }
                }
            }
            return (valid, corrupt, stale_temp, pruned);
        }
    }

    if delta_path.is_file() && !delta_path.is_symlink() {
        let delta_ok = loaded_base
            .as_ref()
            .is_some_and(|base| DeltaOverlay::load_from_file(base, &delta_path).is_some());
        if delta_ok {
            valid += 1;
        } else {
            corrupt += 1;
            if repair && fs::remove_file(&delta_path).is_ok() {
                pruned += 1;
            }
        }
    }

    (valid, corrupt, stale_temp, pruned)
}

fn write_u8(w: &mut impl Write, v: u8) -> io::Result<()> {
    w.write_all(&[v])
}

fn write_u32(w: &mut impl Write, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

#[cfg(test)]
fn write_u64(w: &mut impl Write, v: u64) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    write_u32(w, s.len() as u32)?;
    w.write_all(s.as_bytes())
}

fn write_u32_vec(w: &mut impl Write, vals: &[u32]) -> io::Result<()> {
    write_u32(w, vals.len() as u32)?;
    for &v in vals {
        write_u32(w, v)?;
    }
    Ok(())
}

struct StreamingFastHashReader {
    file: File,
    tx: Option<mpsc::SyncSender<(Vec<u8>, usize)>>,
    free_rx: mpsc::Receiver<Vec<u8>>,
    hash_handle: Option<thread::JoinHandle<[u8; 32]>>,
    hash_buf: Vec<u8>,
    remaining: usize,
}

const STREAM_HASH_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const STREAM_HASH_POOL_COUNT: usize = 4;

impl StreamingFastHashReader {
    fn open(path: &Path, magic: [u8; 8]) -> Option<Self> {
        let mut file = File::open(path).ok()?;
        let file_len = usize::try_from(file.metadata().ok()?.len()).ok()?;
        if file_len < magic.len() + 32 {
            return None;
        }
        let mut hdr = [0u8; 8];
        file.read_exact(&mut hdr).ok()?;
        if hdr != magic {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel::<(Vec<u8>, usize)>(STREAM_HASH_POOL_COUNT);
        let (free_tx, free_rx) = mpsc::sync_channel::<Vec<u8>>(STREAM_HASH_POOL_COUNT);
        for _ in 0..STREAM_HASH_POOL_COUNT {
            let _ = free_tx.send(vec![0u8; STREAM_HASH_CHUNK_BYTES]);
        }
        let hash_handle = thread::spawn(move || {
            let mut hasher = ket_crypto::FastSha256::new();
            hasher.update(&hdr);
            while let Ok((buf, len)) = rx.recv() {
                hasher.update(&buf[..len]);
                let _ = free_tx.send(buf);
            }
            hasher.finalize()
        });
        let hash_buf = free_rx.recv().ok()?;
        Some(Self {
            file,
            tx: Some(tx),
            free_rx,
            hash_handle: Some(hash_handle),
            hash_buf: Vec::with_capacity(hash_buf.capacity()),
            remaining: file_len - magic.len() - 32,
        })
    }

    const fn remaining(&self) -> usize {
        self.remaining
    }

    fn take_pool_buf(&self) -> Vec<u8> {
        self.free_rx
            .recv()
            .unwrap_or_else(|_| vec![0u8; STREAM_HASH_CHUNK_BYTES])
    }

    fn flush_hash_buf(&mut self) {
        if !self.hash_buf.is_empty() {
            let len = self.hash_buf.len();
            let mut next = self.take_pool_buf();
            next.clear();
            let full = std::mem::replace(&mut self.hash_buf, next);
            if let Some(ref tx) = self.tx {
                let _ = tx.send((full, len));
            }
        }
    }

    fn feed_hash(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let space = STREAM_HASH_CHUNK_BYTES.saturating_sub(self.hash_buf.len());
            if space == 0 {
                self.flush_hash_buf();
                continue;
            }
            let take = bytes.len().min(space);
            self.hash_buf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.hash_buf.len() == STREAM_HASH_CHUNK_BYTES {
                self.flush_hash_buf();
            }
        }
    }

    fn read_exact_hashed(&mut self, buf: &mut [u8]) -> Option<()> {
        if buf.len() > self.remaining {
            return None;
        }
        self.file.read_exact(buf).ok()?;
        self.feed_hash(buf);
        self.remaining -= buf.len();
        Some(())
    }

    fn read_u32(&mut self) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_exact_hashed(&mut b)?;
        Some(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_exact_hashed(&mut b)?;
        Some(u64::from_le_bytes(b))
    }

    fn read_vec(&mut self, len: usize) -> Option<Vec<u8>> {
        if len > self.remaining {
            return None;
        }
        let mut buf = vec![0u8; len];
        self.read_exact_hashed(&mut buf)?;
        Some(buf)
    }

    fn read_string(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_vec(len)?;
        String::from_utf8(bytes).ok()
    }

    fn read_u32_vec(&mut self) -> Option<Vec<u32>> {
        let len = self.read_u32()? as usize;
        let byte_len = len.checked_mul(4)?;
        if byte_len > self.remaining {
            return None;
        }
        let mut out = vec![0u32; len];
        let chunk_elems = STREAM_HASH_CHUNK_BYTES / 4;
        let mut offset = 0usize;
        while offset < len {
            let take = (len - offset).min(chunk_elems);
            let nbytes = take * 4;
            let mut buf = self.take_pool_buf();
            buf.resize(nbytes, 0);
            self.file.read_exact(&mut buf).ok()?;
            self.remaining -= nbytes;
            for (dst, chunk) in out[offset..offset + take]
                .iter_mut()
                .zip(buf.as_chunks::<4>().0)
            {
                *dst = u32::from_le_bytes(*chunk);
            }
            self.flush_hash_buf();
            if let Some(ref tx) = self.tx {
                let _ = tx.send((buf, nbytes));
            }
            offset += take;
        }
        Some(out)
    }

    fn read_u64_vec(&mut self, len: usize) -> Option<Vec<u64>> {
        let byte_len = len.checked_mul(8)?;
        if byte_len > self.remaining {
            return None;
        }
        let mut out = vec![0u64; len];
        let chunk_elems = STREAM_HASH_CHUNK_BYTES / 8;
        let mut offset = 0usize;
        while offset < len {
            let take = (len - offset).min(chunk_elems);
            let nbytes = take * 8;
            let mut buf = self.take_pool_buf();
            buf.resize(nbytes, 0);
            self.file.read_exact(&mut buf).ok()?;
            self.remaining -= nbytes;
            for (dst, chunk) in out[offset..offset + take]
                .iter_mut()
                .zip(buf.as_chunks::<8>().0)
            {
                *dst = u64::from_le_bytes(*chunk);
            }
            self.flush_hash_buf();
            if let Some(ref tx) = self.tx {
                let _ = tx.send((buf, nbytes));
            }
            offset += take;
        }
        Some(out)
    }

    fn finish_and_verify(mut self) -> bool {
        if self.remaining != 0 {
            return false;
        }
        self.flush_hash_buf();
        self.tx.take();
        let mut expected = [0u8; 32];
        if self.file.read_exact(&mut expected).is_err() {
            return false;
        }
        self.hash_handle
            .take()
            .and_then(|h| h.join().ok())
            .is_some_and(|digest| digest == expected)
    }
}

impl Drop for StreamingFastHashReader {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.hash_handle.take() {
            let _ = handle.join();
        }
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.read_bytes(1).map(|b| b[0])
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_string(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }

    fn read_u32_vec(&mut self) -> Option<Vec<u32>> {
        let len = self.read_u32()? as usize;
        let byte_len = len.checked_mul(4)?;
        let bytes = self.read_bytes(byte_len)?;
        let mut out = vec![0u32; len];
        for (dst, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *dst = u32::from_le_bytes(*chunk);
        }
        Some(out)
    }
}

fn check_arena_str_utf8(arena: &str, off: u32, len: u32) -> Option<()> {
    let start = off as usize;
    let end = start.checked_add(len as usize)?;
    if end > arena.len() || !arena.is_char_boundary(start) || !arena.is_char_boundary(end) {
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_automata::meta::Builder as RegexBuilder;
    use regex_automata::util::syntax::Config as SyntaxConfig;

    #[test]
    fn unicode_case_fold_safe_ascii_matches_only_ascii_in_regex_automata() {
        let mut non_ascii_chars = Vec::new();
        for cp in 0x80u32..=0x10_FFFFu32 {
            if let Some(ch) = char::from_u32(cp) {
                non_ascii_chars.push(ch);
            }
        }
        let all_non_ascii: String = non_ascii_chars.into_iter().collect();

        for byte in 0u8..128u8 {
            let ch = byte as char;
            if !is_unicode_case_fold_safe_ascii(ch) {
                continue;
            }
            let escaped = regex_escape_char(ch);
            let re = RegexBuilder::new()
                .syntax(SyntaxConfig::new().case_insensitive(true))
                .build(&escaped)
                .expect("compile single-char regex");
            assert!(
                !re.is_match(&all_non_ascii),
                "ASCII char {ch:?} matched a non-ASCII scalar under (?i)"
            );
        }
    }

    fn regex_escape_char(ch: char) -> String {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '-'
        ) {
            format!("\\{ch}")
        } else {
            ch.to_string()
        }
    }

    #[test]
    fn regex_literal_extractor_handles_common_patterns_and_bails_conservatively() {
        let tgs = extract_regex_required_trigrams(r"cents\s*\*\s*0\.08\d+", false);
        assert!(tgs.contains(&pack_trigram(b'c', b'e', b'n')));
        assert!(tgs.contains(&pack_trigram(b'0', b'.', b'0')));
        assert!(tgs.contains(&pack_trigram(b'.', b'0', b'8')));

        assert!(extract_regex_required_trigrams("alpha|beta", false).is_empty());
        assert!(extract_regex_required_trigrams("(?i)abcdef", true).is_empty());
        assert!(extract_regex_required_trigrams("(abcdef)?", true).is_empty());
        assert!(!extract_regex_required_trigrams("(abcdef)+", true).is_empty());
        let insensitive_kelvin = extract_regex_required_trigrams("kelvin", false);
        assert!(!insensitive_kelvin.contains(&pack_trigram(b'k', b'e', b'l')));
        assert!(insensitive_kelvin.contains(&pack_trigram(b'e', b'l', b'v')));
        assert!(extract_regex_required_trigrams("ksks", false).is_empty());
        let sensitive_kelvin = extract_regex_required_trigrams("kelvin", true);
        assert!(sensitive_kelvin.contains(&pack_trigram(b'k', b'e', b'l')));
    }

    #[test]
    fn contains_ascii_ci_matches_std_lowercase_contains() {
        let cases = [
            ("Hello World", "hello"),
            ("Hello World", "world"),
            ("Hello World", "lo wo"),
            ("Hello World", "xyz"),
            ("get_value", "get"),
            ("GET_VALUE", "get"),
            ("a", "a"),
            ("A", "a"),
            ("a", "ab"),
            ("", ""),
            ("abc", ""),
            ("café_GET", "é_get"),
        ];
        for (hay, needle) in cases {
            let expected = hay.to_ascii_lowercase().contains(&needle.to_ascii_lowercase());
            let actual = contains_ascii_ci(hay.as_bytes(), needle.to_ascii_lowercase().as_bytes());
            assert_eq!(actual, expected, "hay={hay:?} needle={needle:?}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_node(
        id: &str,
        module: &str,
        name: &str,
        kind: NodeKind,
        language: &str,
        file_path: Option<&str>,
        signature: &str,
        body: &str,
    ) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: module.into(),
            kind,
            name: name.to_string(),
            language: language.into(),
            file_path: file_path.map(ket_core::SharedStr::new),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: signature.to_string(),
                behavior_tags: Vec::new(),
                signature_spans: Vec::new(),
            },
            body: body.to_string(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn assert_parity_suite(
        graph: &SemanticGraph,
        frontier: &str,
        cache: &SearchIndexCache,
        policies: &[Option<&CapabilityPolicy>],
        queries: &[Value],
        snapshots: &BTreeMap<String, SemanticGraph>,
    ) {
        let lookup = |fid: &str| snapshots.get(fid);
        let find_by_merkle = |merkle: &str| {
            snapshots
                .values()
                .find(|g| g.merkle_root_hex() == merkle)
        };
        for &policy in policies {
            for base_args in queries {
                let mut args = base_args.clone();
                loop {
                    let indexed = crate::workspace::discovery::execute_search_with_index(
                        graph,
                        frontier,
                        policy,
                        &args,
                        Some(cache),
                        lookup,
                        find_by_merkle,
                    );
                    let exhaustive = crate::workspace::discovery::execute_search_exhaustive(
                        graph,
                        frontier,
                        policy,
                        &args,
                        lookup,
                    );
                    assert_eq!(
                        indexed, exhaustive,
                        "parity mismatch for args={args} policy={policy:?}"
                    );
                    let Ok(val) = indexed else {
                        break;
                    };
                    let Some(next_cursor) = val["nextCursor"].as_str() else {
                        break;
                    };
                    args["cursor"] = json!(next_cursor);
                }
            }
        }
    }

    #[test]
    fn exhaustive_parity_across_bitsets_varints_filters_regex_acl_and_edits() {
        let mut nodes = Vec::new();
        for i in 0..80usize {
            let module = format!("pkg__{}", i % 8);
            let file = format!("src/pkg/{}/mod_{}.rs", i % 8, i % 4);
            let kind = match i % 5 {
                1 => NodeKind::Type,
                2 => NodeKind::Const,
                3 => NodeKind::Class,
                _ => NodeKind::Function,
            };
            let sig = match i % 5 {
                1 if i % 10 == 1 => format!("pub struct Item{i}"),
                1 => format!("pub enum Kind{i}"),
                2 => format!("pub const LIMIT_{i}: usize"),
                _ => format!("pub fn get_item_{i}(val: usize) -> usize"),
            };
            let body = format!(
                "// line 1 common get token\nfn helper_{i}() {{\n    let x = get_value({i});\n    let k = \"\u{212A}elvin \u{017F}ymbol\";\n    return x + {i};\n}}\n"
            );
            nodes.push(make_node(
                &format!("n_{i:03}"),
                &module,
                &format!("sym_{i:03}"),
                kind,
                "rs",
                Some(&file),
                &sig,
                &body,
            ));
        }

        let mut test_n = make_node(
            "n_test",
            "tests__suite",
            "test_checkout_flow",
            NodeKind::Function,
            "rs",
            Some("tests/checkout_test.rs"),
            "fn test_checkout_flow()",
            "#[test]\nfn test_checkout_flow() { assert_eq!(get(), 42); }",
        );
        test_n.contract.behavior_tags.push("test".to_string());
        nodes.push(test_n);

        nodes.push(make_node(
            "n_asset",
            "__assets__",
            "docs/guide.md",
            NodeKind::Asset,
            "md",
            None,
            "asset",
            "# Guide\nUse get to retrieve items.\n",
        ));

        let target_fn = make_node(
            "n_callee",
            "core__math",
            "computeRate",
            NodeKind::Function,
            "ts",
            Some("src/core/math.ts"),
            "export function computeRate(x: number): number",
            "export function computeRate(x: number): number {\n  return x * 0.0825;\n}",
        );
        nodes.push(target_fn);

        let caller_body = "export function runBill(x: number): number {\n  return computeRate(x);\n}";
        let span_start = caller_body.find("computeRate").unwrap();
        let mut caller_fn = make_node(
            "n_caller",
            "core__bill",
            "runBill",
            NodeKind::Function,
            "ts",
            Some("src/core/bill.ts"),
            "export function runBill(x: number): number",
            caller_body,
        );
        caller_fn.symbol_spans.push(ket_core::SymbolSpanRef {
            start: span_start,
            end: span_start + "computeRate".len(),
            target: SymbolRefTarget::Node {
                node_id: "n_callee".into(),
            },
            kind: ket_core::SymbolSpanKind::default(),
            binding_mode: ket_core::SpanBindingMode::Direct,
        });
        nodes.push(caller_fn);

        let mut legacy_caller = make_node(
            "n_legacy",
            "core__legacy",
            "legacyBill",
            NodeKind::Function,
            "ts",
            Some("src/core/legacy.ts"),
            "export function legacyBill(x: number): number",
            "export function legacyBill(x: number): number { return @{n_callee}(x); }",
        );
        legacy_caller.span_indexed = false;
        nodes.push(legacy_caller);

        let mut secret_node = make_node(
            "n_secret",
            "__secrets__",
            "STRIPE_KEY",
            NodeKind::Secret,
            "env",
            None,
            "STRIPE_KEY: string",
            "SUPER_SECRET_PLAINTEXT_999111",
        );
        secret_node.secret_metadata = Some(Box::new(ket_core::SecretMetadata {
            scope_id: "secrets/prod".to_string(),
            key_name: "STRIPE_KEY".to_string(),
            value_kind: ket_core::SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Stripe key".to_string()),
            encrypted_values: BTreeMap::new(),
        }));
        nodes.push(secret_node);

        let graph0 = SemanticGraph::new(nodes);
        let dir = tempfile::tempdir().unwrap();
        let search_dir = dir.path().join("search");
        let cache = SearchIndexCache::new(Some(search_dir.clone()));

        let restricted_policy = CapabilityPolicy {
            allowed_read_modules: vec!["pkg/0".to_string(), "pkg/1".to_string(), "core/*".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        };
        let wide_policy = CapabilityPolicy {
            allowed_read_modules: vec!["*".to_string()],
            allowed_secret_scopes: vec!["secrets/prod".to_string()],
            ..CapabilityPolicy::default()
        };
        let policies = [None, Some(&restricted_policy), Some(&wide_policy)];

        let queries = vec![
            json!({ "query": "get", "limit": 5 }),
            json!({ "query": "get", "limit": 17 }),
            json!({ "query": "get", "caseSensitive": true, "limit": 5 }),
            json!({ "query": "ketdeliberatelymissing322", "limit": 5 }),
            json!({ "query": "x", "limit": 5, "file": "src/core/math.ts" }),
            json!({ "query": "::", "limit": 7 }),
            json!({ "query": "0.0825", "limit": 5 }),
            json!({ "query": "0::sym_00", "limit": 5 }),
            json!({ "query": "return", "limit": 6 }),
            json!({ "query": "get", "file": "src/pkg/0/mod_0.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/pkg/0/", "limit": 5 }),
            json!({ "query": "get", "file": "src/pkg/*/mod_0.rs", "limit": 5 }),
            json!({ "query": "get", "file": "*.ts", "limit": 5 }),
            json!({ "query": "get", "file": "/", "limit": 5 }),
            json!({ "query": "get", "file": "*", "limit": 5 }),
            json!({ "query": "get", "module": "pkg::0", "limit": 5 }),
            json!({ "query": "get", "module": "core", "limit": 5 }),
            json!({ "query": "get", "module": "pkg/*", "limit": 5 }),
            json!({ "query": "get", "kind": "struct,enum", "limit": 5 }),
            json!({ "query": "get", "kind": "test", "limit": 5 }),
            json!({ "query": "get", "kind": "asset", "limit": 5 }),
            json!({ "query": "STRIPE", "kind": "secret", "limit": 5 }),
            json!({ "query": "SUPER_SECRET_PLAINTEXT_999111", "limit": 5 }),
            json!({ "query": "get", "kind": "nonexistent_kind", "limit": 5 }),
            json!({ "query": r"return\s+x\s*\*\s*0\.08\d+", "regex": true, "limit": 5 }),
            json!({ "query": "computeRate|legacyBill", "regex": true, "limit": 5 }),
            json!({ "query": "kelvin", "regex": true, "caseSensitive": false, "limit": 5 }),
            json!({ "query": "symbol", "regex": true, "caseSensitive": false, "limit": 5 }),
            json!({ "query": "kelvin", "regex": true, "caseSensitive": true, "limit": 5 }),
            json!({ "query": "(?i)helper_1", "regex": true, "limit": 5 }),
        ];

        let mut snapshots = BTreeMap::new();
        snapshots.insert("F0".to_string(), graph0.clone());

        assert_parity_suite(&graph0, "F0", &cache, &policies, &queries, &snapshots);
        assert!(search_dir.join(INDEX_FILE_NAME).is_file());
        assert!(!search_dir.join(DELTA_FILE_NAME).exists());
        {
            let idx = cache.get_or_update(&graph0, |_| None);
            assert!(idx.approx_memory_bytes() > 0);
            assert!(idx.is_file_backed());
        }

        let reopened_cache = SearchIndexCache::new(Some(search_dir.clone()));
        assert_parity_suite(&graph0, "F0", &reopened_cache, &policies, &queries, &snapshots);

        let mut graph1 = graph0;
        let mut renamed_callee = graph1.get_node("n_callee").unwrap().clone();
        renamed_callee.name = "calcTariff".to_string();
        graph1.upsert_node(renamed_callee);

        graph1.upsert_node(make_node(
            "n_aaa_first",
            "aaa__first",
            "aaaFirst",
            NodeKind::Function,
            "rs",
            Some("src/aaa.rs"),
            "pub fn aaaFirst()",
            "pub fn aaaFirst() { get(); }",
        ));
        graph1.upsert_node(make_node(
            "n_zzz_last",
            "zzz__last",
            "zzzLast",
            NodeKind::Function,
            "rs",
            Some("src/zzz.rs"),
            "pub fn zzzLast()",
            "pub fn zzzLast() { get(); }",
        ));
        let mut edited = graph1.get_node("n_000").unwrap().clone();
        edited.body = "fn helper_0() { let unique_post_edit_marker = 1; }".to_string();
        graph1.upsert_node(edited);
        graph1.remove_node("n_001");

        snapshots.insert("F1".to_string(), graph1.clone());

        let mut queries_f1 = queries;
        queries_f1.push(json!({ "query": "calcTariff", "limit": 10 }));
        queries_f1.push(json!({ "query": "computeRate", "limit": 10 }));
        queries_f1.push(json!({ "query": "unique_post_edit_marker", "limit": 5 }));
        queries_f1.push(json!({ "query": "aaaFirst", "limit": 5 }));
        queries_f1.push(json!({ "query": "zzzLast", "limit": 5 }));

        assert_parity_suite(&graph1, "F1", &reopened_cache, &policies, &queries_f1, &snapshots);
        assert!(search_dir.join(DELTA_FILE_NAME).is_file());

        let renamed_hits = crate::workspace::discovery::execute_search_with_index(
            &graph1,
            "F1",
            None,
            &json!({ "query": "calcTariff", "limit": 10 }),
            Some(&reopened_cache),
            |fid| snapshots.get(fid),
            |_| None,
        )
        .unwrap();
        let hit_syms: Vec<&str> = renamed_hits["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["symbol"].as_str().unwrap())
            .collect();
        assert!(hit_syms.contains(&"core__bill::runBill"), "{renamed_hits}");
        assert!(hit_syms.contains(&"core__legacy::legacyBill"), "{renamed_hits}");

        let reopened_delta_cache = SearchIndexCache::new(Some(search_dir.clone()));
        assert_parity_suite(
            &graph1,
            "F1",
            &reopened_delta_cache,
            &policies,
            &queries_f1,
            &snapshots,
        );

        fs::write(search_dir.join(DELTA_FILE_NAME), b"corrupted delta bytes").unwrap();
        let recover_delta_cache = SearchIndexCache::new(Some(search_dir.clone()));
        assert_parity_suite(
            &graph1,
            "F1",
            &recover_delta_cache,
            &policies,
            &queries_f1,
            &snapshots,
        );

        let mut raw_idx = fs::read(search_dir.join(INDEX_FILE_NAME)).unwrap();
        let mid = raw_idx.len() / 2;
        raw_idx[mid] ^= 0xff;
        fs::write(search_dir.join(INDEX_FILE_NAME), &raw_idx).unwrap();
        let recover_corrupt_cache = SearchIndexCache::new(Some(search_dir));
        assert_parity_suite(
            &graph1,
            "F1",
            &recover_corrupt_cache,
            &policies,
            &queries_f1,
            &snapshots,
        );
    }

    #[test]
    fn dangling_render_error_propagates_identically_to_exhaustive_search() {
        let mut bad = make_node(
            "n_bad",
            "broken",
            "brokenFn",
            NodeKind::Function,
            "ts",
            Some("src/broken.ts"),
            "function brokenFn()",
            "function brokenFn() { return missingRef(); }",
        );
        let start = bad.body.find("missingRef").unwrap();
        bad.symbol_spans.push(ket_core::SymbolSpanRef {
            start,
            end: start + "missingRef".len(),
            target: SymbolRefTarget::Node {
                node_id: "does_not_exist".into(),
            },
            kind: ket_core::SymbolSpanKind::default(),
            binding_mode: ket_core::SpanBindingMode::Direct,
        });
        let good = make_node(
            "n_good",
            "healthy",
            "healthyFn",
            NodeKind::Function,
            "ts",
            Some("src/healthy.ts"),
            "function healthyFn()",
            "function healthyFn() { return get(); }",
        );
        let graph = SemanticGraph::new([bad, good]);
        let cache = SearchIndexCache::new(None);
        let empty = BTreeMap::new();

        assert_parity_suite(
            &graph,
            "F0",
            &cache,
            &[None],
            &[
                json!({ "query": "get" }),
                json!({ "query": "get", "file": "src/healthy.ts" }),
                json!({ "query": "get", "file": "src/broken.ts" }),
            ],
            &empty,
        );
    }

    #[test]
    fn short_postings_preserve_pagination_visibility_and_snapshot_boundaries() {
        let node = |i: usize| {
            make_node(
                &format!("n{i}"),
                if i.is_multiple_of(2) { "left" } else { "right" },
                &format!("f0_{i}"),
                NodeKind::Function,
                "rs",
                None,
                "fn demo()",
                "fn demo() {}",
            )
        };
        let mut graph = SemanticGraph::new((0..8).map(node));
        let cache = SearchIndexCache::new(None);
        let restricted = CapabilityPolicy {
            allowed_read_modules: vec!["left".into()],
            ..CapabilityPolicy::default()
        };
        let queries = [json!({"query":"f0","limit":3})];
        let snapshots = BTreeMap::new();
        assert_parity_suite(
            &graph,
            "F0",
            &cache,
            &[Some(&restricted)],
            &queries,
            &snapshots,
        );
        let index = cache.get_or_update(&graph, |_| None);
        assert!(index.short_posting.read().unwrap().is_none());
        assert_parity_suite(
            &graph,
            "F0",
            &cache,
            &[None, Some(&restricted)],
            &queries,
            &snapshots,
        );
        assert_eq!(
            index
                .short_posting
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .docs
                .len(),
            8
        );
        graph.upsert_node(node(8));
        assert_parity_suite(&graph, "F1", &cache, &[None], &queries, &snapshots);
        assert_parity_suite(
            &graph,
            "F1",
            &cache,
            &[None],
            &[
                json!({"query":"F0","caseSensitive":true}),
                json!({"query":"F0","limit":2}),
                json!({"query":"f0","module":"right"}),
            ],
            &snapshots,
        );

        let dense = SemanticGraph::new((0..=MAX_SHORT_HITS).map(node));
        let cache = SearchIndexCache::new(None);
        let result = crate::workspace::discovery::execute_search_with_index(
            &dense,
            "F2",
            None,
            &queries[0],
            Some(&cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(result["totalMatching"], MAX_SHORT_HITS + 1);
        let index = cache.get_or_update(&dense, |_| None);
        assert!(index.short_posting.read().unwrap().is_none());
    }

    #[test]
    fn exact_3byte_query_with_small_file_bucket_and_varint_trigram_verifies_accurately() {
        let mut nodes = Vec::new();
        for i in 0..158usize {
            let body = if i < 9 {
                format!("fn other_{i}() {{ let v = xyz_val(); }}")
            } else {
                format!("fn other_{i}() {{ let v = plain(); }}")
            };
            nodes.push(make_node(
                &format!("o_{i:03}"),
                "other",
                &format!("other_{i:03}"),
                NodeKind::Function,
                "rs",
                Some("src/other.rs"),
                &format!("fn other_{i}()"),
                &body,
            ));
        }
        nodes.push(make_node(
            "t_hit",
            "target",
            "alpha",
            NodeKind::Function,
            "rs",
            Some("src/target.rs"),
            "fn alpha()",
            "fn alpha() { xyz(); }",
        ));
        nodes.push(make_node(
            "t_miss",
            "target",
            "beta",
            NodeKind::Function,
            "rs",
            Some("src/target.rs"),
            "fn beta()",
            "fn beta() { nothing(); }",
        ));

        let graph = SemanticGraph::new(nodes);
        let cache = SearchIndexCache::new(None);
        let empty = BTreeMap::new();
        assert_parity_suite(
            &graph,
            "F0",
            &cache,
            &[None],
            &[
                json!({ "query": "xyz", "file": "src/target.rs", "limit": 5 }),
                json!({ "query": "xyz", "module": "target", "limit": 5 }),
            ],
            &empty,
        );
    }

    #[test]
    fn search_index_loads_both_legacy_v1_uncompressed_and_v2_zstd_formats() {
        let mut nodes = Vec::new();
        for i in 0..256usize {
            nodes.push(make_node(
                &format!("n_{i:04}"),
                &format!("mod_{}", i / 16),
                &format!("compute_{i:04}"),
                NodeKind::Function,
                "rs",
                Some(&format!("src/mod_{}.rs", i / 16)),
                &format!("pub fn compute_{i:04}(x: usize) -> usize"),
                &format!("pub fn compute_{i:04}(x: usize) -> usize {{ x + {i} }}"),
            ));
        }
        let graph = SemanticGraph::new(nodes);
        let seg = BaseSegment::build(&graph);
        let tmp = tempfile::tempdir().unwrap();

        let v2_path = tmp.path().join("index.v2.bin");
        seg.save_to_file_v2(&v2_path).unwrap();
        let loaded_v2 = BaseSegment::load_from_file(&v2_path).expect("load v2");
        assert_eq!(loaded_v2.base_merkle_root, seg.base_merkle_root);
        assert_eq!(loaded_v2.doc_count(), seg.doc_count());
        assert!(!loaded_v2.is_file_backed());

        let v3_path = tmp.path().join("index.v3.bin");
        seg.save_to_file(&v3_path).unwrap();
        let loaded_v3 = BaseSegment::load_from_file(&v3_path).expect("load v3");
        assert_eq!(loaded_v3.base_merkle_root, seg.base_merkle_root);
        assert_eq!(loaded_v3.doc_count(), seg.doc_count());
        assert!(loaded_v3.is_file_backed());

        let v1_path = tmp.path().join("index.v1.bin");
        write_hashed_atomic(&v1_path, |w| {
            w.write_all(INDEX_MAGIC)?;
            write_u32(w, FORMAT_VERSION)?;
            seg.write_payload(w)
        })
        .unwrap();
        let loaded_v1 = BaseSegment::load_from_file(&v1_path).expect("load legacy v1");
        assert_eq!(loaded_v1.base_merkle_root, seg.base_merkle_root);
        assert_eq!(loaded_v1.doc_count(), seg.doc_count());

        let v1_len = fs::metadata(&v1_path).unwrap().len();
        let v2_len = fs::metadata(&v2_path).unwrap().len();
        assert!(
            v2_len < v1_len,
            "compressed v2 index ({v2_len} B) must be smaller than uncompressed v1 ({v1_len} B)"
        );

        let mut bad_v2 = fs::read(&v2_path).unwrap();
        let flip = bad_v2.len() / 2;
        bad_v2[flip] ^= 0xff;
        fs::write(&v2_path, &bad_v2).unwrap();
        assert!(
            BaseSegment::load_from_file(&v2_path).is_none(),
            "corrupted v2 search index must fail closed"
        );
    }

    #[test]
    fn v4_partitioned_blocks_bound_reads_and_support_legacy_v3_reads() {
        let mut nodes = Vec::new();
        for i in 0..320usize {
            let module = format!("pkg_{:02}__mod_{:04}", i / 32, i);
            let path = format!("src/pkg_{:02}/mod_{:04}.rs", i / 32, i);
            nodes.push(make_node(
                &format!("n_{i:04}"),
                &module,
                &format!("get_fn_{i:04}"),
                NodeKind::Function,
                "rs",
                Some(&path),
                &format!("pub fn get_fn_{i:04}(x: usize) -> usize"),
                &format!("pub fn get_fn_{i:04}(x: usize) -> usize {{ x + {i} }}"),
            ));
        }
        nodes.push(make_node(
            "n_uni_1",
            "日本語__モジュール_語",
            "get_uni_a",
            NodeKind::Function,
            "rs",
            Some("src/日本語/café/モジュール_語.rs"),
            "pub fn get_uni_a()",
            "pub fn get_uni_a() { get_common(); }",
        ));
        nodes.push(make_node(
            "n_uni_2",
            "日本語__モジュール_話",
            "get_uni_b",
            NodeKind::Function,
            "rs",
            Some("src/日本語/café/モジュール_話.rs"),
            "pub fn get_uni_b()",
            "pub fn get_uni_b() { get_common(); }",
        ));
        nodes.push(make_node(
            "n_dbl_slash",
            "weird____mod",
            "get_weird",
            NodeKind::Function,
            "rs",
            Some("src/weird//file.rs"),
            "pub fn get_weird()",
            "pub fn get_weird() { get_common(); }",
        ));

        let graph = SemanticGraph::new(nodes);
        let seg = BaseSegment::build(&graph);
        let tmp = tempfile::tempdir().unwrap();

        let v3_dir = tmp.path().join("legacy_v3");
        fs::create_dir_all(&v3_dir).unwrap();
        let v3_manifest = v3_dir.join(INDEX_FILE_NAME);
        seg.save_to_file_v3(&v3_manifest).unwrap();
        let loaded_v3 = BaseSegment::load_from_file(&v3_manifest).expect("load legacy v3");
        assert!(loaded_v3.is_file_backed());
        assert!(!loaded_v3.is_partitioned());
        let v3_cache = SearchIndexCache::new(Some(v3_dir));

        let v4_dir = tmp.path().join("partitioned_v4");
        fs::create_dir_all(&v4_dir).unwrap();
        let v4_manifest = v4_dir.join(INDEX_FILE_NAME);
        seg.save_to_file_v4_with_config(
            &v4_manifest,
            PartitionConfig {
                block_target_bytes: 2048,
                block_max_entries: 40,
                overflow_posting_threshold_bytes: 256,
            },
        )
        .unwrap();
        let loaded_v4 = BaseSegment::load_from_file(&v4_manifest).expect("load v4");
        assert!(loaded_v4.is_file_backed());
        assert!(loaded_v4.is_partitioned());
        if let BaseSegmentStorage::FileBacked(ref backed) = loaded_v4.storage {
            assert!(backed.file_block_count() >= 8);
            assert!(backed.module_block_count() >= 8);
        }
        let v4_cache = SearchIndexCache::new(Some(v4_dir));

        let restricted = CapabilityPolicy {
            allowed_read_modules: vec!["pkg_05/*".to_string(), "日本語/*".to_string()],
            ..CapabilityPolicy::default()
        };
        let policies = [None, Some(&restricted)];
        let queries = vec![
            json!({ "query": "get", "limit": 5 }),
            json!({ "query": "get", "file": "src/pkg_05/mod_0165.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/pkg_05/", "limit": 10 }),
            json!({ "query": "get", "file": "src/pkg_05/*.rs", "limit": 10 }),
            json!({ "query": "get", "file": "src/weird/file.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/weird/*.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/日本語/café/モジュール_話.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/日本語/café/", "limit": 5 }),
            json!({ "query": "get", "file": "zzz_missing/nope.rs", "limit": 5 }),
            json!({ "query": "get", "module": "pkg_05::mod_0165", "limit": 5 }),
            json!({ "query": "get", "module": "pkg_05", "limit": 10 }),
            json!({ "query": "get", "module": "weird/mod", "limit": 5 }),
            json!({ "query": "get", "module": "weird/*", "limit": 5 }),
            json!({ "query": "get", "module": "日本語::モジュール_語", "limit": 5 }),
            json!({ "query": "get", "module": "zzz_missing_mod", "limit": 5 }),
        ];
        let snapshots = BTreeMap::new();
        assert_parity_suite(&graph, "F0", &v3_cache, &policies, &queries, &snapshots);
        assert_parity_suite(&graph, "F0", &v4_cache, &policies, &queries, &snapshots);

        let fresh_v4 = SearchIndexCache::new(Some(tmp.path().join("partitioned_v4")));
        let _ = fresh_v4.get_or_update(&graph, |_| None);

        let before_unfilt = fresh_v4.read_telemetry();
        let _ = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "get", "limit": 5 }),
            Some(&fresh_v4),
            |_| None,
            |_| None,
        )
        .unwrap();
        let d_unfilt = fresh_v4.read_telemetry().delta_since(&before_unfilt);
        assert_eq!(d_unfilt.file_blocks_read, 0);
        assert_eq!(d_unfilt.module_blocks_read, 0);

        let before_oor = fresh_v4.read_telemetry();
        let _ = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "get", "file": "zzzz/out_of_range.rs", "limit": 5 }),
            Some(&fresh_v4),
            |_| None,
            |_| None,
        )
        .unwrap();
        let d_oor = fresh_v4.read_telemetry().delta_since(&before_oor);
        assert_eq!(d_oor.file_blocks_read, 0);

        let before_exact = fresh_v4.read_telemetry();
        let _ = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "get", "file": "src/pkg_05/mod_0165.rs", "limit": 5 }),
            Some(&fresh_v4),
            |_| None,
            |_| None,
        )
        .unwrap();
        let d_exact = fresh_v4.read_telemetry().delta_since(&before_exact);
        assert_eq!(d_exact.file_blocks_read, 1);
        assert_eq!(d_exact.module_blocks_read, 0);

        let before_warm = fresh_v4.read_telemetry();
        let _ = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "get", "file": "src/pkg_05/mod_0165.rs", "limit": 5 }),
            Some(&fresh_v4),
            |_| None,
            |_| None,
        )
        .unwrap();
        let d_warm = fresh_v4.read_telemetry().delta_since(&before_warm);
        assert_eq!(d_warm.file_blocks_read, 0);
        assert!(d_warm.file_block_hits >= 1);
    }

    #[test]
    fn v4_oversized_posting_list_uses_isolated_overflow_section_and_bypasses_cleanly() {
        let mut nodes = Vec::with_capacity(9100);
        for i in 0..4500usize {
            let m = format!("m_{i:04}");
            let marker = if i == 1234 {
                "unique_needle_380"
            } else {
                "common_token_abc"
            };
            nodes.push(make_node(
                &format!("mega_{i:04}"),
                &m,
                &format!("a_mega_{i:04}"),
                NodeKind::Function,
                "rs",
                Some("src/mega_interleaved.rs"),
                &format!("pub fn a_mega_{i:04}()"),
                &format!("pub fn a_mega_{i:04}() {{ {marker}(); common_token_abc(); }}"),
            ));
            nodes.push(make_node(
                &format!("other_{i:04}"),
                &m,
                &format!("b_other_{i:04}"),
                NodeKind::Function,
                "rs",
                Some(&format!("src/other/f_{i:04}.rs")),
                &format!("pub fn b_other_{i:04}()"),
                &format!("pub fn b_other_{i:04}() {{ common_token_abc(); }}"),
            ));
        }
        let graph = SemanticGraph::new(nodes);
        let dir = tempfile::tempdir().unwrap();
        let search_dir = dir.path().join("search");
        let cache = SearchIndexCache::new(Some(search_dir));
        let idx = cache.get_or_update(&graph, |_| None);
        let BaseSegmentStorage::FileBacked(ref backed) = idx.base.storage else {
            panic!("expected file-backed v4 segment");
        };
        assert!(backed.is_partitioned());
        assert!(
            backed.file_overflow_count() >= 1,
            "expected mega_interleaved.rs to spill into a dedicated overflow posting section"
        );
        assert!(backed.file_block_count() >= 8);

        let t0 = cache.read_telemetry();
        let unrelated = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "common_token_abc", "file": "src/other/f_0010.rs", "limit": 5 }),
            Some(&cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(unrelated["totalMatching"], 1);
        let d0 = cache.read_telemetry().delta_since(&t0);
        assert_eq!(d0.overflow_postings_read, 0);
        assert_eq!(d0.file_blocks_read, 1);

        let t1 = cache.read_telemetry();
        let selective = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "unique_needle_380", "file": "src/mega_interleaved.rs", "limit": 5 }),
            Some(&cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(selective["totalMatching"], 1);
        let d1 = cache.read_telemetry().delta_since(&t1);
        assert_eq!(
            d1.overflow_postings_read, 0,
            "selective trigram must avoid reading the oversized file overflow section: {d1:?}"
        );

        let tight = WorkspaceCacheBudgets {
            search_bucket_bytes: 12 * 1024,
            ..WorkspaceCacheBudgets::default()
        };
        cache.set_budgets(tight);

        let t2 = cache.read_telemetry();
        let broad = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "common_token_abc", "file": "src/mega_interleaved.rs", "limit": 5 }),
            Some(&cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(broad["totalMatching"], 4500);
        let d2 = cache.read_telemetry().delta_since(&t2);
        assert_eq!(d2.overflow_postings_read, 1);
        assert!(d2.overflow_disk_bytes_read > 0);
        assert!(d2.overflow_decoded_bytes_read > 0);
        assert!(
            d2.bucket_oversized_bypasses >= 1,
            "oversized overflow posting list exceeding search_bucket_bytes must record oversized bypass: {d2:?}"
        );
        assert!(
            d2.file_blocks_read <= 1,
            "broad query on oversized file must not scan unrelated file blocks: {d2:?}"
        );

        let empty = BTreeMap::new();
        assert_parity_suite(
            &graph,
            "F0",
            &cache,
            &[None],
            &[
                json!({ "query": "common_token_abc", "file": "src/mega_interleaved.rs", "limit": 5000 }),
                json!({ "query": "unique_needle_380", "file": "src/mega_interleaved.rs", "limit": 5 }),
            ],
            &empty,
        );
    }

    #[test]
    fn v4_corrupted_file_or_module_block_fails_closed_and_auto_heals() {
        let mut nodes = Vec::new();
        for i in 0..120usize {
            nodes.push(make_node(
                &format!("n_{i:04}"),
                &format!("mod_{i:04}"),
                &format!("get_sym_{i:04}"),
                NodeKind::Function,
                "rs",
                Some(&format!("src/f_{i:04}.rs")),
                &format!("pub fn get_sym_{i:04}()"),
                &format!("pub fn get_sym_{i:04}() {{ common_tok(); }}"),
            ));
        }
        let graph = SemanticGraph::new(nodes);
        let tmp = tempfile::tempdir().unwrap();
        let search_dir = tmp.path().join("search");
        let cache = SearchIndexCache::new(Some(search_dir.clone()));
        let _ = cache.get_or_update(&graph, |_| None);

        let seg_path = fs::read_dir(&search_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| {
                        n.starts_with("seg-")
                            && (n.ends_with(".v5.bin") || n.ends_with(".v4.bin"))
                    })
            })
            .expect("v5/v4 segment file");
        let mut bytes = fs::read(&seg_path).unwrap();
        let len = bytes.len();
        bytes[len / 3] ^= 0xff;
        bytes[len - 24] ^= 0xff;
        fs::write(&seg_path, &bytes).unwrap();

        let reopen_cache = SearchIndexCache::new(Some(search_dir));
        let res_file = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "common_tok", "file": "src/f_0050.rs", "limit": 5 }),
            Some(&reopen_cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(res_file["totalMatching"], 1);
        assert_eq!(res_file["matches"][0]["name"], "get_sym_0050");

        let res_mod = crate::workspace::discovery::execute_search_with_index(
            &graph,
            "F0",
            None,
            &json!({ "query": "common_tok", "module": "mod_0099", "limit": 5 }),
            Some(&reopen_cache),
            |_| None,
            |_| None,
        )
        .unwrap();
        assert_eq!(res_mod["totalMatching"], 1);
        assert_eq!(res_mod["matches"][0]["name"], "get_sym_0099");
    }

    #[test]
    fn v4_canonical_glob_narrowing_matches_brute_force_parity() {
        let mut nodes = Vec::new();
        for i in 0..160usize {
            let module = format!("pkg_{:02}__mod_{:04}", i / 20, i);
            let path = format!("src/pkg_{:02}/mod_{:04}.rs", i / 20, i);
            nodes.push(make_node(
                &format!("c_{i:04}"),
                &module,
                &format!("get_c_{i:04}"),
                NodeKind::Function,
                "rs",
                Some(&path),
                &format!("pub fn get_c_{i:04}()"),
                &format!("pub fn get_c_{i:04}() {{ get_shared(); }}"),
            ));
        }
        nodes.push(make_node(
            "c_nofile",
            "pkg_03__inline",
            "get_nofile",
            NodeKind::Function,
            "rs",
            None,
            "pub fn get_nofile()",
            "pub fn get_nofile() { get_shared(); }",
        ));
        let graph = SemanticGraph::new(nodes);
        let seg = BaseSegment::build(&graph);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("canonical_v4");
        fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join(INDEX_FILE_NAME);
        seg.save_to_file_v4_with_config(
            &manifest,
            PartitionConfig {
                block_target_bytes: 1024,
                block_max_entries: 24,
                overflow_posting_threshold_bytes: 256,
            },
        )
        .unwrap();

        let v4_cache = SearchIndexCache::new(Some(dir));
        let restricted = CapabilityPolicy {
            allowed_read_modules: vec!["pkg_03/*".to_string()],
            ..CapabilityPolicy::default()
        };
        let policies = [None, Some(&restricted)];
        let queries = vec![
            json!({ "query": "get", "module": "__pkg_03__/*", "limit": 20 }),
            json!({ "query": "get", "module": "pkg_03____mod_*", "limit": 20 }),
            json!({ "query": "get", "module": "pkg_03__*", "limit": 20 }),
            json!({ "query": "get", "module": "pkg_03/*", "limit": 20 }),
            json!({ "query": "get", "module": "pkg_03::*", "limit": 20 }),
            json!({ "query": "get", "module": "pkg_03_*", "limit": 20 }),
            json!({ "query": "get", "file": "/", "limit": 20 }),
            json!({ "query": "get", "file": "*.rs", "limit": 20 }),
            json!({ "query": "get", "file": "src/pkg_03/**/*.rs", "limit": 20 }),
            json!({ "query": "get", "file": "./src\\pkg_03\\mod_0065.rs", "limit": 5 }),
            json!({ "query": "get", "file": "src/pkg_03/mod_0065.rs", "module": "pkg_03__mod_0065", "limit": 5 }),
        ];
        let snapshots = BTreeMap::new();
        assert_parity_suite(&graph, "F0", &v4_cache, &policies, &queries, &snapshots);
    }

    #[test]
    fn v5_reads_legacy_v4_and_v3_and_compacts_with_exact_parity() {
        let mut nodes = Vec::new();
        for m in 0..24usize {
            let module = format!("pkg_{:02}__service__handler_{m:02}", m / 6);
            let file = format!("src/pkg_{:02}/service/handler_{m:02}.rs", m / 6);
            for j in 0..16usize {
                nodes.push(make_node(
                    &format!("{module}::fn_compute_{m:02}_{j:02}"),
                    &module,
                    &format!("fn_compute_{m:02}_{j:02}"),
                    if j % 3 == 0 {
                        NodeKind::Type
                    } else {
                        NodeKind::Function
                    },
                    "rs",
                    Some(&file),
                    &format!("pub fn fn_compute_{m:02}_{j:02}(x: i64) -> i64"),
                    &format!(
                        "pub fn fn_compute_{m:02}_{j:02}(x: i64) -> i64 {{ shared_kernel(x + {j}) }}"
                    ),
                ));
            }
        }
        nodes.push(make_node(
            "pkg_00__inline::fn_no_file",
            "pkg_00__inline",
            "fn_no_file",
            NodeKind::Function,
            "rs",
            None,
            "pub fn fn_no_file()",
            "pub fn fn_no_file() { shared_kernel(0) }",
        ));

        let graph = SemanticGraph::new(nodes);
        let seg = BaseSegment::build(&graph);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = PartitionConfig {
            block_target_bytes: 2048,
            block_max_entries: 16,
            overflow_posting_threshold_bytes: 256,
        };

        let dir_v3 = tmp.path().join("v3");
        let dir_v4 = tmp.path().join("v4");
        let dir_v5 = tmp.path().join("v5");
        fs::create_dir_all(&dir_v3).unwrap();
        fs::create_dir_all(&dir_v4).unwrap();
        fs::create_dir_all(&dir_v5).unwrap();

        let p_v3 = seg.save_to_file_v3(&dir_v3.join(INDEX_FILE_NAME)).unwrap();
        let p_v4 = seg
            .save_to_file_v4_with_config(&dir_v4.join(INDEX_FILE_NAME), cfg)
            .unwrap();
        let p_v5 = seg
            .save_to_file_v5_with_config(&dir_v5.join(INDEX_FILE_NAME), cfg)
            .unwrap();

        assert!(p_v3.file_name().unwrap().to_str().unwrap().ends_with(".v3.bin"));
        assert!(p_v4.file_name().unwrap().to_str().unwrap().ends_with(".v4.bin"));
        assert!(p_v5.file_name().unwrap().to_str().unwrap().ends_with(".v5.bin"));
        assert_eq!(&fs::read(&p_v5).unwrap()[..8], b"KETSSEG5");

        let sz_v4 = fs::metadata(&p_v4).unwrap().len();
        let sz_v5 = fs::metadata(&p_v5).unwrap().len();
        assert!(
            sz_v5 < sz_v4,
            "v5 search segment ({sz_v5} B) must be smaller than v4 ({sz_v4} B)"
        );

        let restricted = CapabilityPolicy {
            allowed_read_modules: vec!["pkg_01/*".to_string()],
            ..CapabilityPolicy::default()
        };
        let policies = [None, Some(&restricted)];
        let queries = vec![
            json!({ "query": "shared_kernel", "limit": 25 }),
            json!({ "query": "fn_compute_07", "limit": 20 }),
            json!({ "query": "shared_kernel", "file": "src/pkg_01/service/handler_07.rs", "limit": 20 }),
            json!({ "query": "shared_kernel", "module": "pkg_02/*", "limit": 20 }),
            json!({ "query": "shared_kernel", "kind": "type", "limit": 20 }),
            json!({ "query": "fn_no_file", "limit": 5 }),
        ];
        let snapshots = BTreeMap::new();

        for dir in [&dir_v3, &dir_v4, &dir_v5] {
            let cache = SearchIndexCache::new(Some(dir.clone()));
            assert_parity_suite(&graph, "F0", &cache, &policies, &queries, &snapshots);
        }

        assert!(
            p_v4.exists(),
            "reading legacy v4 segment must not delete or rewrite it on read-only open"
        );
    }
}
