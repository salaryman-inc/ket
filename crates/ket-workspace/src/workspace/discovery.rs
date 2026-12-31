//! Filtered semantic graph exploration, bounded regex/substring search, and polyglot
//! caller/callee traversal with read-capability enforcement.

use super::read::{
    classify_node_meta_read_access, classify_node_read_access, filter_status_payload_for_policy,
    render_safe_code_for_meta, render_safe_node_code_from_meta, NodeReadAccess,
    RegisteredWitnesses,
};
use super::superposition::format_superpositions_for_mcp;
use super::witness_index::DiscoveredWitnessIndex;
use ket_core::{
    extract_contract_refs, CausalConflict, CounterexampleTrace, EdgeKind, FinalityController,
    FinalityRecord, FinalityState, NodeId, NodeKind, SemanticGraph, SemanticNode,
    SemanticNodeMeta, SuperpositionNode,
};
use ket_crypto::CapabilityPolicy;
use regex_automata::meta::{Builder as RegexBuilder, Config as RegexConfig, Regex};
use regex_automata::util::syntax::Config as SyntaxConfig;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_EXPLORE_LIMIT: usize = 1000;
/// Maximum total graph node count for which a default `ket_status` or `ket_explore` call inlines
/// all `nodes` and `testWitnesses` for small-workspace backwards compatibility.
pub const DEFAULT_STATUS_INLINE_NODE_THRESHOLD: usize = 256;
/// Default page size used by `ket_status` and large-workspace `ket_explore` when pagination is
/// active without an explicit `limit`.
pub const DEFAULT_STATUS_NODE_LIMIT: usize = 100;
/// Maximum page size allowed for paginated `ket_status` responses.
pub const MAX_STATUS_NODE_LIMIT: usize = MAX_EXPLORE_LIMIT;
/// Maximum number of recent items inlined per history-scaled section in default/summary
/// `ket_status` and `ket_explore` responses unless `includeDetails: true` or `section` pagination
/// is requested.
pub const DEFAULT_STATUS_HISTORY_LIMIT: usize = 10;
/// Default page size for `modules` in `ket_explore({ summaryOnly: true })` responses when
/// module summaries are bounded or paginated.
pub const DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT: usize = 50;
const DEFAULT_SEARCH_LIMIT: usize = 50;
const MAX_SEARCH_LIMIT: usize = 200;
const MAX_REGEX_PATTERN_LEN: usize = 1024;
const REGEX_NFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const REGEX_NEST_LIMIT: u32 = 64;
const MAX_CONTEXT_LINES_PER_NODE: usize = 12;
const SNAPSHOT_CURSOR_PREFIX: &str = "snap";
const SNAPSHOT_CURSOR_VERSION: &str = "v1";
const SNAPSHOT_MERKLE_PREFIX_LEN: usize = 32;
const SNAPSHOT_QUERY_HASH_LEN: usize = 16;

/// Snapshot-pinned pagination cursor (`snap:v1:<frontier>:<merkle32>:<query16>:<offset>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotCursor {
    pub(crate) frontier: String,
    pub(crate) merkle_prefix: String,
    pub(crate) query_hash: String,
    pub(crate) offset: usize,
}

impl SnapshotCursor {
    /// Encode a snapshot-pinned cursor string.
    pub(crate) fn encode(&self) -> String {
        format!(
            "{SNAPSHOT_CURSOR_PREFIX}:{SNAPSHOT_CURSOR_VERSION}:{}:{}:{}:{}",
            self.frontier, self.merkle_prefix, self.query_hash, self.offset
        )
    }

    /// Construct a cursor pinned to `frontier`, `merkle_root`, `query_hash`, and `offset`.
    pub(crate) fn new(frontier: &str, merkle_root: &str, query_hash: &str, offset: usize) -> Self {
        Self {
            frontier: frontier.to_owned(),
            merkle_prefix: merkle_root
                .chars()
                .take(SNAPSHOT_MERKLE_PREFIX_LEN)
                .collect(),
            query_hash: query_hash.to_owned(),
            offset,
        }
    }

    /// Parse a snapshot-pinned cursor string, failing closed on any malformed segment.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 6
            || parts[0] != SNAPSHOT_CURSOR_PREFIX
            || parts[1] != SNAPSHOT_CURSOR_VERSION
        {
            return Err(format!(
                "Invalid cursor '{trimmed}': expected 'snap:v1:<frontier>:<merkle>:<query>:<offset>'"
            ));
        }
        let frontier = parts[2];
        let merkle_prefix = parts[3];
        let query_hash = parts[4];
        let offset_str = parts[5];
        if frontier.is_empty()
            || !frontier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "Invalid cursor '{trimmed}': malformed frontier identifier"
            ));
        }
        if merkle_prefix.len() != SNAPSHOT_MERKLE_PREFIX_LEN
            || !merkle_prefix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "Invalid cursor '{trimmed}': malformed snapshot Merkle prefix"
            ));
        }
        if query_hash.len() != SNAPSHOT_QUERY_HASH_LEN
            || !query_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "Invalid cursor '{trimmed}': malformed query fingerprint"
            ));
        }
        let offset = offset_str
            .parse::<usize>()
            .map_err(|_| format!("Invalid cursor '{trimmed}': malformed offset"))?;
        Ok(Self {
            frontier: frontier.to_owned(),
            merkle_prefix: merkle_prefix.to_ascii_lowercase(),
            query_hash: query_hash.to_ascii_lowercase(),
            offset,
        })
    }

    /// Parse an optional `cursor` argument from an MCP tool payload.
    pub(crate) fn parse_optional(args: &Value) -> Result<Option<Self>, String> {
        match args.get("cursor") {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Self::parse(trimmed).map(Some)
                }
            }
            Some(_) => Err("cursor must be a string".to_string()),
        }
    }

    /// Compute the deterministic 16-hex query fingerprint over a canonical JSON payload.
    pub(crate) fn query_hash(fingerprint: &Value) -> String {
        let encoded = serde_json::to_vec(fingerprint).unwrap_or_default();
        let digest = Sha256::digest(&encoded);
        hex::encode(digest)[..SNAPSHOT_QUERY_HASH_LEN].to_string()
    }
}

/// Active or pinned historical snapshot resolved for a paginated query.
pub(crate) struct ResolvedSnapshot<'a> {
    pub(crate) frontier: String,
    pub(crate) graph: &'a SemanticGraph,
    pub(crate) merkle_root: String,
    pub(crate) pinned_snapshot: bool,
    pub(crate) offset: usize,
}

/// Validate a snapshot-pinned cursor against the live Frontier and optional historical snapshot
/// store, returning either the resolved snapshot, a structured `stale_cursor` reply, or an error.
pub(crate) fn resolve_snapshot_for_cursor<'a, F>(
    tool: &str,
    live_frontier: &str,
    live_graph: &'a SemanticGraph,
    cursor: Option<&SnapshotCursor>,
    expected_query_hash: &str,
    pin_snapshot: bool,
    lookup_snapshot: F,
) -> Result<Result<ResolvedSnapshot<'a>, Value>, String>
where
    F: Fn(&str) -> Option<&'a SemanticGraph>,
{
    let live_merkle = live_graph.merkle_root_hex();
    let Some(c) = cursor else {
        return Ok(Ok(ResolvedSnapshot {
            frontier: live_frontier.to_owned(),
            graph: live_graph,
            merkle_root: live_merkle,
            pinned_snapshot: false,
            offset: 0,
        }));
    };
    if c.query_hash != expected_query_hash {
        return Err(format!(
            "Invalid {tool} cursor: query parameters do not match the cursor's original query"
        ));
    }
    if c.frontier == live_frontier
        && live_merkle
            .to_ascii_lowercase()
            .starts_with(c.merkle_prefix.as_str())
    {
        return Ok(Ok(ResolvedSnapshot {
            frontier: live_frontier.to_owned(),
            graph: live_graph,
            merkle_root: live_merkle,
            pinned_snapshot: false,
            offset: c.offset,
        }));
    }
    if pin_snapshot {
        if let Some(hist_graph) = lookup_snapshot(&c.frontier) {
            let hist_merkle = hist_graph.merkle_root_hex();
            if hist_merkle
                .to_ascii_lowercase()
                .starts_with(c.merkle_prefix.as_str())
            {
                return Ok(Ok(ResolvedSnapshot {
                    frontier: c.frontier.clone(),
                    graph: hist_graph,
                    merkle_root: hist_merkle,
                    pinned_snapshot: true,
                    offset: c.offset,
                }));
            }
        }
        return Ok(Err(json!({
            "ok": false,
            "status": "stale_cursor",
            "staleCursor": true,
            "cursorFrontier": c.frontier,
            "currentFrontier": live_frontier,
            "reason": format!(
                "Cursor snapshot {} is no longer available or diverged from its recorded Merkle root (active frontier is {}); restart {tool} from the current frontier",
                c.frontier, live_frontier
            ),
        })));
    }
    Ok(Err(json!({
        "ok": false,
        "status": "stale_cursor",
        "staleCursor": true,
        "cursorFrontier": c.frontier,
        "currentFrontier": live_frontier,
        "reason": format!(
            "Cursor frontier {} is stale (active frontier is {}); restart {tool} from the current frontier or pass pinSnapshot: true to continue reading snapshot {}",
            c.frontier, live_frontier, c.frontier
        ),
    })))
}

#[derive(Default)]
struct ModuleSummaryBucket {
    files: BTreeSet<String>,
    node_count: usize,
    by_kind: BTreeMap<&'static str, usize>,
}

/// Directed semantic or polyglot-bridged reference link between two nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReferenceLink {
    pub(crate) node_id: NodeId,
    pub(crate) edge_kinds: BTreeSet<String>,
    pub(crate) via_resource: Option<NodeId>,
}

pub(crate) fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    normalized
}

/// Derive the canonical workspace-relative file path for lightweight `meta`.
pub(crate) fn effective_file_path_meta(meta: &SemanticNodeMeta) -> Option<String> {
    meta.effective_file_path()
}

/// Derive the canonical workspace-relative file path for `node`, falling back to its module
/// projection path when `file_path` is unset on a code node.
pub fn effective_file_path(node: &SemanticNode) -> Option<String> {
    ket_core::effective_file_path_for_node(node)
}

pub const fn node_kind_str(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Function => "function",
        NodeKind::Type => "type",
        NodeKind::Const => "const",
        NodeKind::Class => "class",
        NodeKind::Statement => "statement",
        NodeKind::Asset => "asset",
        NodeKind::DbTable => "db_table",
        NodeKind::DbColumn => "db_column",
        NodeKind::DbMigration => "db_migration",
        NodeKind::HttpRoute => "http_route",
        NodeKind::TauriCommand => "tauri_command",
        NodeKind::GraphQlType => "graph_ql_type",
        NodeKind::GraphQlOperation => "graph_ql_operation",
        NodeKind::EnvVar => "env_var",
        NodeKind::PackageDep => "package_dep",
        NodeKind::Secret => "secret",
        NodeKind::ResourceDocument => "resource_document",
        NodeKind::ResourceEntry => "resource_entry",
        NodeKind::ResourceSchema => "resource_schema",
        NodeKind::Heading => "heading",
        NodeKind::Section => "section",
        NodeKind::CodeBlock => "code_block",
    }
}

pub(crate) const fn edge_kind_str(kind: &EdgeKind) -> &'static str {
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

fn glob_match_flat(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn glob_match_path_segments(pattern_segs: &[&str], text_segs: &[&str]) -> bool {
    let m = pattern_segs.len();
    let n = text_segs.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for p_seg in pattern_segs {
        curr.fill(false);
        if *p_seg == "**" {
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=n {
                if prev[j - 1] && glob_match_flat(p_seg, text_segs[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let _ = m;
    prev[n]
}

/// Match `module` against a glob or prefix filter (normalizing `/` and `::` to `__`).
pub(crate) fn matches_module_filter(pattern: &str, module: &str) -> bool {
    let pat_raw = pattern.trim();
    if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
        return true;
    }
    let pat_slash = pat_raw.replace("::", "/").replace("__", "/");
    let mod_slash = module.replace("__", "/");

    if pat_raw.contains('*') || pat_raw.contains('?') {
        if pat_slash.contains('/') {
            let p_segs: Vec<&str> = pat_slash.split('/').filter(|s| !s.is_empty()).collect();
            let m_segs: Vec<&str> = mod_slash.split('/').filter(|s| !s.is_empty()).collect();
            if glob_match_path_segments(&p_segs, &m_segs) {
                return true;
            }
        }
        return glob_match_flat(pat_raw, module) || glob_match_flat(&pat_slash, &mod_slash);
    }

    let trimmed = pat_slash.trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    mod_slash == trimmed || mod_slash.starts_with(&format!("{trimmed}/"))
}

/// Match an optional file path against a glob or path-prefix filter.
pub(crate) fn matches_file_filter(pattern: &str, file_path: Option<&str>) -> bool {
    let pat_raw = normalize_rel_path(pattern);
    if pat_raw.is_empty() || pat_raw == "*" || pat_raw == "**" {
        return true;
    }
    let Some(candidate_raw) = file_path else {
        return false;
    };
    let candidate = normalize_rel_path(candidate_raw);

    if pat_raw.contains('*') || pat_raw.contains('?') {
        if pat_raw.contains('/') {
            let p_segs: Vec<&str> = pat_raw.split('/').filter(|s| !s.is_empty()).collect();
            let c_segs: Vec<&str> = candidate.split('/').filter(|s| !s.is_empty()).collect();
            return glob_match_path_segments(&p_segs, &c_segs);
        }
        let base = candidate.rsplit('/').next().unwrap_or(&candidate);
        return glob_match_flat(&pat_raw, &candidate) || glob_match_flat(&pat_raw, base);
    }

    let trimmed = pat_raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    if pat_raw.ends_with('/') {
        return candidate.starts_with(&format!("{trimmed}/"));
    }
    candidate == trimmed || candidate.starts_with(&format!("{trimmed}/"))
}

fn is_test_file_path(fp: &str) -> bool {
    let lower_fp = fp.to_ascii_lowercase();
    let file_name = lower_fp.rsplit('/').next().unwrap_or(&lower_fp);
    lower_fp.contains("/tests/")
        || lower_fp.starts_with("tests/")
        || lower_fp.contains("/__tests__/")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.starts_with("test_")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.ts")
}

pub(crate) fn is_test_node_meta(meta: &SemanticNodeMeta) -> bool {
    if meta
        .contract
        .behavior_tags
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case("test"))
    {
        return true;
    }
    let lower_name = meta.name.to_ascii_lowercase();
    if lower_name.starts_with("test_") || lower_name.ends_with("_test") {
        return true;
    }
    if meta.body_has_test_attr {
        return true;
    }
    effective_file_path_meta(meta).is_some_and(|fp| is_test_file_path(&fp))
}

pub(crate) fn is_test_node(node: &SemanticNode) -> bool {
    if node
        .contract
        .behavior_tags
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case("test"))
    {
        return true;
    }
    let lower_name = node.name.to_ascii_lowercase();
    if lower_name.starts_with("test_") || lower_name.ends_with("_test") {
        return true;
    }
    if node.body.contains("#[test]") || node.body.contains("#[tokio::test]") {
        return true;
    }
    effective_file_path(node).is_some_and(|fp| is_test_file_path(&fp))
}

pub(crate) fn signature_has_keyword(signature: &str, keyword: &str) -> bool {
    signature
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == keyword)
}

/// Match lightweight `meta` against a single or comma-separated kind filter without decoding body.
pub(crate) fn matches_kind_filter_meta(filter: &str, meta: &SemanticNodeMeta) -> bool {
    let kind_name = node_kind_str(&meta.kind);
    for raw_part in filter.split(',') {
        let part = raw_part.trim().to_ascii_lowercase();
        if part.is_empty() {
            continue;
        }
        if part == kind_name {
            return true;
        }
        let matched = match part.as_str() {
            "fn" | "func" => meta.kind == NodeKind::Function,
            "var" | "constant" => meta.kind == NodeKind::Const,
            "struct" => {
                meta.kind == NodeKind::Type
                    && signature_has_keyword(&meta.contract.signature, "struct")
            }
            "enum" => {
                meta.kind == NodeKind::Type
                    && signature_has_keyword(&meta.contract.signature, "enum")
            }
            "interface" => {
                meta.kind == NodeKind::Type
                    && signature_has_keyword(&meta.contract.signature, "interface")
            }
            "trait" => {
                meta.kind == NodeKind::Type
                    && signature_has_keyword(&meta.contract.signature, "trait")
            }
            "graphql_type" => meta.kind == NodeKind::GraphQlType,
            "graphql_operation" => meta.kind == NodeKind::GraphQlOperation,
            "resource" => meta.kind.is_resource_semantic() || meta.kind.is_polyglot_resource(),
            "polyglot" => meta.kind.is_polyglot_resource(),
            "test" => is_test_node_meta(meta),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// Match `node` against a single or comma-separated kind filter (including friendly aliases such
/// as `struct`, `enum`, `interface`, `trait`, `test`, `resource`, and `polyglot`).
pub(crate) fn matches_kind_filter(filter: &str, node: &SemanticNode) -> bool {
    let kind_name = node_kind_str(&node.kind);
    for raw_part in filter.split(',') {
        let part = raw_part.trim().to_ascii_lowercase();
        if part.is_empty() {
            continue;
        }
        if part == kind_name {
            return true;
        }
        let matched = match part.as_str() {
            "fn" | "func" => node.kind == NodeKind::Function,
            "var" | "constant" => node.kind == NodeKind::Const,
            "struct" => {
                node.kind == NodeKind::Type
                    && signature_has_keyword(&node.contract.signature, "struct")
            }
            "enum" => {
                node.kind == NodeKind::Type
                    && signature_has_keyword(&node.contract.signature, "enum")
            }
            "interface" => {
                node.kind == NodeKind::Type
                    && signature_has_keyword(&node.contract.signature, "interface")
            }
            "trait" => {
                node.kind == NodeKind::Type
                    && signature_has_keyword(&node.contract.signature, "trait")
            }
            "graphql_type" => node.kind == NodeKind::GraphQlType,
            "graphql_operation" => node.kind == NodeKind::GraphQlOperation,
            "resource" => node.kind.is_resource_semantic() || node.kind.is_polyglot_resource(),
            "polyglot" => node.kind.is_polyglot_resource(),
            "test" => is_test_node(node),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

fn matches_explore_query_meta(query_lower: &str, node: &SemanticNodeMeta) -> bool {
    if node.name.to_ascii_lowercase().contains(query_lower)
        || node.id.to_ascii_lowercase().contains(query_lower)
        || node.module.to_ascii_lowercase().contains(query_lower)
        || format!("{}::{}", node.module, node.name)
            .to_ascii_lowercase()
            .contains(query_lower)
        || node
            .contract
            .signature
            .to_ascii_lowercase()
            .contains(query_lower)
    {
        return true;
    }
    effective_file_path_meta(node).is_some_and(|fp| fp.to_ascii_lowercase().contains(query_lower))
}

fn node_explore_entry_meta(node: &SemanticNodeMeta, access: NodeReadAccess) -> Value {
    let mut item = json!({
        "id": node.id,
        "symbol": format!("{}::{}", node.module, node.name),
        "module": node.module,
        "name": node.name,
        "kind": node.kind,
        "language": node.language,
        "filePath": effective_file_path_meta(node),
        "signature": node.contract.signature,
    });
    if access == NodeReadAccess::ContractStub {
        item["redacted"] = json!(true);
        item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
    } else if access == NodeReadAccess::RedactedSecret || node.is_confidential() {
        item["redacted"] = json!(true);
        if node.is_confidential() {
            item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
        }
    }
    item
}

fn node_list_entry_meta(node: &SemanticNodeMeta, access: NodeReadAccess) -> Value {
    let mut item = json!({
        "id": node.id,
        "module": node.module,
        "name": node.name,
        "kind": node.kind,
        "language": node.language,
        "signature": node.contract.signature,
    });
    if access == NodeReadAccess::ContractStub {
        item["redacted"] = json!(true);
        item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
    } else if access == NodeReadAccess::RedactedSecret || node.is_confidential() {
        item["redacted"] = json!(true);
        if node.is_confidential() {
            item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
        }
    }
    item
}

pub(crate) fn parse_positive_limit(args: &Value, max: usize) -> Result<Option<usize>, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "limit must be a positive integer".to_string())?;
            if n == 0 {
                return Err("limit must be at least 1".to_string());
            }
            Ok(Some((n as usize).min(max)))
        }
    }
}

pub(crate) fn parse_cursor(args: &Value) -> Result<Option<usize>, String> {
    match args.get("cursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let num_str = trimmed.strip_prefix("offset:").unwrap_or(trimmed);
            let parsed = num_str
                .parse::<usize>()
                .map_err(|_| format!("Invalid cursor '{trimmed}': expected 'offset:<n>'"))?;
            Ok(Some(parsed))
        }
        Some(_) => Err("cursor must be a string".to_string()),
    }
}

/// Returns `true` when `args` specifies any `ket_status` mode, section, detail, pagination, or
/// rendering option that differs from the cached default anonymous status response.
pub fn has_status_options(args: &Value) -> bool {
    !args["summaryOnly"].is_null()
        || !args["includeNodes"].is_null()
        || !args["includeDetails"].is_null()
        || !args["section"].is_null()
        || !args["limit"].is_null()
        || !args["cursor"].is_null()
        || args["raw"].as_bool().unwrap_or(false)
}

/// Borrowed workspace state for bounded, capability-filtered `ket_status` evaluation.
#[derive(Debug)]
pub struct DirectStatusInput<'a> {
    pub frontier: &'a str,
    pub graph: &'a SemanticGraph,
    pub pending_patch_ids: &'a [String],
    pub quarantined_patches: &'a Value,
    pub active_superpositions: &'a [SuperpositionNode],
    pub active_causal_conflicts: &'a [CausalConflict],
    pub log_integrity: &'a Value,
    pub finality: &'a FinalityController,
    pub secret_audit: Option<&'a Value>,
    pub registered_witnesses: RegisteredWitnesses<'a>,
    pub discovered_witnesses: Option<&'a DiscoveredWitnessIndex>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusSection {
    Nodes,
    Finality,
    Counterexamples,
    PendingPatches,
    QuarantinedPatches,
    ActiveSuperpositions,
    ActiveCausalConflicts,
    RegisteredWitnesses,
    TestWitnesses,
    SecretAudit,
    SecretLifecycle,
}

impl StatusSection {
    fn parse_optional(args: &Value) -> Result<Option<Self>, String> {
        match args.get("section") {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Ok(None);
                }
                match trimmed {
                    "nodes" => Ok(Some(Self::Nodes)),
                    "finality" => Ok(Some(Self::Finality)),
                    "counterexamples" => Ok(Some(Self::Counterexamples)),
                    "pendingPatches" => Ok(Some(Self::PendingPatches)),
                    "quarantinedPatches" => Ok(Some(Self::QuarantinedPatches)),
                    "activeSuperpositions" => Ok(Some(Self::ActiveSuperpositions)),
                    "activeCausalConflicts" => Ok(Some(Self::ActiveCausalConflicts)),
                    "registeredWitnesses" => Ok(Some(Self::RegisteredWitnesses)),
                    "testWitnesses" => Ok(Some(Self::TestWitnesses)),
                    "secretAudit" => Ok(Some(Self::SecretAudit)),
                    "secretLifecycle" => Ok(Some(Self::SecretLifecycle)),
                    other => Err(format!(
                        "Invalid ket_status section '{other}': expected one of nodes, finality, counterexamples, pendingPatches, quarantinedPatches, activeSuperpositions, activeCausalConflicts, registeredWitnesses, testWitnesses, secretAudit, secretLifecycle"
                    )),
                }
            }
            Some(_) => Err("section must be a string".to_string()),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Nodes => "nodes",
            Self::Finality => "finality",
            Self::Counterexamples => "counterexamples",
            Self::PendingPatches => "pendingPatches",
            Self::QuarantinedPatches => "quarantinedPatches",
            Self::ActiveSuperpositions => "activeSuperpositions",
            Self::ActiveCausalConflicts => "activeCausalConflicts",
            Self::RegisteredWitnesses => "registeredWitnesses",
            Self::TestWitnesses => "testWitnesses",
            Self::SecretAudit => "secretAudit",
            Self::SecretLifecycle => "secretLifecycle",
        }
    }
}

enum StatusMode {
    Summary,
    Paginated { offset: usize, page_limit: usize },
    InlineSmall,
    Section {
        section: StatusSection,
        offset: usize,
        page_limit: usize,
    },
}

struct ResolvedStatusArgs {
    mode: StatusMode,
    include_details: bool,
    raw_superpositions: bool,
}

struct StatusVisibilitySummary {
    all_modules: Vec<String>,
    visible_node_count: usize,
    visible_module_count: usize,
    visible_asset_count: usize,
    any_node_denied: bool,
    acl_filtered: bool,
    special_denied_by_module: BTreeMap<String, BTreeSet<NodeId>>,
    special_allowed_by_module: BTreeMap<String, Vec<Arc<SemanticNodeMeta>>>,
}

pub(crate) fn parse_optional_bool(args: &Value, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn resolve_status_args(total_graph_nodes: usize, args: &Value) -> Result<ResolvedStatusArgs, String> {
    let summary_only = parse_optional_bool(args, "summaryOnly")?;
    let include_nodes = parse_optional_bool(args, "includeNodes")?;
    let include_details = parse_optional_bool(args, "includeDetails")?;
    let section = StatusSection::parse_optional(args)?;
    let limit = parse_positive_limit(args, MAX_STATUS_NODE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let raw_superpositions = parse_optional_bool(args, "raw")?.unwrap_or(false);

    if summary_only == Some(true)
        && (include_nodes == Some(true)
            || include_details == Some(true)
            || section.is_some()
            || limit.is_some()
            || cursor.is_some())
    {
        return Err(
            "summaryOnly: true cannot be combined with includeNodes, includeDetails, section, limit, or cursor"
                .to_string(),
        );
    }
    if include_nodes == Some(false)
        && (section == Some(StatusSection::Nodes)
            || (section.is_none() && (limit.is_some() || cursor.is_some())))
    {
        return Err("includeNodes: false cannot be combined with node pagination".to_string());
    }
    if let Some(sec) = section {
        if sec != StatusSection::Nodes && include_nodes == Some(true) {
            return Err(format!(
                "includeNodes: true cannot be combined with section '{}'",
                sec.as_str()
            ));
        }
        if sec != StatusSection::Nodes {
            return Ok(ResolvedStatusArgs {
                mode: StatusMode::Section {
                    section: sec,
                    offset: cursor.unwrap_or(0),
                    page_limit: limit.unwrap_or(DEFAULT_STATUS_NODE_LIMIT),
                },
                include_details: include_details.unwrap_or(true),
                raw_superpositions,
            });
        }
    }

    let mode = if summary_only == Some(true) || include_nodes == Some(false) {
        StatusMode::Summary
    } else if section == Some(StatusSection::Nodes)
        || include_nodes == Some(true)
        || limit.is_some()
        || cursor.is_some()
        || (summary_only == Some(false)
            && total_graph_nodes > DEFAULT_STATUS_INLINE_NODE_THRESHOLD)
    {
        StatusMode::Paginated {
            offset: cursor.unwrap_or(0),
            page_limit: limit.unwrap_or(DEFAULT_STATUS_NODE_LIMIT),
        }
    } else if total_graph_nodes > DEFAULT_STATUS_INLINE_NODE_THRESHOLD {
        StatusMode::Summary
    } else {
        StatusMode::InlineSmall
    };

    Ok(ResolvedStatusArgs {
        mode,
        include_details: include_details.unwrap_or(false),
        raw_superpositions,
    })
}

fn parse_patch_seq(patch_id: &str) -> Option<u64> {
    let rest = patch_id.strip_prefix("p_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u64>().ok()
}

fn cmp_patch_recency_desc(a: &str, b: &str) -> std::cmp::Ordering {
    parse_patch_seq(b)
        .cmp(&parse_patch_seq(a))
        .then_with(|| b.cmp(a))
}

fn tail_slice<T>(items: &[T], max: usize) -> (&[T], bool) {
    if items.len() > max {
        (&items[items.len() - max..], true)
    } else {
        (items, false)
    }
}

fn head_slice<T>(items: &[T], max: usize) -> (&[T], bool) {
    if items.len() > max {
        (&items[..max], true)
    } else {
        (items, false)
    }
}

pub(crate) fn paginate_slice<T>(
    items: &[T],
    offset: usize,
    page_limit: usize,
) -> (&[T], bool, Option<String>) {
    let start = offset.min(items.len());
    let end = start.saturating_add(page_limit).min(items.len());
    let slice = &items[start..end];
    let truncated = end < items.len();
    let next_cursor = truncated.then(|| format!("offset:{end}"));
    (slice, truncated, next_cursor)
}

fn counterexample_visible(
    ce: &CounterexampleTrace,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    if ce.target_nodes.is_empty() || (policy.is_none() && !graph.has_restricted_nodes()) {
        return true;
    }
    !ce.target_nodes.iter().any(|tid| {
        graph.get_node_meta(tid).is_some_and(|n| {
            classify_node_meta_read_access(&n, policy) == NodeReadAccess::Denied
        })
    })
}

fn superposition_visible(
    sup: &SuperpositionNode,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    if policy.is_none() && !graph.has_restricted_nodes() && !sup.base.is_confidential() {
        return true;
    }
    let access = match graph.get_node_meta(&sup.node_id) {
        Some(meta) => classify_node_meta_read_access(&meta, policy),
        None => classify_node_read_access(&sup.base, policy),
    };
    access != NodeReadAccess::Denied
}

fn sorted_finality_entries(
    finality: &FinalityController,
) -> (Vec<(&String, &FinalityRecord)>, Value) {
    let mut tentative = 0usize;
    let mut settled = 0usize;
    let mut excised = 0usize;
    let mut rolled_back = 0usize;
    let mut entries: Vec<(&String, &FinalityRecord)> = finality.records.iter().collect();
    for (_, rec) in &entries {
        match rec.state {
            FinalityState::Tentative => tentative += 1,
            FinalityState::Settled => settled += 1,
            FinalityState::Excised => excised += 1,
            FinalityState::RolledBack => rolled_back += 1,
        }
    }
    entries.sort_by(|(a_id, a_rec), (b_id, b_rec)| {
        let a_tentative = a_rec.state == FinalityState::Tentative;
        let b_tentative = b_rec.state == FinalityState::Tentative;
        b_tentative
            .cmp(&a_tentative)
            .then_with(|| cmp_patch_recency_desc(a_id, b_id))
    });
    let by_state = json!({
        "tentative": tentative,
        "settled": settled,
        "excised": excised,
        "rolledBack": rolled_back,
    });
    (entries, by_state)
}

fn serialize_finality_record(
    rec: &FinalityRecord,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    acl_filtered: &mut bool,
) -> Value {
    if let Some(ref ce) = rec.counterexample {
        if !counterexample_visible(ce, graph, policy) {
            if policy.is_some() {
                *acl_filtered = true;
            }
            let mut stripped = rec.clone();
            stripped.counterexample = None;
            return json!(stripped);
        }
    }
    json!(rec)
}

fn sorted_visible_counterexamples<'a>(
    finality: &'a FinalityController,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> (Vec<(&'a String, &'a CounterexampleTrace)>, bool) {
    let mut entries = Vec::new();
    let mut acl_filtered = false;
    for (pid, rec) in &finality.records {
        if let Some(ref ce) = rec.counterexample {
            if counterexample_visible(ce, graph, policy) {
                entries.push((pid, ce));
            } else if policy.is_some() {
                acl_filtered = true;
            }
        }
    }
    entries.sort_by(|(a, _), (b, _)| cmp_patch_recency_desc(a, b));
    (entries, acl_filtered)
}

fn compact_lifecycle_event(event: &Value) -> (Value, bool) {
    let mut compact = event.clone();
    let mut omitted = false;
    if let Some(obj) = compact.as_object_mut() {
        if let Some(sig) = obj.remove("signature") {
            if sig.as_str().is_some_and(|s| !s.is_empty()) {
                obj.insert("signatureOmitted".to_string(), json!(true));
                omitted = true;
            }
        }
    }
    (compact, omitted)
}

/// Merge additional diagnostic counterexamples into a `ket_status` or `ket_explore` payload.
///
/// Supports blocked local landing traces (such as `.ket/recovery/blocked-landings.json`) without
/// losing diagnostics or breaking default bounds. Newly merged entries are prioritized ahead of
/// older finality counterexamples when trimming to [`DEFAULT_STATUS_HISTORY_LIMIT`].
pub fn merge_status_counterexamples(
    status: &mut Value,
    extra: impl IntoIterator<Item = (String, CounterexampleTrace)>,
    include_all: bool,
) {
    let is_section_call = status.get("section").is_some();
    let Some(map) = status
        .get_mut("counterexamples")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let mut new_ids: BTreeSet<String> = BTreeSet::new();
    for (patch_id, trace) in extra {
        if !map.contains_key(&patch_id) {
            map.insert(patch_id.clone(), json!(trace));
            new_ids.insert(patch_id);
        }
    }
    if new_ids.is_empty() {
        return;
    }
    let added = new_ids.len();
    let trimmed = if !include_all && !is_section_call && map.len() > DEFAULT_STATUS_HISTORY_LIMIT {
        let mut keys: Vec<String> = map.keys().cloned().collect();
        keys.sort_by(|a, b| {
            let a_new = new_ids.contains(a);
            let b_new = new_ids.contains(b);
            b_new
                .cmp(&a_new)
                .then_with(|| cmp_patch_recency_desc(a, b))
        });
        let keep_cap =
            DEFAULT_STATUS_HISTORY_LIMIT.max(new_ids.len().min(DEFAULT_STATUS_HISTORY_LIMIT));
        let keep: BTreeSet<String> = keys.into_iter().take(keep_cap).collect();
        map.retain(|k, _| keep.contains(k));
        true
    } else {
        false
    };
    let updated_len = map.len();
    if let Some(obj) = status.as_object_mut() {
        let prev_total = obj
            .get("counterexampleCount")
            .and_then(Value::as_u64)
            .map_or_else(|| updated_len.saturating_sub(added), |n| n as usize);
        let new_total = prev_total.saturating_add(added).max(updated_len);
        obj.insert("counterexampleCount".to_string(), json!(new_total));
        if trimmed || new_total > updated_len {
            obj.insert("counterexamplesTruncated".to_string(), json!(true));
            if !is_section_call {
                obj.insert("historyTruncated".to_string(), json!(true));
            }
        }
    }
}

fn compute_status_visibility_summary(
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> StatusVisibilitySummary {
    let mut special_ids = graph.restricted_node_ids();
    special_ids.extend(graph.secret_node_ids());

    let mut special_denied_by_module: BTreeMap<String, BTreeSet<NodeId>> = BTreeMap::new();
    let mut special_allowed_by_module: BTreeMap<String, Vec<Arc<SemanticNodeMeta>>> =
        BTreeMap::new();
    let mut total_special_denied = 0usize;
    let mut any_node_denied = false;
    let mut acl_filtered = false;

    for id in special_ids {
        let Some(meta) = graph.get_node_meta(&id) else {
            continue;
        };
        let access = classify_node_meta_read_access(&meta, policy);
        if access == NodeReadAccess::Denied {
            any_node_denied = true;
            if policy.is_some() {
                acl_filtered = true;
            }
            total_special_denied += 1;
            special_denied_by_module
                .entry(meta.module.to_string())
                .or_default()
                .insert(id);
        } else {
            special_allowed_by_module
                .entry(meta.module.to_string())
                .or_default()
                .push(meta);
        }
    }

    let all_modules = graph.get_modules();
    let allows_all_modules = policy.is_none_or(|p| p.allowed_read_modules.iter().any(|m| m == "*"));

    let (visible_node_count, visible_module_count, visible_asset_count) = if allows_all_modules {
        let visible_nodes = graph.nodes.len().saturating_sub(total_special_denied);
        let visible_assets = if all_modules
            .binary_search_by(|m| m.as_str().cmp("__assets__"))
            .is_ok()
        {
            let total_assets = graph.module_node_count("__assets__");
            let denied_assets = special_denied_by_module
                .get("__assets__")
                .map_or(0, BTreeSet::len);
            total_assets.saturating_sub(denied_assets)
        } else {
            0
        };
        let mut visible_modules = 0usize;
        for module in &all_modules {
            if module == "__assets__" {
                continue;
            }
            if let Some(denied) = special_denied_by_module.get(module) {
                if graph.module_node_count(module) > denied.len() {
                    visible_modules += 1;
                }
            } else {
                visible_modules += 1;
            }
        }
        (visible_nodes, visible_modules, visible_assets)
    } else if let Some(pol) = policy {
        let mut visible_nodes = 0usize;
        let mut visible_modules = 0usize;
        let mut visible_assets = 0usize;
        for module in &all_modules {
            if pol.allows_read_module(module) {
                let total_in_mod = graph.module_node_count(module);
                let denied_in_mod = special_denied_by_module
                    .get(module)
                    .map_or(0, BTreeSet::len);
                let visible_in_mod = total_in_mod.saturating_sub(denied_in_mod);
                visible_nodes += visible_in_mod;
                if module == "__assets__" {
                    visible_assets = visible_in_mod;
                } else if visible_in_mod > 0 {
                    visible_modules += 1;
                }
            } else {
                let allowed_special = special_allowed_by_module
                    .get(module)
                    .map_or(0, Vec::len);
                visible_nodes += allowed_special;
                if module == "__assets__" {
                    visible_assets = allowed_special;
                } else if allowed_special > 0 {
                    visible_modules += 1;
                }
                if allowed_special == 0 || graph.module_node_count(module) > allowed_special {
                    any_node_denied = true;
                    acl_filtered = true;
                }
            }
        }
        (visible_nodes, visible_modules, visible_assets)
    } else {
        (0, 0, 0)
    };

    StatusVisibilitySummary {
        all_modules,
        visible_node_count,
        visible_module_count,
        visible_asset_count,
        any_node_denied,
        acl_filtered,
        special_denied_by_module,
        special_allowed_by_module,
    }
}

fn collect_node_page_with<F>(
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    vis: &StatusVisibilitySummary,
    offset: usize,
    page_limit: usize,
    format_entry: F,
) -> Vec<Value>
where
    F: Fn(&SemanticNodeMeta, NodeReadAccess) -> Value,
{
    if page_limit == 0 || offset >= vis.visible_node_count {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(page_limit.min(vis.visible_node_count - offset));
    let mut skipped = 0usize;

    for module in &vis.all_modules {
        if out.len() >= page_limit {
            break;
        }
        let module_allowed = policy.is_none_or(|p| p.allows_read_module(module));
        if module_allowed {
            let denied = vis.special_denied_by_module.get(module);
            let denied_len = denied.map_or(0, BTreeSet::len);
            let mod_count = graph.module_node_count(module);
            let visible_in_mod = mod_count.saturating_sub(denied_len);
            if skipped.saturating_add(visible_in_mod) <= offset {
                skipped += visible_in_mod;
                continue;
            }
            let local_offset = offset.saturating_sub(skipped);
            skipped += visible_in_mod;
            let ids = graph.get_node_ids_by_module(module);
            let mut seen_visible = 0usize;
            for id in ids {
                if denied.is_some_and(|set| set.contains(&id)) {
                    continue;
                }
                if seen_visible < local_offset {
                    seen_visible += 1;
                    continue;
                }
                if let Some(meta) = graph.get_node_meta(&id) {
                    let access = classify_node_meta_read_access(&meta, policy);
                    if access != NodeReadAccess::Denied {
                        out.push(format_entry(&meta, access));
                        if out.len() >= page_limit {
                            break;
                        }
                    }
                }
            }
        } else if let Some(allowed_metas) = vis.special_allowed_by_module.get(module) {
            let visible_in_mod = allowed_metas.len();
            if skipped.saturating_add(visible_in_mod) <= offset {
                skipped += visible_in_mod;
                continue;
            }
            let local_offset = offset.saturating_sub(skipped);
            skipped += visible_in_mod;
            for meta in allowed_metas.iter().skip(local_offset) {
                let access = classify_node_meta_read_access(meta, policy);
                if access != NodeReadAccess::Denied {
                    out.push(format_entry(meta, access));
                    if out.len() >= page_limit {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn collect_status_node_page(
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    vis: &StatusVisibilitySummary,
    offset: usize,
    page_limit: usize,
) -> Vec<Value> {
    collect_node_page_with(
        graph,
        policy,
        vis,
        offset,
        page_limit,
        node_explore_entry_meta,
    )
}

/// Build a bounded, capability-filtered `ket_list_nodes` response using O(limit) module-indexed
/// lightweight metadata lookups without decoding heavy node bodies.
///
/// Small workspaces (`<= DEFAULT_STATUS_INLINE_NODE_THRESHOLD` visible nodes) preserve inline
/// full-list compatibility when `limit` is omitted; larger workspaces default to a bounded
/// `DEFAULT_STATUS_NODE_LIMIT` page with `defaultPaged: true`, `truncated: true`, and `nextCursor`.
pub fn build_list_nodes_response(
    graph: &SemanticGraph,
    frontier: &str,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let limit = parse_positive_limit(args, MAX_EXPLORE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let vis = compute_status_visibility_summary(graph, policy);
    let total_matching = vis.visible_node_count;
    let offset = cursor.unwrap_or(0);
    let default_paged = limit.is_none() && total_matching > DEFAULT_STATUS_INLINE_NODE_THRESHOLD;
    let page_limit = limit.unwrap_or_else(|| {
        if default_paged {
            DEFAULT_STATUS_NODE_LIMIT
        } else {
            total_matching.max(1)
        }
    });
    let page_nodes =
        collect_node_page_with(graph, policy, &vis, offset, page_limit, node_list_entry_meta);
    let returned = page_nodes.len();
    let truncated = offset.saturating_add(returned) < total_matching;
    let next_cursor = truncated.then(|| format!("offset:{}", offset + returned));

    let mut out = json!({
        "ok": true,
        "frontier": frontier,
        "inlineNodeThreshold": DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
        "nodeCount": returned,
        "returnedNodeCount": returned,
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "nodes": page_nodes,
    });
    if default_paged {
        out["defaultPaged"] = json!(true);
    }
    if vis.acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Build a bounded, capability-filtered `ket://superpositions` MCP resource payload.
///
/// Filters active superpositions via lightweight metadata before formatting and filters active
/// causal conflicts against `policy`. Returns at most [`DEFAULT_STATUS_HISTORY_LIMIT`] newest
/// entries per section by default unless `includeDetails: true` or explicit `limit`/`cursor`
/// pagination (optionally scoped by `section: "activeSuperpositions" | "activeCausalConflicts"`)
/// is supplied.
pub fn build_superpositions_resource_response(
    frontier: &str,
    graph: &SemanticGraph,
    active_superpositions: &[SuperpositionNode],
    active_causal_conflicts: &[CausalConflict],
    finality: &FinalityController,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let limit = parse_positive_limit(args, MAX_STATUS_NODE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let include_details = parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let raw = parse_optional_bool(args, "raw")?.unwrap_or(false);
    let section = match args.get("section") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match s.trim() {
            "" => None,
            "activeSuperpositions" => Some("activeSuperpositions"),
            "activeCausalConflicts" => Some("activeCausalConflicts"),
            other => {
                return Err(format!(
                    "Unknown section '{other}': expected 'activeSuperpositions' or 'activeCausalConflicts'"
                ));
            }
        },
        Some(_) => return Err("section must be a string".to_string()),
    };

    let mut visible_sups: Vec<&SuperpositionNode> = active_superpositions
        .iter()
        .filter(|sup| superposition_visible(sup, graph, policy))
        .collect();
    let mut acl_filtered = visible_sups.len() < active_superpositions.len() && policy.is_some();
    visible_sups.reverse();

    let mut visible_conflicts: Vec<Value> = active_causal_conflicts
        .iter()
        .filter(|c| {
            let allowed = causal_conflict_allowed(c, graph, policy);
            if !allowed && policy.is_some() {
                acl_filtered = true;
            }
            allowed
        })
        .map(|c| json!(c))
        .collect();
    visible_conflicts.reverse();

    let offset = cursor.unwrap_or(0);
    let total_sups = visible_sups.len();
    let total_conflicts = visible_conflicts.len();

    if let Some(sec) = section {
        let page_limit = limit.unwrap_or(DEFAULT_STATUS_NODE_LIMIT);
        let mut out = json!({
            "frontier": frontier,
            "section": sec,
            "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        });
        if sec == "activeSuperpositions" {
            let (slice, truncated, next_cursor) = paginate_slice(&visible_sups, offset, page_limit);
            let page_owned: Vec<SuperpositionNode> = slice.iter().map(|s| (*s).clone()).collect();
            let formatted = format_superpositions_for_mcp(
                &page_owned,
                graph,
                policy,
                None,
                Some(finality),
                raw,
            );
            out["activeSuperpositionCount"] = json!(total_sups);
            out["totalMatching"] = json!(total_sups);
            out["returnedCount"] = json!(formatted.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["activeSuperpositions"] = Value::Array(formatted);
        } else {
            let (slice, truncated, next_cursor) =
                paginate_slice(&visible_conflicts, offset, page_limit);
            out["activeCausalConflictCount"] = json!(total_conflicts);
            out["totalMatching"] = json!(total_conflicts);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["activeCausalConflicts"] = json!(slice);
        }
        if acl_filtered {
            out["filtered"] = json!(true);
        }
        return Ok(out);
    }

    let max_len = total_sups.max(total_conflicts);
    let page_limit = limit.unwrap_or_else(|| {
        if include_details {
            max_len.max(1)
        } else {
            DEFAULT_STATUS_HISTORY_LIMIT
        }
    });
    let (sup_slice, sups_truncated, _) = paginate_slice(&visible_sups, offset, page_limit);
    let sup_owned: Vec<SuperpositionNode> = sup_slice.iter().map(|s| (*s).clone()).collect();
    let formatted_sups =
        format_superpositions_for_mcp(&sup_owned, graph, policy, None, Some(finality), raw);

    let (conflict_slice, conflicts_truncated, _) =
        paginate_slice(&visible_conflicts, offset, page_limit);
    let truncated = sups_truncated || conflicts_truncated;
    let next_cursor = truncated.then(|| format!("offset:{}", offset.saturating_add(page_limit)));

    let mut out = json!({
        "frontier": frontier,
        "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        "activeSuperpositionCount": total_sups,
        "activeSuperpositions": formatted_sups,
        "activeSuperpositionsTruncated": sups_truncated,
        "activeCausalConflictCount": total_conflicts,
        "activeCausalConflicts": conflict_slice,
        "activeCausalConflictsTruncated": conflicts_truncated,
        "totalConflictCount": total_sups + total_conflicts,
        "truncated": truncated,
        "nextCursor": next_cursor,
    });
    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

fn compact_patch_ids_field(item: &Value, max_items: usize, include_details: bool) -> (Value, bool) {
    let mut out = item.clone();
    let mut compacted = false;
    if let Some(obj) = out.as_object_mut() {
        if let Some(arr) = obj.get("patchIds").and_then(Value::as_array) {
            let total = arr.len();
            if !include_details && total > max_items {
                let tail = arr[total - max_items..].to_vec();
                obj.insert("patchIds".to_string(), Value::Array(tail));
                obj.insert("patchCount".to_string(), json!(total));
                obj.insert("patchIdsTruncated".to_string(), json!(true));
                compacted = true;
            } else {
                obj.insert("patchCount".to_string(), json!(total));
                obj.insert("patchIdsTruncated".to_string(), json!(false));
            }
        }
    }
    (out, compacted)
}

/// Build a bounded/paginated view of a `ket_tracks` / `ket://tracks` payload.
///
/// Preserves small-history compatibility while bounding `tracks`, `proposals`, `emittedEvents`,
/// and per-track/per-proposal `patchIds` to [`DEFAULT_STATUS_HISTORY_LIMIT`] recent items unless
/// `includeDetails: true` or explicit `section` + `limit` / `cursor` pagination is requested.
pub fn bound_tracks_response(raw_tracks: &Value, args: &Value) -> Result<Value, String> {
    let limit = parse_positive_limit(args, MAX_STATUS_NODE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let include_details = parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let section = match args.get("section") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match s.trim() {
            "" => None,
            "tracks" => Some("tracks"),
            "proposals" => Some("proposals"),
            "emittedEvents" => Some("emittedEvents"),
            other => {
                return Err(format!(
                    "Unknown section '{other}': expected 'tracks', 'proposals', or 'emittedEvents'"
                ));
            }
        },
        Some(_) => return Err("section must be a string".to_string()),
    };

    let all_tracks = raw_tracks["tracks"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut all_proposals: Vec<&Value> = raw_tracks["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let all_events = raw_tracks["emittedEvents"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);

    let default_landing = raw_tracks["defaultLanding"].clone();
    let default_proposal_base = raw_tracks["defaultProposalBase"].clone();
    let offset = cursor.unwrap_or(0);

    if let Some(sec) = section {
        let page_limit = limit.unwrap_or(DEFAULT_STATUS_NODE_LIMIT);
        let mut out = json!({
            "ok": true,
            "section": sec,
            "defaultLanding": default_landing,
            "defaultProposalBase": default_proposal_base,
            "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        });
        match sec {
            "tracks" => {
                let total = all_tracks.len();
                let (slice, truncated, next_cursor) =
                    paginate_slice(all_tracks, offset, page_limit);
                let items: Vec<Value> = slice
                    .iter()
                    .map(|t| {
                        compact_patch_ids_field(t, DEFAULT_STATUS_HISTORY_LIMIT, include_details).0
                    })
                    .collect();
                out["trackCount"] = json!(total);
                out["totalMatching"] = json!(total);
                out["returnedCount"] = json!(items.len());
                out["truncated"] = json!(truncated);
                out["nextCursor"] = json!(next_cursor);
                out["tracks"] = Value::Array(items);
            }
            "proposals" => {
                all_proposals.sort_by(|a, b| {
                    b["revision"]
                        .as_u64()
                        .cmp(&a["revision"].as_u64())
                        .then_with(|| b["slug"].as_str().cmp(&a["slug"].as_str()))
                });
                let total = all_proposals.len();
                let (slice, truncated, next_cursor) =
                    paginate_slice(&all_proposals, offset, page_limit);
                let items: Vec<Value> = slice
                    .iter()
                    .map(|p| {
                        compact_patch_ids_field(p, DEFAULT_STATUS_HISTORY_LIMIT, include_details).0
                    })
                    .collect();
                out["proposalCount"] = json!(total);
                out["totalMatching"] = json!(total);
                out["returnedCount"] = json!(items.len());
                out["truncated"] = json!(truncated);
                out["nextCursor"] = json!(next_cursor);
                out["proposals"] = Value::Array(items);
            }
            _ => {
                let newest_events: Vec<&Value> = all_events.iter().rev().collect();
                let total = newest_events.len();
                let (slice, truncated, next_cursor) =
                    paginate_slice(&newest_events, offset, page_limit);
                let items: Vec<Value> = slice.iter().map(|e| (*e).clone()).collect();
                out["emittedEventCount"] = json!(total);
                out["totalMatching"] = json!(total);
                out["returnedCount"] = json!(items.len());
                out["truncated"] = json!(truncated);
                out["nextCursor"] = json!(next_cursor);
                out["emittedEvents"] = Value::Array(items);
            }
        }
        return Ok(out);
    }

    let max_len = all_tracks.len().max(all_proposals.len()).max(all_events.len());
    let page_limit = limit.unwrap_or_else(|| {
        if include_details {
            max_len.max(1)
        } else {
            DEFAULT_STATUS_HISTORY_LIMIT
        }
    });

    let (track_slice, tracks_truncated, _) = paginate_slice(all_tracks, offset, page_limit);
    let mut nested_truncated = false;
    let tracks: Vec<Value> = track_slice
        .iter()
        .map(|t| {
            let (item, compacted) =
                compact_patch_ids_field(t, DEFAULT_STATUS_HISTORY_LIMIT, include_details);
            nested_truncated |= compacted;
            item
        })
        .collect();

    if all_proposals.len() > page_limit || cursor.is_some() {
        all_proposals.sort_by(|a, b| {
            b["revision"]
                .as_u64()
                .cmp(&a["revision"].as_u64())
                .then_with(|| b["slug"].as_str().cmp(&a["slug"].as_str()))
        });
    }
    let (prop_slice, proposals_truncated, _) = paginate_slice(&all_proposals, offset, page_limit);
    let proposals: Vec<Value> = prop_slice
        .iter()
        .map(|p| {
            let (item, compacted) =
                compact_patch_ids_field(p, DEFAULT_STATUS_HISTORY_LIMIT, include_details);
            nested_truncated |= compacted;
            item
        })
        .collect();

    let (emitted_events, events_truncated): (Vec<Value>, bool) =
        if all_events.len() > page_limit || cursor.is_some() {
            let newest_events: Vec<&Value> = all_events.iter().rev().collect();
            let (ev_slice, ev_trunc, _) = paginate_slice(&newest_events, offset, page_limit);
            (ev_slice.iter().map(|e| (*e).clone()).collect(), ev_trunc)
        } else {
            (all_events.to_vec(), false)
        };

    let list_truncated = tracks_truncated || proposals_truncated || events_truncated;
    let history_truncated = list_truncated || nested_truncated;
    let next_cursor =
        list_truncated.then(|| format!("offset:{}", offset.saturating_add(page_limit)));

    Ok(json!({
        "ok": true,
        "defaultLanding": default_landing,
        "defaultProposalBase": default_proposal_base,
        "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        "historyTruncated": history_truncated,
        "truncated": list_truncated,
        "nextCursor": next_cursor,
        "trackCount": all_tracks.len(),
        "tracks": tracks,
        "tracksTruncated": tracks_truncated,
        "proposalCount": all_proposals.len(),
        "proposals": proposals,
        "proposalsTruncated": proposals_truncated,
        "emittedEventCount": all_events.len(),
        "emittedEvents": emitted_events,
        "emittedEventsTruncated": events_truncated,
    }))
}

fn filter_secret_audit(
    secret_audit: Option<&Value>,
    policy: Option<&CapabilityPolicy>,
) -> (Value, bool) {
    let Some(raw) = secret_audit else {
        return (Value::Null, false);
    };
    let Some(pol) = policy else {
        return (raw.clone(), false);
    };
    let mut out = raw.clone();
    let mut filtered = false;
    if let Some(audit) = out.as_object_mut() {
        for key in ["scopes", "secrets", "needsRotation", "lifecycle"] {
            if let Some(arr) = audit.get_mut(key).and_then(Value::as_array_mut) {
                let before = arr.len();
                arr.retain(|item| {
                    item["scopeId"]
                        .as_str()
                        .is_some_and(|scope| pol.allows_secret_scope(scope))
                });
                if arr.len() != before {
                    filtered = true;
                }
            }
        }
    }
    (out, filtered)
}

fn filter_and_bound_secret_audit(
    secret_audit: Option<&Value>,
    policy: Option<&CapabilityPolicy>,
    include_details: bool,
) -> (Value, bool, bool) {
    let (mut out, acl_filtered) = filter_secret_audit(secret_audit, policy);
    let Some(audit) = out.as_object_mut() else {
        return (out, acl_filtered, false);
    };
    let mut any_truncated = false;
    for (array_key, count_key, trunc_key) in [
        ("scopes", "scopeCount", "scopesTruncated"),
        ("secrets", "secretCount", "secretsTruncated"),
        ("needsRotation", "needsRotationCount", "needsRotationTruncated"),
        ("errors", "errorCount", "errorsTruncated"),
    ] {
        let total = audit
            .get(array_key)
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let mut truncated = false;
        if !include_details {
            if let Some(arr) = audit.get_mut(array_key).and_then(Value::as_array_mut) {
                if arr.len() > DEFAULT_STATUS_HISTORY_LIMIT {
                    arr.truncate(DEFAULT_STATUS_HISTORY_LIMIT);
                    truncated = true;
                }
            }
        }
        audit.insert(count_key.to_string(), json!(total));
        audit.insert(trunc_key.to_string(), json!(truncated));
        any_truncated |= truncated;
    }

    let lifecycle_total = audit
        .get("lifecycle")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut lifecycle_truncated = false;
    let mut signatures_omitted = false;
    if !include_details {
        if let Some(arr) = audit.get("lifecycle").and_then(Value::as_array) {
            let (slice, was_trunc) = tail_slice(arr, DEFAULT_STATUS_HISTORY_LIMIT);
            lifecycle_truncated = was_trunc;
            let mut compacted = Vec::with_capacity(slice.len());
            for item in slice {
                let (c, sig_omitted) = compact_lifecycle_event(item);
                signatures_omitted |= sig_omitted;
                compacted.push(c);
            }
            audit.insert("lifecycle".to_string(), Value::Array(compacted));
        }
    }
    audit.insert("lifecycleCount".to_string(), json!(lifecycle_total));
    audit.insert("lifecycleTruncated".to_string(), json!(lifecycle_truncated));
    audit.insert(
        "lifecycleSignaturesOmitted".to_string(),
        json!(signatures_omitted),
    );
    any_truncated |= lifecycle_truncated || signatures_omitted;
    (out, acl_filtered, any_truncated)
}

fn collect_visible_registered_witnesses(
    registered: RegisteredWitnesses<'_>,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> (Vec<Value>, bool) {
    let need_check = policy.is_some() || graph.has_restricted_nodes();
    let mut out = Vec::new();
    let mut acl_filtered = false;

    let mut push_if_visible = |id: &str, description: &str, targets: &[NodeId]| {
        if need_check {
            let denied = targets.iter().any(|tid| {
                graph.get_node_meta(tid).is_some_and(|n| {
                    classify_node_meta_read_access(&n, policy) == NodeReadAccess::Denied
                })
            });
            if denied {
                if policy.is_some() {
                    acl_filtered = true;
                }
                return;
            }
        }
        out.push(json!({
            "id": id,
            "description": description,
            "targetNodes": targets,
        }));
    };

    match registered {
        RegisteredWitnesses::Index(idx) => {
            for w in idx {
                push_if_visible(&w.id, &w.description, &w.target_nodes);
            }
        }
        RegisteredWitnesses::Summaries(summaries) => {
            for w in summaries {
                push_if_visible(&w.id, &w.description, &w.target_nodes);
            }
        }
    }
    (out, acl_filtered)
}

fn collect_visible_test_witnesses_inline(
    discovered: Option<&DiscoveredWitnessIndex>,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> (Vec<Value>, bool) {
    let Some(disc) = discovered else {
        return (Vec::new(), false);
    };
    let mut witnesses = disc.expand_status_json(graph);
    let mut acl_filtered = false;
    if policy.is_some() || graph.has_restricted_nodes() {
        let before = witnesses.len();
        witnesses.retain(|w| {
            let targets = w["targetNodes"].as_array();
            targets.is_none_or(|ts| {
                !ts.iter().any(|tid| {
                    tid.as_str().is_some_and(|nid| {
                        graph.get_node_meta(nid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, policy) == NodeReadAccess::Denied
                        })
                    })
                })
            })
        });
        if witnesses.len() != before && policy.is_some() {
            acl_filtered = true;
        }
    }
    (witnesses, acl_filtered)
}

fn count_visible_test_witnesses(
    discovered: Option<&DiscoveredWitnessIndex>,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    any_node_denied: bool,
) -> (usize, bool) {
    let Some(disc) = discovered else {
        return (0, false);
    };
    let total = disc.suite_count();
    if total == 0 {
        return (0, false);
    }
    if !any_node_denied {
        return (total, false);
    }
    let (visible, denied_any) = disc.count_visible_suites_meta(
        graph,
        None,
        Some(|n: &SemanticNodeMeta| {
            classify_node_meta_read_access(n, policy) == NodeReadAccess::Denied
        }),
    );
    (visible, denied_any && policy.is_some())
}

fn build_status_section_response(
    input: &DirectStatusInput<'_>,
    policy: Option<&CapabilityPolicy>,
    section: StatusSection,
    offset: usize,
    page_limit: usize,
    blocked: &BTreeMap<String, CounterexampleTrace>,
    raw_superpositions: bool,
) -> Value {
    let mut acl_filtered = false;
    let mut out = json!({
        "ok": true,
        "frontier": input.frontier,
        "section": section.as_str(),
    });

    match section {
        StatusSection::Nodes => {}
        StatusSection::Finality => {
            let (sorted, by_state) = sorted_finality_entries(input.finality);
            let total = sorted.len();
            let (slice, truncated, next_cursor) = paginate_slice(&sorted, offset, page_limit);
            let mut map = serde_json::Map::with_capacity(slice.len());
            for (pid, rec) in slice {
                let val = serialize_finality_record(rec, input.graph, policy, &mut acl_filtered);
                map.insert((*pid).clone(), val);
            }
            out["finalityCount"] = json!(total);
            out["finalityByState"] = by_state;
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(map.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["finality"] = Value::Object(map);
        }
        StatusSection::Counterexamples => {
            let (mut sorted, ce_filtered) =
                sorted_visible_counterexamples(input.finality, input.graph, policy);
            if policy.is_none() && !blocked.is_empty() {
                sorted.extend(blocked);
                sorted.sort_by(|(a, _), (b, _)| cmp_patch_recency_desc(a, b));
            }
            acl_filtered |= ce_filtered;
            let total = sorted.len();
            let (slice, truncated, next_cursor) = paginate_slice(&sorted, offset, page_limit);
            let mut map = serde_json::Map::with_capacity(slice.len());
            for (pid, ce) in slice {
                map.insert((*pid).clone(), json!(ce));
            }
            out["counterexampleCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(map.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["counterexamples"] = Value::Object(map);
        }
        StatusSection::PendingPatches => {
            let total = input.pending_patch_ids.len();
            let (slice, truncated, next_cursor) =
                paginate_slice(input.pending_patch_ids, offset, page_limit);
            out["pendingPatchCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["pendingPatches"] = json!(slice);
        }
        StatusSection::QuarantinedPatches => {
            let all = input
                .quarantined_patches
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            let total = all.len();
            let (slice, truncated, next_cursor) = paginate_slice(all, offset, page_limit);
            out["quarantinedPatchCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["quarantinedPatches"] = json!(slice);
        }
        StatusSection::ActiveSuperpositions => {
            let visible: Vec<&SuperpositionNode> = input
                .active_superpositions
                .iter()
                .filter(|sup| superposition_visible(sup, input.graph, policy))
                .collect();
            if visible.len() < input.active_superpositions.len() && policy.is_some() {
                acl_filtered = true;
            }
            let total = visible.len();
            let (slice, truncated, next_cursor) = paginate_slice(&visible, offset, page_limit);
            let page_owned: Vec<SuperpositionNode> = slice.iter().map(|s| (*s).clone()).collect();
            let formatted = format_superpositions_for_mcp(
                &page_owned,
                input.graph,
                policy,
                None,
                Some(input.finality),
                raw_superpositions,
            );
            out["activeSuperpositionCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(formatted.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["activeSuperpositions"] = Value::Array(formatted);
        }
        StatusSection::ActiveCausalConflicts => {
            let visible: Vec<Value> = input
                .active_causal_conflicts
                .iter()
                .filter(|c| {
                    let allowed = causal_conflict_allowed(c, input.graph, policy);
                    if !allowed && policy.is_some() {
                        acl_filtered = true;
                    }
                    allowed
                })
                .map(|c| json!(c))
                .collect();
            let total = visible.len();
            let (slice, truncated, next_cursor) = paginate_slice(&visible, offset, page_limit);
            out["activeCausalConflictCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["activeCausalConflicts"] = json!(slice);
        }
        StatusSection::RegisteredWitnesses => {
            let (visible, reg_filtered) = collect_visible_registered_witnesses(
                input.registered_witnesses,
                input.graph,
                policy,
            );
            acl_filtered |= reg_filtered;
            let total = visible.len();
            let (slice, truncated, next_cursor) = paginate_slice(&visible, offset, page_limit);
            out["registeredWitnessCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["registeredWitnesses"] = json!(slice);
        }
        StatusSection::TestWitnesses => {
            let (visible, test_filtered) = collect_visible_test_witnesses_inline(
                input.discovered_witnesses,
                input.graph,
                policy,
            );
            acl_filtered |= test_filtered;
            let total = visible.len();
            let (slice, truncated, next_cursor) = paginate_slice(&visible, offset, page_limit);
            out["testWitnessCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["testWitnesses"] = json!(slice);
        }
        StatusSection::SecretAudit => {
            let (mut full_audit, audit_filtered, _) =
                filter_and_bound_secret_audit(input.secret_audit, policy, true);
            acl_filtered |= audit_filtered;
            let mut total_lifecycle = 0usize;
            let mut returned_lifecycle = 0usize;
            let mut truncated = false;
            let mut next_cursor = None;
            if let Some(audit) = full_audit.as_object_mut() {
                if let Some(arr) = audit.get("lifecycle").and_then(Value::as_array) {
                    total_lifecycle = arr.len();
                    let (slice, was_trunc, cursor_next) =
                        paginate_slice(arr, offset, page_limit);
                    returned_lifecycle = slice.len();
                    truncated = was_trunc;
                    next_cursor = cursor_next;
                    let page_vec = slice.to_vec();
                    audit.insert("lifecycle".to_string(), Value::Array(page_vec));
                    audit.insert("lifecycleTruncated".to_string(), json!(truncated));
                }
            }
            out["totalMatching"] = json!(total_lifecycle);
            out["returnedCount"] = json!(returned_lifecycle);
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["secretAudit"] = full_audit;
        }
        StatusSection::SecretLifecycle => {
            let (full_audit, audit_filtered, _) =
                filter_and_bound_secret_audit(input.secret_audit, policy, true);
            acl_filtered |= audit_filtered;
            let all_events: Vec<Value> = full_audit
                .get("lifecycle")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = all_events.len();
            let (slice, truncated, next_cursor) = paginate_slice(&all_events, offset, page_limit);
            out["lifecycleCount"] = json!(total);
            out["totalMatching"] = json!(total);
            out["returnedCount"] = json!(slice.len());
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["secretLifecycle"] = json!(slice);
            if let Some(audit) = full_audit.as_object() {
                out["secretAuditSummary"] = json!({
                    "ok": audit.get("ok").cloned().unwrap_or(Value::Null),
                    "keyringPresent": audit.get("keyringPresent").cloned().unwrap_or(Value::Null),
                    "keyringVerified": audit.get("keyringVerified").cloned().unwrap_or(Value::Null),
                    "scopeCount": audit.get("scopeCount").cloned().unwrap_or_else(|| json!(0)),
                    "secretCount": audit.get("secretCount").cloned().unwrap_or_else(|| json!(0)),
                    "needsRotationCount": audit.get("needsRotationCount").cloned().unwrap_or_else(|| json!(0)),
                    "lifecycleCount": total,
                    "errorCount": audit.get("errorCount").cloned().unwrap_or_else(|| json!(0)),
                });
            }
        }
    }

    if acl_filtered {
        out["filtered"] = json!(true);
    }
    out
}

/// Build a bounded, capability-filtered `ket_status` response.
///
/// Workspaces with at most [`DEFAULT_STATUS_INLINE_NODE_THRESHOLD`] total nodes inline `nodes`
/// and `testWitnesses` by default for small-workspace compatibility unless `summaryOnly: true` or
/// `includeNodes: false` is supplied. Larger workspaces default to bounded summary mode without
/// enumerating all node metadata.
///
/// History-scaled sections (`finality`, `counterexamples`, `pendingPatches`, `quarantinedPatches`,
/// `activeSuperpositions`, `activeCausalConflicts`, `registeredWitnesses`, and `secretAudit`)
/// return exact capability-filtered counts plus at most [`DEFAULT_STATUS_HISTORY_LIMIT`] recent
/// entries (with ML-DSA signatures omitted from `secretAudit.lifecycle`) unless
/// `includeDetails: true` or explicit `section` pagination (`limit`/`cursor`) is requested.
/// `counterexamples` is always serialized as a JSON object so blocked local landing diagnostics
/// can be merged via [`merge_status_counterexamples`] without losing traces.
pub fn build_status_response(
    input: &DirectStatusInput<'_>,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    build_status_with_blocked(input, policy, args, &BTreeMap::new())
}

pub(super) fn build_status_with_blocked(
    input: &DirectStatusInput<'_>,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
    blocked: &BTreeMap<String, CounterexampleTrace>,
) -> Result<Value, String> {
    let resolved = resolve_status_args(input.graph.nodes.len(), args)?;
    if let StatusMode::Section {
        section,
        offset,
        page_limit,
    } = resolved.mode
    {
        return Ok(build_status_section_response(
            input,
            policy,
            section,
            offset,
            page_limit,
            blocked,
            resolved.raw_superpositions,
        ));
    }

    let include_details = resolved.include_details;
    let vis = compute_status_visibility_summary(input.graph, policy);
    let mut acl_filtered = vis.acl_filtered;

    let visible_sups: Vec<&SuperpositionNode> = input
        .active_superpositions
        .iter()
        .filter(|sup| superposition_visible(sup, input.graph, policy))
        .collect();
    if visible_sups.len() < input.active_superpositions.len() && policy.is_some() {
        acl_filtered = true;
    }
    let active_superposition_count = visible_sups.len();
    let (sup_slice, sups_truncated) = if include_details {
        (visible_sups.as_slice(), false)
    } else {
        tail_slice(&visible_sups, DEFAULT_STATUS_HISTORY_LIMIT)
    };
    let sup_owned: Vec<SuperpositionNode> = sup_slice.iter().map(|s| (*s).clone()).collect();
    let formatted_superpositions = format_superpositions_for_mcp(
        &sup_owned,
        input.graph,
        policy,
        None,
        Some(input.finality),
        resolved.raw_superpositions,
    );

    let all_causal_conflicts: Vec<Value> = input
        .active_causal_conflicts
        .iter()
        .filter(|c| {
            let allowed = causal_conflict_allowed(c, input.graph, policy);
            if !allowed && policy.is_some() {
                acl_filtered = true;
            }
            allowed
        })
        .map(|c| json!(c))
        .collect();
    let active_causal_conflict_count = all_causal_conflicts.len();
    let (active_causal_conflicts, conflicts_truncated) = if include_details {
        (all_causal_conflicts, false)
    } else {
        let (slice, trunc) = tail_slice(&all_causal_conflicts, DEFAULT_STATUS_HISTORY_LIMIT);
        (slice.to_vec(), trunc)
    };

    let (secret_audit, audit_filtered, secret_audit_truncated) =
        filter_and_bound_secret_audit(input.secret_audit, policy, include_details);
    acl_filtered |= audit_filtered;

    let (all_registered_witnesses, reg_filtered) =
        collect_visible_registered_witnesses(input.registered_witnesses, input.graph, policy);
    acl_filtered |= reg_filtered;
    let registered_witness_count = all_registered_witnesses.len();
    let (registered_witnesses, reg_witnesses_truncated) = if include_details {
        (all_registered_witnesses, false)
    } else {
        let (slice, trunc) = head_slice(&all_registered_witnesses, DEFAULT_STATUS_HISTORY_LIMIT);
        (slice.to_vec(), trunc)
    };

    let (sorted_finality, finality_by_state) = sorted_finality_entries(input.finality);
    let finality_count = sorted_finality.len();
    let (finality_slice, finality_truncated) = if include_details {
        (sorted_finality.as_slice(), false)
    } else {
        head_slice(&sorted_finality, DEFAULT_STATUS_HISTORY_LIMIT)
    };
    let mut finality_map = serde_json::Map::with_capacity(finality_slice.len());
    for (pid, rec) in finality_slice {
        let val = serialize_finality_record(rec, input.graph, policy, &mut acl_filtered);
        finality_map.insert((*pid).clone(), val);
    }

    let (sorted_ces, ce_filtered) =
        sorted_visible_counterexamples(input.finality, input.graph, policy);
    acl_filtered |= ce_filtered;
    let counterexample_count = sorted_ces.len();
    let (ce_slice, counterexamples_truncated) = if include_details {
        (sorted_ces.as_slice(), false)
    } else {
        head_slice(&sorted_ces, DEFAULT_STATUS_HISTORY_LIMIT)
    };
    let mut counterexamples_map = serde_json::Map::with_capacity(ce_slice.len());
    for (pid, ce) in ce_slice {
        counterexamples_map.insert((*pid).clone(), json!(ce));
    }

    let pending_patch_count = input.pending_patch_ids.len();
    let (pending_patches, pending_truncated) = if include_details {
        (input.pending_patch_ids, false)
    } else {
        tail_slice(input.pending_patch_ids, DEFAULT_STATUS_HISTORY_LIMIT)
    };

    let all_quarantined = input
        .quarantined_patches
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let quarantined_patch_count = all_quarantined.len();
    let (quarantined_slice, quarantined_truncated) = if include_details {
        (all_quarantined, false)
    } else {
        tail_slice(all_quarantined, DEFAULT_STATUS_HISTORY_LIMIT)
    };

    let history_truncated = finality_truncated
        || counterexamples_truncated
        || pending_truncated
        || quarantined_truncated
        || sups_truncated
        || conflicts_truncated
        || reg_witnesses_truncated
        || secret_audit_truncated;

    let mut out = json!({
        "ok": true,
        "frontier": input.frontier,
        "inlineNodeThreshold": DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
        "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        "historyTruncated": history_truncated,
        "nodeCount": vis.visible_node_count,
        "moduleCount": vis.visible_module_count,
        "assetCount": vis.visible_asset_count,
        "pendingPatchCount": pending_patch_count,
        "pendingPatches": pending_patches,
        "pendingPatchesTruncated": pending_truncated,
        "quarantinedPatchCount": quarantined_patch_count,
        "quarantinedPatches": quarantined_slice,
        "quarantinedPatchesTruncated": quarantined_truncated,
        "activeSuperpositionCount": active_superposition_count,
        "activeSuperpositions": formatted_superpositions,
        "activeSuperpositionsTruncated": sups_truncated,
        "activeCausalConflictCount": active_causal_conflict_count,
        "activeCausalConflicts": active_causal_conflicts,
        "activeCausalConflictsTruncated": conflicts_truncated,
        "totalConflictCount": active_superposition_count + active_causal_conflict_count,
        "logIntegrity": input.log_integrity,
        "finalityCount": finality_count,
        "finalityByState": finality_by_state,
        "finality": Value::Object(finality_map),
        "finalityTruncated": finality_truncated,
        "counterexampleCount": counterexample_count,
        "counterexamples": Value::Object(counterexamples_map),
        "counterexamplesTruncated": counterexamples_truncated,
        "secretAudit": secret_audit,
        "registeredWitnessCount": registered_witness_count,
        "registeredWitnesses": registered_witnesses,
        "registeredWitnessesTruncated": reg_witnesses_truncated,
    });

    match resolved.mode {
        StatusMode::Summary => {
            let (test_witness_count, test_filtered) = count_visible_test_witnesses(
                input.discovered_witnesses,
                input.graph,
                policy,
                vis.any_node_denied,
            );
            acl_filtered |= test_filtered;
            out["summaryOnly"] = json!(true);
            out["nodesOmitted"] = json!(vis.visible_node_count > 0);
            out["testWitnessCount"] = json!(test_witness_count);
            out["witnessCount"] = json!(registered_witness_count + test_witness_count);
        }
        StatusMode::Paginated { offset, page_limit } => {
            let (test_witness_count, test_filtered) = count_visible_test_witnesses(
                input.discovered_witnesses,
                input.graph,
                policy,
                vis.any_node_denied,
            );
            acl_filtered |= test_filtered;
            let page_nodes =
                collect_status_node_page(input.graph, policy, &vis, offset, page_limit);
            let returned = page_nodes.len();
            let truncated = offset.saturating_add(returned) < vis.visible_node_count;
            let next_cursor = truncated.then(|| format!("offset:{}", offset + returned));
            out["summaryOnly"] = json!(false);
            out["returnedNodeCount"] = json!(returned);
            out["totalMatching"] = json!(vis.visible_node_count);
            out["truncated"] = json!(truncated);
            out["nextCursor"] = json!(next_cursor);
            out["nodes"] = Value::Array(page_nodes);
            out["testWitnessCount"] = json!(test_witness_count);
            out["witnessCount"] = json!(registered_witness_count + test_witness_count);
        }
        StatusMode::InlineSmall => {
            let (test_witnesses, test_filtered) = collect_visible_test_witnesses_inline(
                input.discovered_witnesses,
                input.graph,
                policy,
            );
            acl_filtered |= test_filtered;
            let test_witness_count = test_witnesses.len();
            let nodes = collect_status_node_page(
                input.graph,
                policy,
                &vis,
                0,
                vis.visible_node_count,
            );
            let returned = nodes.len();
            out["summaryOnly"] = json!(false);
            out["returnedNodeCount"] = json!(returned);
            out["totalMatching"] = json!(vis.visible_node_count);
            out["truncated"] = json!(false);
            out["nextCursor"] = Value::Null;
            out["nodes"] = Value::Array(nodes);
            out["testWitnessCount"] = json!(test_witness_count);
            out["witnessCount"] = json!(registered_witness_count + test_witness_count);
            out["testWitnesses"] = Value::Array(test_witnesses);
        }
        StatusMode::Section { .. } => {}
    }

    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Build the default unpaginated `ket_explore` response without scanning all node metadata on
/// large workspaces.
///
/// Workspaces with at most [`DEFAULT_STATUS_INLINE_NODE_THRESHOLD`] total nodes preserve inline
/// `nodes` and `testWitnesses` compatibility; larger workspaces default to a bounded
/// [`DEFAULT_STATUS_NODE_LIMIT`] node page with `truncated: true`, `nextCursor`, and O(limit)
/// metadata lookups. History-scaled sections follow the same [`DEFAULT_STATUS_HISTORY_LIMIT`]
/// bounds as `ket_status` unless `includeDetails: true` is supplied.
pub fn build_explore_unfiltered(
    input: &DirectStatusInput<'_>,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let summary_only = parse_optional_bool(args, "summaryOnly")?;
    if summary_only == Some(true) {
        return Err("summaryOnly: true must be routed through build_explore_direct".to_string());
    }
    let include_details = parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let raw = parse_optional_bool(args, "raw")?.unwrap_or(false);

    let is_large = input.graph.nodes.len() > DEFAULT_STATUS_INLINE_NODE_THRESHOLD;
    let status_args = if is_large {
        json!({
            "includeNodes": true,
            "limit": DEFAULT_STATUS_NODE_LIMIT,
            "cursor": "offset:0",
            "includeDetails": include_details,
            "raw": raw,
        })
    } else {
        json!({
            "includeDetails": include_details,
            "raw": raw,
        })
    };

    let mut out = build_status_response(input, policy, &status_args)?;
    if let Some(obj) = out.as_object_mut() {
        obj.remove("summaryOnly");
        obj.remove("nodesOmitted");
    }
    if is_large {
        let returned = out["returnedNodeCount"].as_u64().unwrap_or(0);
        out["nodeCount"] = json!(returned);
        out["defaultPaged"] = json!(true);
    }
    Ok(out)
}

/// Build the capability-filtered base payload for unpaginated `ket_explore`.
///
/// Returns bounded status metadata plus visible `testWitnesses`; the caller supplies `nodes`.
pub fn build_explore_base_status(
    input: &DirectStatusInput<'_>,
    policy: Option<&CapabilityPolicy>,
) -> Result<Value, String> {
    let mut out = build_status_response(input, policy, &json!({ "summaryOnly": true }))?;
    let (test_witnesses, test_filtered) =
        collect_visible_test_witnesses_inline(input.discovered_witnesses, input.graph, policy);
    if let Some(obj) = out.as_object_mut() {
        obj.remove("summaryOnly");
        obj.remove("nodesOmitted");
    }
    out["testWitnessCount"] = json!(test_witnesses.len());
    out["witnessCount"] = json!(
        out["registeredWitnessCount"].as_u64().unwrap_or(0) + test_witnesses.len() as u64
    );
    out["testWitnesses"] = Value::Array(test_witnesses);
    if test_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Returns `true` when `args` requests filtered, paginated, or summary-only `ket_explore` output
/// that can be computed directly from the graph without materializing a full `ket_status` payload.
pub fn has_explore_options(args: &Value) -> bool {
    let has_str = |k: &str| args[k].as_str().map(str::trim).is_some_and(|s| !s.is_empty());
    has_str("module")
        || has_str("file")
        || has_str("kind")
        || has_str("query")
        || !args["limit"].is_null()
        || !args["cursor"].is_null()
        || args["summaryOnly"].as_bool().unwrap_or(false)
}

/// Borrowed workspace state for direct filtered or summary-only `ket_explore` evaluation.
#[derive(Debug)]
pub struct DirectExploreInput<'a> {
    pub frontier: &'a str,
    pub graph: &'a SemanticGraph,
    pub pending_patch_ids: &'a [String],
    pub quarantined_patch_count: usize,
    pub active_superpositions: &'a [SuperpositionNode],
    pub active_causal_conflicts: &'a [CausalConflict],
    pub finality: &'a FinalityController,
    pub registered_witnesses: RegisteredWitnesses<'a>,
    pub discovered_witnesses: Option<&'a DiscoveredWitnessIndex>,
    pub secret_audit_filtered: bool,
}

fn causal_conflict_allowed(
    conflict: &CausalConflict,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    if policy.is_none() && !graph.has_restricted_nodes() {
        return true;
    }
    let target_id = match &conflict.assumption {
        ket_core::Assumption::Contract { node_id, .. }
        | ket_core::Assumption::BehaviorTag { node_id, .. } => Some(node_id.as_str()),
        ket_core::Assumption::Query { .. } => None,
    };
    target_id.is_none_or(|nid| {
        graph
            .get_node_meta(nid)
            .is_none_or(|n| classify_node_meta_read_access(&n, policy) != NodeReadAccess::Denied)
    })
}

fn graph_has_any_denied_node(graph: &SemanticGraph, policy: &CapabilityPolicy) -> bool {
    if !policy.allowed_read_modules.iter().any(|m| m == "*") {
        for module in graph.get_modules() {
            if !policy.allows_read_module(&module) {
                return true;
            }
        }
    }
    for nid in graph.restricted_node_ids() {
        if let Some(meta) = graph.get_node_meta(&nid) {
            if classify_node_meta_read_access(&meta, Some(policy)) == NodeReadAccess::Denied {
                return true;
            }
        }
    }
    for nid in graph.secret_node_ids() {
        if let Some(meta) = graph.get_node_meta(&nid) {
            if classify_node_meta_read_access(&meta, Some(policy)) == NodeReadAccess::Denied {
                return true;
            }
        }
    }
    false
}

fn collect_filtered_node_metas(
    graph: &SemanticGraph,
    module_filter: Option<&str>,
    file_filter: Option<&str>,
) -> Vec<Arc<SemanticNodeMeta>> {
    if let Some(m) = module_filter.filter(|p| !matches!(p.trim(), "" | "*" | "**")) {
        let mut out = Vec::new();
        for module in graph.get_modules() {
            if matches_module_filter(m, &module) {
                out.extend(graph.get_node_metas_by_module(&module));
            }
        }
        return out;
    }
    if let Some(f) = file_filter.filter(|p| !matches!(normalize_rel_path(p).as_str(), "" | "*" | "**")) {
        let mut out = Vec::new();
        for fp in graph.get_files() {
            if matches_file_filter(f, Some(fp.as_str())) {
                out.extend(graph.get_node_metas_by_file(&fp));
            }
        }
        return out;
    }
    let mut out = Vec::new();
    for module in graph.get_modules() {
        out.extend(graph.get_node_metas_by_module(&module));
    }
    out
}

/// Build filtered, paginated, or `summaryOnly` `ket_explore` output directly from the graph and
/// factored witness index without materializing all nodes or decoding heavy node bodies.
pub fn build_explore_direct(
    input: &DirectExploreInput<'_>,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let module_filter = args["module"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let file_filter = args["file"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind_filter = args["kind"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_filter = args["query"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let limit = parse_positive_limit(args, MAX_EXPLORE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let summary_only = parse_optional_bool(args, "summaryOnly")?.unwrap_or(false);
    let include_details = parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let raw_superpositions = parse_optional_bool(args, "raw")?.unwrap_or(false);

    let has_node_filters = module_filter.is_some()
        || file_filter.is_some()
        || kind_filter.is_some()
        || query_filter.is_some();

    let visible_sups: Vec<&SuperpositionNode> = input
        .active_superpositions
        .iter()
        .filter(|sup| superposition_visible(sup, input.graph, policy))
        .collect();

    let mut acl_filtered = input.secret_audit_filtered
        || (visible_sups.len() < input.active_superpositions.len() && policy.is_some());

    let all_causal_conflicts: Vec<Value> = input
        .active_causal_conflicts
        .iter()
        .filter(|c| {
            let allowed = causal_conflict_allowed(c, input.graph, policy);
            if !allowed && policy.is_some() {
                acl_filtered = true;
            }
            allowed
        })
        .map(|c| json!(c))
        .collect();

    if !has_node_filters && !summary_only {
        let vis = compute_status_visibility_summary(input.graph, policy);
        acl_filtered |= vis.acl_filtered;
        let total_matching = vis.visible_node_count;
        let offset = cursor.unwrap_or(0);
        let default_paged = limit.is_none() && total_matching > DEFAULT_STATUS_INLINE_NODE_THRESHOLD;
        let page_limit = limit.unwrap_or_else(|| {
            if default_paged {
                DEFAULT_STATUS_NODE_LIMIT
            } else {
                total_matching.max(1)
            }
        });
        let page_nodes =
            collect_status_node_page(input.graph, policy, &vis, offset, page_limit);
        let returned = page_nodes.len();
        let truncated = offset.saturating_add(returned) < total_matching;
        let next_cursor = truncated.then(|| format!("offset:{}", offset + returned));

        let active_superposition_count = visible_sups.len();
        let (sup_slice, sups_truncated) = if include_details {
            (visible_sups.as_slice(), false)
        } else {
            tail_slice(&visible_sups, DEFAULT_STATUS_HISTORY_LIMIT)
        };
        let sup_owned: Vec<SuperpositionNode> = sup_slice.iter().map(|s| (*s).clone()).collect();
        let active_superpositions = format_superpositions_for_mcp(
            &sup_owned,
            input.graph,
            policy,
            None,
            Some(input.finality),
            raw_superpositions,
        );

        let active_causal_conflict_count = all_causal_conflicts.len();
        let (active_causal_conflicts, conflicts_truncated) = if include_details {
            (all_causal_conflicts, false)
        } else {
            let (slice, trunc) = tail_slice(&all_causal_conflicts, DEFAULT_STATUS_HISTORY_LIMIT);
            (slice.to_vec(), trunc)
        };

        let pending_patch_count = input.pending_patch_ids.len();
        let (pending_patches, pending_truncated) = if include_details {
            (input.pending_patch_ids, false)
        } else {
            tail_slice(input.pending_patch_ids, DEFAULT_STATUS_HISTORY_LIMIT)
        };

        let mut out = json!({
            "ok": true,
            "frontier": input.frontier,
            "inlineNodeThreshold": DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
            "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
            "nodeCount": returned,
            "returnedNodeCount": returned,
            "totalMatching": total_matching,
            "truncated": truncated,
            "nextCursor": next_cursor,
            "nodes": page_nodes,
            "pendingPatchCount": pending_patch_count,
            "pendingPatches": pending_patches,
            "pendingPatchesTruncated": pending_truncated,
            "activeSuperpositionCount": active_superposition_count,
            "activeSuperpositions": active_superpositions,
            "activeSuperpositionsTruncated": sups_truncated,
            "activeCausalConflictCount": active_causal_conflict_count,
            "activeCausalConflicts": active_causal_conflicts,
            "activeCausalConflictsTruncated": conflicts_truncated,
        });
        if default_paged {
            out["defaultPaged"] = json!(true);
        }
        if acl_filtered {
            out["filtered"] = json!(true);
        }
        return Ok(out);
    }

    if summary_only
        && file_filter.is_none()
        && kind_filter.is_none()
        && query_filter.is_none()
    {
        let vis = compute_status_visibility_summary(input.graph, policy);
        let mut total_visible_modules = 0usize;
        let mut matched_modules: Vec<(&str, usize)> = Vec::new();
        let mut matched_node_count = 0usize;
        for module in &vis.all_modules {
            let visible_in_mod = if policy.is_none_or(|p| p.allows_read_module(module)) {
                let denied_in_mod = vis
                    .special_denied_by_module
                    .get(module)
                    .map_or(0, BTreeSet::len);
                input
                    .graph
                    .module_node_count(module)
                    .saturating_sub(denied_in_mod)
            } else {
                vis.special_allowed_by_module
                    .get(module)
                    .map_or(0, Vec::len)
            };
            if visible_in_mod == 0 {
                continue;
            }
            total_visible_modules += 1;
            if module_filter.is_none_or(|m| matches_module_filter(m, module)) {
                matched_modules.push((module.as_str(), visible_in_mod));
                matched_node_count += visible_in_mod;
            }
        }

        let use_module_index_fast_path = matched_node_count > DEFAULT_STATUS_INLINE_NODE_THRESHOLD
            || matched_modules.len() > DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT
            || limit.is_some()
            || cursor.is_some();

        if use_module_index_fast_path {
            acl_filtered |= vis.acl_filtered;

            let mut sup_by_module: BTreeMap<String, usize> = BTreeMap::new();
            let mut scoped_sup_count = 0usize;
            for sup in &visible_sups {
                let module_name = input
                    .graph
                    .get_node_meta(&sup.node_id)
                    .map_or_else(|| sup.base.module.to_string(), |m| m.module.to_string());
                if module_filter.is_some_and(|mf| !matches_module_filter(mf, &module_name)) {
                    continue;
                }
                scoped_sup_count += 1;
                *sup_by_module.entry(module_name).or_default() += 1;
            }

            let matched_module_set: Option<BTreeSet<&str>> = module_filter
                .is_some()
                .then(|| matched_modules.iter().map(|(m, _)| *m).collect());
            let registered_targets = |targets: &[NodeId]| -> bool {
                if let Some(pol) = policy {
                    if targets.iter().any(|tid| {
                        input.graph.get_node_meta(tid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, Some(pol)) == NodeReadAccess::Denied
                        })
                    }) {
                        return false;
                    }
                }
                if targets.is_empty() {
                    module_filter.is_none()
                } else if let Some(ref mods) = matched_module_set {
                    targets.iter().any(|tid| {
                        input.graph.get_node_meta(tid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, policy) != NodeReadAccess::Denied
                                && mods.contains(n.module.as_str())
                        })
                    })
                } else if !vis.any_node_denied {
                    targets
                        .iter()
                        .any(|tid| input.graph.nodes.contains_key(tid))
                } else {
                    targets.iter().any(|tid| {
                        input.graph.get_node_meta(tid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, policy) != NodeReadAccess::Denied
                        })
                    })
                }
            };
            let registered_count = match input.registered_witnesses {
                RegisteredWitnesses::Index(idx) => idx
                    .iter()
                    .filter(|w| registered_targets(&w.target_nodes))
                    .count(),
                RegisteredWitnesses::Summaries(s) => s
                    .iter()
                    .filter(|w| registered_targets(&w.target_nodes))
                    .count(),
            };
            let discovered_count = if module_filter.is_none()
                || matched_modules.len() == total_visible_modules
            {
                let (cnt, denied_any) = count_visible_test_witnesses(
                    input.discovered_witnesses,
                    input.graph,
                    policy,
                    vis.any_node_denied,
                );
                if denied_any {
                    acl_filtered = true;
                }
                cnt
            } else if let Some(disc) = input.discovered_witnesses {
                if disc.suite_count() == 0 {
                    0
                } else {
                    let (visible_suites, denied_any) = collect_visible_test_witnesses_inline(
                        Some(disc),
                        input.graph,
                        policy,
                    );
                    if denied_any {
                        acl_filtered = true;
                    }
                    let mods = matched_module_set.as_ref().expect("module_filter is Some");
                    visible_suites
                        .into_iter()
                        .filter(|w| {
                            w["targetNodes"].as_array().is_some_and(|ts| {
                                ts.iter().filter_map(Value::as_str).any(|tid| {
                                    input
                                        .graph
                                        .get_node_meta(tid)
                                        .is_some_and(|n| mods.contains(n.module.as_str()))
                                })
                            })
                        })
                        .count()
                }
            } else {
                0
            };

            let total_modules = matched_modules.len();
            let offset = cursor.unwrap_or(0);
            let default_paged =
                limit.is_none() && total_modules > DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT;
            let page_limit = limit.unwrap_or(DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT);
            let (slice, modules_truncated, next_cursor) =
                paginate_slice(&matched_modules, offset, page_limit);
            let modules: Vec<Value> = slice
                .iter()
                .map(|(module, count)| {
                    let sup_count = sup_by_module.get(*module).copied().unwrap_or(0);
                    json!({
                        "module": module,
                        "nodeCount": count,
                        "activeSuperpositions": sup_count,
                    })
                })
                .collect();

            let mut out = json!({
                "ok": true,
                "frontier": input.frontier,
                "summaryOnly": true,
                "summaryMode": "module_index",
                "inlineNodeThreshold": DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
                "moduleLimit": DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT,
                "nodeCount": matched_node_count,
                "totalMatching": matched_node_count,
                "moduleCount": total_modules,
                "returnedModuleCount": modules.len(),
                "modules": modules,
                "modulesTruncated": modules_truncated,
                "truncated": modules_truncated,
                "nextCursor": next_cursor,
                "byKindOmitted": true,
                "filesOmitted": true,
                "activeSuperpositionCount": scoped_sup_count,
                "activeCausalConflictCount": all_causal_conflicts.len(),
                "totalConflictCount": scoped_sup_count + all_causal_conflicts.len(),
                "pendingPatchCount": input.pending_patch_ids.len(),
                "quarantinedPatchCount": input.quarantined_patch_count,
                "witnessCount": registered_count + discovered_count,
                "finalityCount": input.finality.records.len(),
            });
            if default_paged {
                out["defaultPaged"] = json!(true);
            }
            if acl_filtered {
                out["filtered"] = json!(true);
            }
            return Ok(out);
        }
    }

    acl_filtered |= policy.is_some_and(|pol| graph_has_any_denied_node(input.graph, pol));

    let candidate_metas = collect_filtered_node_metas(input.graph, module_filter, file_filter);
    let mut matching: Vec<(Arc<SemanticNodeMeta>, NodeReadAccess)> = Vec::new();
    for node in candidate_metas {
        let access = classify_node_meta_read_access(&node, policy);
        if access == NodeReadAccess::Denied {
            if policy.is_some() {
                acl_filtered = true;
            }
            continue;
        }
        if let Some(m) = module_filter {
            if !matches_module_filter(m, &node.module) {
                continue;
            }
        }
        if let Some(f) = file_filter {
            let fp = effective_file_path_meta(&node);
            if !matches_file_filter(f, fp.as_deref()) {
                continue;
            }
        }
        if let Some(k) = kind_filter {
            if !matches_kind_filter_meta(k, &node) {
                continue;
            }
        }
        if let Some(ref q) = query_filter {
            if !matches_explore_query_meta(q, &node) {
                continue;
            }
        }
        matching.push((node, access));
    }
    matching.sort_by(|(a, _), (b, _)| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });

    let scoped_sups: Vec<&SuperpositionNode> = if has_node_filters {
        let matching_ids: BTreeSet<&str> = matching.iter().map(|(n, _)| n.id.as_str()).collect();
        visible_sups
            .into_iter()
            .filter(|sup| matching_ids.contains(sup.node_id.as_str()))
            .collect()
    } else {
        visible_sups
    };

    if summary_only {
        let mut sup_by_module: BTreeMap<String, usize> = BTreeMap::new();
        for sup in &scoped_sups {
            if let Some(node) = input.graph.get_node_meta(&sup.node_id) {
                *sup_by_module.entry(node.module.to_string()).or_default() += 1;
            }
        }
        let mut by_kind_total: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut modules_map: BTreeMap<String, ModuleSummaryBucket> = BTreeMap::new();
        for (node, _) in &matching {
            let k = node_kind_str(&node.kind);
            *by_kind_total.entry(k).or_default() += 1;
            let entry = modules_map.entry(node.module.to_string()).or_default();
            if let Some(fp) = effective_file_path_meta(node) {
                entry.files.insert(fp);
            }
            entry.node_count += 1;
            *entry.by_kind.entry(k).or_default() += 1;
        }
        let all_modules: Vec<Value> = modules_map
            .into_iter()
            .map(|(module, bucket)| {
                let sup_count = sup_by_module.get(&module).copied().unwrap_or(0);
                json!({
                    "module": module,
                    "files": bucket.files.into_iter().collect::<Vec<_>>(),
                    "nodeCount": bucket.node_count,
                    "byKind": bucket.by_kind,
                    "activeSuperpositions": sup_count,
                })
            })
            .collect();
        let total_modules = all_modules.len();
        let offset = cursor.unwrap_or(0);
        let default_paged =
            limit.is_none() && total_modules > DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT;
        let page_limit = limit.unwrap_or_else(|| {
            if default_paged {
                DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT
            } else {
                total_modules.max(1)
            }
        });
        let (mod_slice, modules_truncated, next_cursor) =
            paginate_slice(&all_modules, offset, page_limit);
        let modules: Vec<Value> = mod_slice.to_vec();

        let matching_ids: Option<BTreeSet<&str>> = has_node_filters
            .then(|| matching.iter().map(|(n, _)| n.id.as_str()).collect());
        let registered_targets = |targets: &[NodeId]| -> bool {
            if let Some(pol) = policy {
                if targets.iter().any(|tid| {
                    input.graph.get_node_meta(tid).is_some_and(|n| {
                        classify_node_meta_read_access(&n, Some(pol)) == NodeReadAccess::Denied
                    })
                }) {
                    return false;
                }
            }
            if targets.is_empty() {
                !has_node_filters
            } else if let Some(ref ids) = matching_ids {
                targets.iter().any(|tid| ids.contains(tid.as_str()))
            } else {
                targets.iter().any(|tid| {
                    input.graph.get_node_meta(tid).is_some_and(|n| {
                        classify_node_meta_read_access(&n, policy) != NodeReadAccess::Denied
                    })
                })
            }
        };
        let registered_count = match input.registered_witnesses {
            RegisteredWitnesses::Index(idx) => idx
                .iter()
                .filter(|w| registered_targets(&w.target_nodes))
                .count(),
            RegisteredWitnesses::Summaries(s) => s
                .iter()
                .filter(|w| registered_targets(&w.target_nodes))
                .count(),
        };
        let discovered_count = if let Some(disc) = input.discovered_witnesses {
            let matching_meta_refs: Option<Vec<&SemanticNodeMeta>> =
                has_node_filters.then(|| matching.iter().map(|(n, _)| n.as_ref()).collect());
            let (cnt, denied_any) = if let Some(pol) = policy {
                disc.count_visible_suites_meta(
                    input.graph,
                    matching_meta_refs.as_deref(),
                    Some(|n: &SemanticNodeMeta| {
                        classify_node_meta_read_access(n, Some(pol)) == NodeReadAccess::Denied
                    }),
                )
            } else {
                disc.count_visible_suites_meta::<fn(&SemanticNodeMeta) -> bool>(
                    input.graph,
                    matching_meta_refs.as_deref(),
                    None,
                )
            };
            if denied_any {
                acl_filtered = true;
            }
            cnt
        } else {
            0
        };

        let mut out = json!({
            "ok": true,
            "frontier": input.frontier,
            "summaryOnly": true,
            "moduleLimit": DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT,
            "nodeCount": matching.len(),
            "totalMatching": matching.len(),
            "moduleCount": total_modules,
            "returnedModuleCount": modules.len(),
            "modules": modules,
            "modulesTruncated": modules_truncated,
            "truncated": modules_truncated,
            "nextCursor": next_cursor,
            "byKind": by_kind_total,
            "activeSuperpositionCount": scoped_sups.len(),
            "activeCausalConflictCount": all_causal_conflicts.len(),
            "totalConflictCount": scoped_sups.len() + all_causal_conflicts.len(),
            "pendingPatchCount": input.pending_patch_ids.len(),
            "quarantinedPatchCount": input.quarantined_patch_count,
            "witnessCount": registered_count + discovered_count,
            "finalityCount": input.finality.records.len(),
        });
        if default_paged {
            out["defaultPaged"] = json!(true);
        }
        if acl_filtered {
            out["filtered"] = json!(true);
        }
        return Ok(out);
    }

    let total_matching = matching.len();
    let offset = cursor.unwrap_or(0);
    let default_paged = limit.is_none() && total_matching > DEFAULT_STATUS_INLINE_NODE_THRESHOLD;
    let page_limit = limit.unwrap_or_else(|| {
        if default_paged {
            DEFAULT_STATUS_NODE_LIMIT
        } else {
            total_matching.max(1)
        }
    });
    let page_nodes: Vec<Value> = matching
        .iter()
        .skip(offset)
        .take(page_limit)
        .map(|(n, access)| node_explore_entry_meta(n, *access))
        .collect();
    let returned = page_nodes.len();
    let truncated = offset.saturating_add(returned) < total_matching;
    let next_cursor = truncated.then(|| format!("offset:{}", offset + returned));

    let active_superposition_count = scoped_sups.len();
    let (sup_slice, sups_truncated) = if include_details {
        (scoped_sups.as_slice(), false)
    } else {
        tail_slice(&scoped_sups, DEFAULT_STATUS_HISTORY_LIMIT)
    };
    let sup_owned: Vec<SuperpositionNode> = sup_slice.iter().map(|s| (*s).clone()).collect();
    let active_superpositions = format_superpositions_for_mcp(
        &sup_owned,
        input.graph,
        policy,
        None,
        Some(input.finality),
        raw_superpositions,
    );

    let active_causal_conflict_count = all_causal_conflicts.len();
    let (active_causal_conflicts, conflicts_truncated) = if include_details {
        (all_causal_conflicts, false)
    } else {
        let (slice, trunc) = tail_slice(&all_causal_conflicts, DEFAULT_STATUS_HISTORY_LIMIT);
        (slice.to_vec(), trunc)
    };

    let pending_patch_count = input.pending_patch_ids.len();
    let (pending_patches, pending_truncated) = if include_details {
        (input.pending_patch_ids, false)
    } else {
        tail_slice(input.pending_patch_ids, DEFAULT_STATUS_HISTORY_LIMIT)
    };

    let mut out = json!({
        "ok": true,
        "frontier": input.frontier,
        "inlineNodeThreshold": DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
        "historyLimit": DEFAULT_STATUS_HISTORY_LIMIT,
        "nodeCount": returned,
        "returnedNodeCount": returned,
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "nodes": page_nodes,
        "pendingPatchCount": pending_patch_count,
        "pendingPatches": pending_patches,
        "pendingPatchesTruncated": pending_truncated,
        "activeSuperpositionCount": active_superposition_count,
        "activeSuperpositions": active_superpositions,
        "activeSuperpositionsTruncated": sups_truncated,
        "activeCausalConflictCount": active_causal_conflict_count,
        "activeCausalConflicts": active_causal_conflicts,
        "activeCausalConflictsTruncated": conflicts_truncated,
    });
    if default_paged {
        out["defaultPaged"] = json!(true);
    }
    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Build the `ket_explore` response from a base status payload and graph.
///
/// Applies read capabilities, optional filters (`module`, `file`, `kind`, `query`),
/// deterministic pagination (`limit`, `cursor`), and `summaryOnly` compaction while staying
/// backwards compatible when called with no filter arguments.
pub fn build_explore_response(
    raw_status: &Value,
    graph: &SemanticGraph,
    active_superpositions_source: &[SuperpositionNode],
    finality: &FinalityController,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let module_filter = args["module"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let file_filter = args["file"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind_filter = args["kind"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_filter = args["query"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let limit = parse_positive_limit(args, MAX_EXPLORE_LIMIT)?;
    let cursor = parse_cursor(args)?;
    let summary_only = args["summaryOnly"].as_bool().unwrap_or(false);
    let raw_superpositions = args["raw"].as_bool().unwrap_or(false);

    let has_node_filters = module_filter.is_some()
        || file_filter.is_some()
        || kind_filter.is_some()
        || query_filter.is_some();
    let has_explore_opts = has_node_filters || limit.is_some() || cursor.is_some() || summary_only;

    let base_status = match policy {
        Some(pol) => filter_status_payload_for_policy(raw_status, graph, pol),
        None => raw_status.clone(),
    };
    let formatted_superpositions = format_superpositions_for_mcp(
        active_superpositions_source,
        graph,
        policy,
        None,
        Some(finality),
        raw_superpositions,
    );

    let mut acl_filtered = base_status["filtered"].as_bool().unwrap_or(false)
        || (formatted_superpositions.len() < active_superpositions_source.len()
            && policy.is_some())
        || policy.is_some_and(|pol| graph_has_any_denied_node(graph, pol));

    let candidate_metas = collect_filtered_node_metas(graph, module_filter, file_filter);
    let mut matching: Vec<(Arc<SemanticNodeMeta>, NodeReadAccess)> = Vec::new();
    for node in candidate_metas {
        let access = classify_node_meta_read_access(&node, policy);
        if access == NodeReadAccess::Denied {
            if policy.is_some() {
                acl_filtered = true;
            }
            continue;
        }
        if let Some(m) = module_filter {
            if !matches_module_filter(m, &node.module) {
                continue;
            }
        }
        if let Some(f) = file_filter {
            let fp = effective_file_path_meta(&node);
            if !matches_file_filter(f, fp.as_deref()) {
                continue;
            }
        }
        if let Some(k) = kind_filter {
            if !matches_kind_filter_meta(k, &node) {
                continue;
            }
        }
        if let Some(ref q) = query_filter {
            if !matches_explore_query_meta(q, &node) {
                continue;
            }
        }
        matching.push((node, access));
    }
    matching.sort_by(|(a, _), (b, _)| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });

    if !has_explore_opts {
        let mut out = base_status;
        if let Some(obj) = out.as_object_mut() {
            obj.remove("summaryOnly");
            obj.remove("nodesOmitted");
        }
        let nodes: Vec<Value> = matching
            .iter()
            .map(|(n, access)| node_explore_entry_meta(n, *access))
            .collect();
        let total = nodes.len();
        out["nodeCount"] = json!(total);
        out["totalMatching"] = json!(total);
        out["truncated"] = json!(false);
        out["nextCursor"] = Value::Null;
        out["nodes"] = Value::Array(nodes);
        out["activeSuperpositions"] = Value::Array(formatted_superpositions);
        if acl_filtered {
            out["filtered"] = json!(true);
        }
        return Ok(out);
    }

    let matching_ids: BTreeSet<&str> = matching.iter().map(|(n, _)| n.id.as_str()).collect();

    let active_superpositions: Vec<Value> = formatted_superpositions
        .into_iter()
        .filter(|sup| {
            !has_node_filters
                || sup["nodeId"]
                    .as_str()
                    .is_some_and(|nid| matching_ids.contains(nid))
        })
        .collect();
    let active_causal_conflicts: Vec<Value> = base_status["activeCausalConflicts"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    if summary_only {
        let mut sup_by_module: BTreeMap<String, usize> = BTreeMap::new();
        for sup in &active_superpositions {
            if let Some(nid) = sup["nodeId"].as_str() {
                if let Some(node) = graph.get_node_meta(nid) {
                    *sup_by_module.entry(node.module.to_string()).or_default() += 1;
                }
            }
        }
        let mut by_kind_total: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut modules_map: BTreeMap<String, ModuleSummaryBucket> = BTreeMap::new();
        for (node, _) in &matching {
            let k = node_kind_str(&node.kind);
            *by_kind_total.entry(k).or_default() += 1;
            let entry = modules_map.entry(node.module.to_string()).or_default();
            if let Some(fp) = effective_file_path_meta(node) {
                entry.files.insert(fp);
            }
            entry.node_count += 1;
            *entry.by_kind.entry(k).or_default() += 1;
        }
        let all_modules: Vec<Value> = modules_map
            .into_iter()
            .map(|(module, bucket)| {
                let sup_count = sup_by_module.get(&module).copied().unwrap_or(0);
                json!({
                    "module": module,
                    "files": bucket.files.into_iter().collect::<Vec<_>>(),
                    "nodeCount": bucket.node_count,
                    "byKind": bucket.by_kind,
                    "activeSuperpositions": sup_count,
                })
            })
            .collect();
        let total_modules = all_modules.len();
        let offset = cursor.unwrap_or(0);
        let default_paged =
            limit.is_none() && total_modules > DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT;
        let page_limit = limit.unwrap_or_else(|| {
            if default_paged {
                DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT
            } else {
                total_modules.max(1)
            }
        });
        let (mod_slice, modules_truncated, next_cursor) =
            paginate_slice(&all_modules, offset, page_limit);
        let modules: Vec<Value> = mod_slice.to_vec();
        let pending_count = base_status["pendingPatches"].as_array().map_or(0, Vec::len);
        let quarantined_count = base_status["quarantinedPatches"]
            .as_array()
            .map_or(0, Vec::len);
        let count_visible_witnesses = |arr_opt: Option<&Vec<Value>>| -> usize {
            arr_opt.map_or(0, |arr| {
                arr.iter()
                    .filter(|w| {
                        let targets = w["targetNodes"].as_array();
                        match targets {
                            Some(ts) if !ts.is_empty() => ts
                                .iter()
                                .filter_map(Value::as_str)
                                .any(|tid| matching_ids.contains(tid)),
                            _ => !has_node_filters,
                        }
                    })
                    .count()
            })
        };
        let witness_count = count_visible_witnesses(base_status["registeredWitnesses"].as_array())
            + count_visible_witnesses(base_status["testWitnesses"].as_array());
        let finality_count = base_status["finality"]
            .as_object()
            .map_or(0, serde_json::Map::len);
        let mut out = json!({
            "ok": true,
            "frontier": base_status["frontier"],
            "summaryOnly": true,
            "moduleLimit": DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT,
            "nodeCount": matching.len(),
            "totalMatching": matching.len(),
            "moduleCount": total_modules,
            "returnedModuleCount": modules.len(),
            "modules": modules,
            "modulesTruncated": modules_truncated,
            "truncated": modules_truncated,
            "nextCursor": next_cursor,
            "byKind": by_kind_total,
            "activeSuperpositionCount": active_superpositions.len(),
            "activeCausalConflictCount": active_causal_conflicts.len(),
            "totalConflictCount": active_superpositions.len() + active_causal_conflicts.len(),
            "pendingPatchCount": pending_count,
            "quarantinedPatchCount": quarantined_count,
            "witnessCount": witness_count,
            "finalityCount": finality_count,
        });
        if default_paged {
            out["defaultPaged"] = json!(true);
        }
        if acl_filtered {
            out["filtered"] = json!(true);
        }
        return Ok(out);
    }

    let total_matching = matching.len();
    let offset = cursor.unwrap_or(0);
    let page_limit = limit.unwrap_or_else(|| total_matching.max(1));
    let page_nodes: Vec<Value> = matching
        .iter()
        .skip(offset)
        .take(page_limit)
        .map(|(n, access)| node_explore_entry_meta(n, *access))
        .collect();
    let returned = page_nodes.len();
    let truncated = offset.saturating_add(returned) < total_matching;
    let next_cursor = truncated.then(|| format!("offset:{}", offset + returned));

    let mut out = json!({
        "ok": true,
        "frontier": base_status["frontier"],
        "nodeCount": returned,
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "nodes": page_nodes,
        "pendingPatches": base_status["pendingPatches"],
        "activeSuperpositions": active_superpositions,
        "activeCausalConflicts": active_causal_conflicts,
    });
    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Collect direct callers and cross-language polyglot callers of lightweight `target`, respecting
/// `policy` without decoding heavy node bodies.
pub(crate) fn collect_direct_callers_meta(
    graph: &SemanticGraph,
    target: &SemanticNodeMeta,
    policy: Option<&CapabilityPolicy>,
) -> Vec<ReferenceLink> {
    let mut links: BTreeMap<NodeId, ReferenceLink> = BTreeMap::new();

    for caller_id in graph.incoming_referrers(&target.id) {
        if caller_id == target.id {
            continue;
        }
        let Some(caller_arc) = graph.get_node_meta(&caller_id) else {
            continue;
        };
        let caller = caller_arc.as_ref();
        let access = classify_node_meta_read_access(caller, policy);
        if access == NodeReadAccess::Denied {
            continue;
        }
        let mut kinds = BTreeSet::new();
        if access == NodeReadAccess::ContractStub {
            if extract_contract_refs(&caller.contract, caller.is_span_indexed())
                .iter()
                .any(|id| id == &target.id)
            {
                kinds.insert("uses_type".to_string());
            } else {
                for edge in &caller.edges {
                    if edge.to == target.id && edge.kind == EdgeKind::UsesType {
                        kinds.insert(edge_kind_str(&edge.kind).to_string());
                    }
                }
            }
        } else {
            for edge in &caller.edges {
                if edge.to == target.id && edge.kind != EdgeKind::OrderedAfter {
                    kinds.insert(edge_kind_str(&edge.kind).to_string());
                }
            }
            if kinds.is_empty()
                && (caller.body_refs.iter().any(|id| id == &target.id)
                    || extract_contract_refs(&caller.contract, caller.is_span_indexed())
                        .iter()
                        .any(|id| id == &target.id))
            {
                kinds.insert("references".to_string());
            }
        }
        if kinds.is_empty() {
            continue;
        }
        let entry = links
            .entry(caller.id.clone())
            .or_insert_with(|| ReferenceLink {
                node_id: caller.id.clone(),
                edge_kinds: BTreeSet::new(),
                via_resource: None,
            });
        entry.edge_kinds.extend(kinds);
    }

    for edge in &target.edges {
        if edge.kind != EdgeKind::Implements {
            continue;
        }
        let Some(resource_arc) = graph.get_node_meta(&edge.to) else {
            continue;
        };
        let resource = resource_arc.as_ref();
        if !resource.kind.is_polyglot_resource()
            || classify_node_meta_read_access(resource, policy) == NodeReadAccess::Denied
        {
            continue;
        }
        for consumer_id in graph.incoming_referrers(&resource.id) {
            if consumer_id == target.id {
                continue;
            }
            let Some(consumer_arc) = graph.get_node_meta(&consumer_id) else {
                continue;
            };
            let consumer = consumer_arc.as_ref();
            if classify_node_meta_read_access(consumer, policy) == NodeReadAccess::Denied {
                continue;
            }
            if !consumer
                .edges
                .iter()
                .any(|e| e.to == resource.id && e.kind == EdgeKind::UsesResource)
            {
                continue;
            }
            let entry = links
                .entry(consumer.id.clone())
                .or_insert_with(|| ReferenceLink {
                    node_id: consumer.id.clone(),
                    edge_kinds: BTreeSet::new(),
                    via_resource: Some(resource.id.clone()),
                });
            entry.edge_kinds.insert("uses_resource".to_string());
            if entry.via_resource.is_none() {
                entry.via_resource = Some(resource.id.clone());
            }
        }
    }

    sort_reference_links(graph, links)
}

/// Collect direct callees and cross-language polyglot targets referenced by lightweight `source`,
/// respecting `policy` and withholding body-internal edges for `ContractStub` (`BodyOnly`) nodes
/// without decoding heavy node bodies.
pub(crate) fn collect_direct_callees_meta(
    graph: &SemanticGraph,
    source: &SemanticNodeMeta,
    source_access: NodeReadAccess,
    policy: Option<&CapabilityPolicy>,
) -> Vec<ReferenceLink> {
    let mut links: BTreeMap<NodeId, ReferenceLink> = BTreeMap::new();

    if source_access == NodeReadAccess::ContractStub {
        for ref_id in extract_contract_refs(&source.contract, source.is_span_indexed()) {
            if ref_id == source.id {
                continue;
            }
            let Some(callee_arc) = graph.get_node_meta(&ref_id) else {
                continue;
            };
            let callee = callee_arc.as_ref();
            if classify_node_meta_read_access(callee, policy) == NodeReadAccess::Denied {
                continue;
            }
            let entry = links
                .entry(callee.id.clone())
                .or_insert_with(|| ReferenceLink {
                    node_id: callee.id.clone(),
                    edge_kinds: BTreeSet::new(),
                    via_resource: None,
                });
            entry.edge_kinds.insert("uses_type".to_string());
        }
        return sort_reference_links(graph, links);
    }

    for edge in &source.edges {
        if edge.kind == EdgeKind::OrderedAfter || edge.to == source.id {
            continue;
        }
        let Some(callee_arc) = graph.get_node_meta(&edge.to) else {
            continue;
        };
        let callee = callee_arc.as_ref();
        if classify_node_meta_read_access(callee, policy) == NodeReadAccess::Denied {
            continue;
        }
        let entry = links
            .entry(callee.id.clone())
            .or_insert_with(|| ReferenceLink {
                node_id: callee.id.clone(),
                edge_kinds: BTreeSet::new(),
                via_resource: None,
            });
        entry
            .edge_kinds
            .insert(edge_kind_str(&edge.kind).to_string());

        if edge.kind == EdgeKind::UsesResource && callee.kind.is_polyglot_resource() {
            for provider_id in graph.incoming_referrers(&callee.id) {
                if provider_id == source.id {
                    continue;
                }
                let Some(provider_arc) = graph.get_node_meta(&provider_id) else {
                    continue;
                };
                let provider = provider_arc.as_ref();
                if provider.kind == NodeKind::Asset
                    || classify_node_meta_read_access(provider, policy) == NodeReadAccess::Denied
                {
                    continue;
                }
                if !provider
                    .edges
                    .iter()
                    .any(|pe| pe.to == callee.id && pe.kind == EdgeKind::Implements)
                {
                    continue;
                }
                let p_entry = links
                    .entry(provider.id.clone())
                    .or_insert_with(|| ReferenceLink {
                        node_id: provider.id.clone(),
                        edge_kinds: BTreeSet::new(),
                        via_resource: Some(callee.id.clone()),
                    });
                p_entry.edge_kinds.insert("implements".to_string());
                if p_entry.via_resource.is_none() {
                    p_entry.via_resource = Some(callee.id.clone());
                }
            }
        }
    }

    for ref_id in source
        .body_refs
        .iter()
        .map(ket_core::SharedStr::as_str)
        .map(str::to_owned)
        .chain(extract_contract_refs(
            &source.contract,
            source.is_span_indexed(),
        ))
    {
        if ref_id == source.id || links.contains_key(&ref_id) {
            continue;
        }
        let Some(callee_arc) = graph.get_node_meta(&ref_id) else {
            continue;
        };
        let callee = callee_arc.as_ref();
        if classify_node_meta_read_access(callee, policy) == NodeReadAccess::Denied {
            continue;
        }
        let entry = links
            .entry(callee.id.clone())
            .or_insert_with(|| ReferenceLink {
                node_id: callee.id.clone(),
                edge_kinds: BTreeSet::new(),
                via_resource: None,
            });
        entry.edge_kinds.insert("references".to_string());
    }

    sort_reference_links(graph, links)
}

fn sort_reference_links(
    graph: &SemanticGraph,
    links: BTreeMap<NodeId, ReferenceLink>,
) -> Vec<ReferenceLink> {
    let mut keyed: Vec<((String, String, String), ReferenceLink)> = links
        .into_values()
        .map(|link| {
            let key = graph.get_node_meta(&link.node_id).map_or_else(
                || (String::new(), String::new(), link.node_id.clone()),
                |n| (n.module.to_string(), n.name.clone(), n.id.clone()),
            );
            (key, link)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.into_iter().map(|(_, link)| link).collect()
}

pub(crate) enum QueryMatcher {
    Substring {
        needle: String,
        case_sensitive: bool,
    },
    Regex(Box<Regex>),
}

impl QueryMatcher {
    fn compile(pattern: &str, use_regex: bool, case_sensitive: bool) -> Result<Self, String> {
        if !use_regex {
            let needle = if case_sensitive {
                pattern.to_string()
            } else {
                pattern.to_ascii_lowercase()
            };
            return Ok(Self::Substring {
                needle,
                case_sensitive,
            });
        }
        if pattern.len() > MAX_REGEX_PATTERN_LEN {
            return Err(format!(
                "Regex pattern exceeds maximum length of {MAX_REGEX_PATTERN_LEN} bytes"
            ));
        }
        let re = RegexBuilder::new()
            .configure(
                RegexConfig::new()
                    .nfa_size_limit(Some(REGEX_NFA_SIZE_LIMIT))
                    .dfa_size_limit(Some(REGEX_DFA_SIZE_LIMIT)),
            )
            .syntax(
                SyntaxConfig::new()
                    .case_insensitive(!case_sensitive)
                    .nest_limit(REGEX_NEST_LIMIT),
            )
            .build(pattern)
            .map_err(|e| format!("Invalid regex pattern: {e}"))?;
        Ok(Self::Regex(Box::new(re)))
    }

    pub(crate) fn is_match_fast(&self, text: &str) -> bool {
        match self {
            Self::Substring {
                needle,
                case_sensitive: true,
            } => text.contains(needle.as_str()),
            Self::Substring {
                needle,
                case_sensitive: false,
            } => super::search_index::contains_ascii_ci(text.as_bytes(), needle.as_bytes()),
            Self::Regex(re) => re.is_match(text),
        }
    }
}

pub(crate) fn collect_code_context_lines(
    code: &str,
    matcher: &QueryMatcher,
) -> (Vec<usize>, Vec<Value>) {
    let lines: Vec<&str> = code.lines().collect();
    let mut matched_indices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if matcher.is_match_fast(line) {
            matched_indices.push(idx);
        }
    }
    if matched_indices.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let matched_set: BTreeSet<usize> = matched_indices.iter().copied().collect();
    let mut window_indices = BTreeSet::new();
    for &idx in &matched_indices {
        if idx > 0 {
            window_indices.insert(idx - 1);
        }
        window_indices.insert(idx);
        if idx + 1 < lines.len() {
            window_indices.insert(idx + 1);
        }
        if window_indices.len() >= MAX_CONTEXT_LINES_PER_NODE {
            break;
        }
    }
    let context_lines: Vec<Value> = window_indices
        .into_iter()
        .take(MAX_CONTEXT_LINES_PER_NODE)
        .map(|idx| {
            json!({
                "line": idx + 1,
                "text": lines[idx],
                "isMatch": matched_set.contains(&idx),
            })
        })
        .collect();
    let matched_line_numbers: Vec<usize> = matched_indices.into_iter().map(|i| i + 1).collect();
    (matched_line_numbers, context_lines)
}

/// Execute `ket_search` using an optional [`super::search_index::SearchIndexCache`].
///
/// Uses indexed candidate lookup and falls back to direct execution for graph queries
/// (`callersOf` / `calleesOf`) and pinned historical snapshots.
pub fn execute_search_with_index<'a, S, M>(
    live_graph: &'a SemanticGraph,
    live_frontier: &'a str,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
    search_index: Option<&super::search_index::SearchIndexCache>,
    lookup_snapshot: S,
    find_snapshot_by_merkle: M,
) -> Result<Value, String>
where
    S: Fn(&str) -> Option<&'a SemanticGraph>,
    M: Fn(&str) -> Option<&'a SemanticGraph>,
{
    let query = args["query"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let incoming_target = args["callersOf"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let outgoing_source = args["calleesOf"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if query.is_none() && incoming_target.is_none() && outgoing_source.is_none() {
        return Err("ket_search requires query, callersOf, or calleesOf".to_string());
    }

    let use_regex = args["regex"].as_bool().unwrap_or(false);
    let case_sensitive = args["caseSensitive"].as_bool().unwrap_or(false);
    let module_filter = args["module"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let file_filter = args["file"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind_filter = args["kind"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = parse_positive_limit(args, MAX_SEARCH_LIMIT)?.unwrap_or(DEFAULT_SEARCH_LIMIT);
    let cursor = SnapshotCursor::parse_optional(args)?;
    let pin_snapshot = match args.get("pinSnapshot") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("pinSnapshot must be a boolean".to_string()),
    };

    let matcher = query
        .map(|q| QueryMatcher::compile(q, use_regex, case_sensitive))
        .transpose()?;

    let query_hash = SnapshotCursor::query_hash(&json!({
        "tool": "ket_search",
        "query": query,
        "regex": use_regex,
        "caseSensitive": case_sensitive,
        "callersOf": incoming_target,
        "calleesOf": outgoing_source,
        "module": module_filter,
        "file": file_filter,
        "kind": kind_filter,
    }));

    let resolved = match resolve_snapshot_for_cursor(
        "ket_search",
        live_frontier,
        live_graph,
        cursor.as_ref(),
        &query_hash,
        pin_snapshot,
        lookup_snapshot,
    )? {
        Ok(snap) => snap,
        Err(stale_reply) => return Ok(stale_reply),
    };

    if incoming_target.is_none() && outgoing_source.is_none() && !resolved.pinned_snapshot {
        if let Some(cache) = search_index {
            let params = super::search_index::IndexedSearchParams {
                graph: resolved.graph,
                frontier: resolved.frontier.as_str(),
                live_frontier,
                merkle_root: resolved.merkle_root.as_str(),
                pinned_snapshot: resolved.pinned_snapshot,
                offset: resolved.offset,
                limit,
                query_hash: query_hash.as_str(),
                query,
                use_regex,
                case_sensitive,
                matcher: matcher.as_ref(),
                module_filter,
                file_filter,
                kind_filter,
                policy,
            };
            return super::search_index::execute_indexed_search_with_cache(
                cache,
                resolved.graph,
                &params,
                find_snapshot_by_merkle,
            );
        }
    }

    execute_search_unindexed_resolved(
        &resolved,
        live_frontier,
        policy,
        incoming_target,
        outgoing_source,
        module_filter,
        file_filter,
        kind_filter,
        limit,
        &query_hash,
        matcher.as_ref(),
    )
}

/// Execute `ket_search` exhaustively without a candidate index (used by parity tests and as the
/// unindexed reference implementation).
#[cfg(test)]
pub(crate) fn execute_search_exhaustive<'a, S>(
    live_graph: &'a SemanticGraph,
    live_frontier: &'a str,
    policy: Option<&CapabilityPolicy>,
    args: &Value,
    lookup_snapshot: S,
) -> Result<Value, String>
where
    S: Fn(&str) -> Option<&'a SemanticGraph>,
{
    execute_search_with_index(
        live_graph,
        live_frontier,
        policy,
        args,
        None,
        lookup_snapshot,
        |_| None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_search_unindexed_resolved(
    resolved: &ResolvedSnapshot<'_>,
    live_frontier: &str,
    policy: Option<&CapabilityPolicy>,
    incoming_target: Option<&str>,
    outgoing_source: Option<&str>,
    module_filter: Option<&str>,
    file_filter: Option<&str>,
    kind_filter: Option<&str>,
    limit: usize,
    query_hash: &str,
    matcher: Option<&QueryMatcher>,
) -> Result<Value, String> {
    let graph = resolved.graph;
    let frontier = resolved.frontier.as_str();
    let offset = resolved.offset;

    let mut incoming_meta: Option<Value> = None;
    let mut outgoing_meta: Option<Value> = None;
    let mut incoming_map: Option<BTreeMap<NodeId, ReferenceLink>> = None;
    let mut outgoing_map: Option<BTreeMap<NodeId, ReferenceLink>> = None;

    if let Some(target_ref) = incoming_target {
        let Some(target_id) = super::read::resolve_symbol_alias(graph, target_ref) else {
            return Err(format!("Node not found for callersOf: {target_ref}"));
        };
        let target = graph
            .try_get_node_meta(&target_id)?
            .ok_or_else(|| format!("Node not found for callersOf: {target_id}"))?;
        let access = classify_node_meta_read_access(&target, policy);
        if access == NodeReadAccess::Denied {
            let reason = if target.is_opaque_scope() {
                "opaque_scope_read_denied"
            } else if target.kind.is_secret() {
                "secret_scope_read_denied"
            } else {
                "read_module_denied"
            };
            return Ok(super::read::reject_read(reason, None));
        }
        incoming_meta = Some(json!({
            "nodeId": target.id,
            "symbol": format!("{}::{}", target.module, target.name),
            "kind": target.kind,
        }));
        let map = collect_direct_callers_meta(graph, &target, policy)
            .into_iter()
            .map(|l| (l.node_id.clone(), l))
            .collect();
        incoming_map = Some(map);
    }

    if let Some(source_ref) = outgoing_source {
        let Some(source_id) = super::read::resolve_symbol_alias(graph, source_ref) else {
            return Err(format!("Node not found for calleesOf: {source_ref}"));
        };
        let source = graph
            .try_get_node_meta(&source_id)?
            .ok_or_else(|| format!("Node not found for calleesOf: {source_id}"))?;
        let access = classify_node_meta_read_access(&source, policy);
        if access == NodeReadAccess::Denied {
            let reason = if source.is_opaque_scope() {
                "opaque_scope_read_denied"
            } else if source.kind.is_secret() {
                "secret_scope_read_denied"
            } else {
                "read_module_denied"
            };
            return Ok(super::read::reject_read(reason, None));
        }
        outgoing_meta = Some(json!({
            "nodeId": source.id,
            "symbol": format!("{}::{}", source.module, source.name),
            "kind": source.kind,
        }));
        let map = collect_direct_callees_meta(graph, &source, access, policy)
            .into_iter()
            .map(|l| (l.node_id.clone(), l))
            .collect();
        outgoing_map = Some(map);
    }

    let mut filtered_by_acl = false;
    let mut candidate_nodes: Vec<Arc<SemanticNodeMeta>> = match (&incoming_map, &outgoing_map) {
        (Some(cm), Some(dm)) => cm
            .keys()
            .filter(|id| dm.contains_key(*id))
            .filter_map(|id| graph.get_node_meta(id))
            .collect(),
        (Some(cm), None) => cm.keys().filter_map(|id| graph.get_node_meta(id)).collect(),
        (None, Some(dm)) => dm.keys().filter_map(|id| graph.get_node_meta(id)).collect(),
        (None, None) => {
            if let Some(pol) = policy {
                filtered_by_acl = graph_has_any_denied_node(graph, pol);
            }
            collect_filtered_node_metas(graph, module_filter, file_filter)
        }
    };
    candidate_nodes.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });

    if let (Some(target_ref), Some(_)) = (incoming_target, policy) {
        if let Some(tid) = super::read::resolve_symbol_alias(graph, target_ref) {
            for inc in graph.incoming_referrers(&tid) {
                if let Some(n) = graph.get_node_meta(&inc) {
                    if classify_node_meta_read_access(&n, policy) == NodeReadAccess::Denied {
                        filtered_by_acl = true;
                        break;
                    }
                }
            }
        }
    }
    if let (Some(source_ref), Some(_)) = (outgoing_source, policy) {
        if let Some(sid) = super::read::resolve_symbol_alias(graph, source_ref) {
            if let Some(src) = graph.get_node_meta(&sid) {
                for e in &src.edges {
                    if let Some(n) = graph.get_node_meta(&e.to) {
                        if classify_node_meta_read_access(&n, policy) == NodeReadAccess::Denied {
                            filtered_by_acl = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    let mut total_matching = 0usize;
    let mut results = Vec::new();

    for node in candidate_nodes {
        let access = classify_node_meta_read_access(&node, policy);
        if access == NodeReadAccess::Denied {
            if policy.is_some() {
                filtered_by_acl = true;
            }
            continue;
        }
        if let Some(m) = module_filter {
            if !matches_module_filter(m, &node.module) {
                continue;
            }
        }
        let file = effective_file_path_meta(&node);
        if let Some(f) = file_filter {
            if !matches_file_filter(f, file.as_deref()) {
                continue;
            }
        }
        if let Some(k) = kind_filter {
            if !matches_kind_filter_meta(k, &node) {
                continue;
            }
        }

        let symbol = format!("{}::{}", node.module, node.name);
        let mut matched_in = Vec::new();
        let mut matched_lines = Vec::new();
        let mut context_lines = Vec::new();

        if let Some(re) = matcher {
            let need_page_item = total_matching >= offset && results.len() < limit;
            if re.is_match_fast(&node.name) || re.is_match_fast(&symbol) {
                matched_in.push("symbol");
            }
            if re.is_match_fast(&node.contract.signature) {
                matched_in.push("signature");
            }
            if need_page_item || matched_in.is_empty() {
                let rendered = match render_safe_node_code_from_meta(&node, graph)? {
                    Some(stub_or_redacted) => stub_or_redacted,
                    None => render_safe_code_for_meta(&node, graph)?,
                };
                let (line_nums, ctx) = collect_code_context_lines(&rendered, re);
                if !line_nums.is_empty() {
                    matched_in.push("code");
                    matched_lines = line_nums;
                    context_lines = ctx;
                }
            }
            if matched_in.is_empty() {
                continue;
            }
        }

        let match_idx = total_matching;
        total_matching += 1;
        if match_idx < offset || results.len() >= limit {
            continue;
        }

        let mut item = json!({
            "nodeId": node.id,
            "symbol": symbol,
            "module": node.module,
            "name": node.name,
            "file": file,
            "kind": node.kind,
            "language": node.language,
            "signature": node.contract.signature,
        });

        if !matched_in.is_empty() {
            item["matchedIn"] = json!(matched_in);
            item["matchedLines"] = json!(matched_lines);
            item["contextLines"] = json!(context_lines);
        }

        let mut edge_kinds = BTreeSet::new();
        let mut via_resource: Option<String> = None;
        let relation = match (
            incoming_map.as_ref().and_then(|m| m.get(&node.id)),
            outgoing_map.as_ref().and_then(|m| m.get(&node.id)),
        ) {
            (Some(c), Some(d)) => {
                edge_kinds.extend(c.edge_kinds.iter().cloned());
                edge_kinds.extend(d.edge_kinds.iter().cloned());
                via_resource = c.via_resource.clone().or_else(|| d.via_resource.clone());
                Some("caller_and_callee")
            }
            (Some(c), None) => {
                edge_kinds.extend(c.edge_kinds.iter().cloned());
                via_resource.clone_from(&c.via_resource);
                Some("caller")
            }
            (None, Some(d)) => {
                edge_kinds.extend(d.edge_kinds.iter().cloned());
                via_resource.clone_from(&d.via_resource);
                Some("callee")
            }
            (None, None) => None,
        };
        if let Some(rel) = relation {
            item["relation"] = json!(rel);
            item["edgeKinds"] = json!(edge_kinds.into_iter().collect::<Vec<_>>());
            if let Some(res_id) = via_resource {
                item["viaResource"] = json!(res_id);
            }
        }

        if access == NodeReadAccess::ContractStub {
            item["redacted"] = json!(true);
            item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
        } else if access == NodeReadAccess::RedactedSecret {
            item["redacted"] = json!(true);
        }

        results.push(item);
    }

    let next_offset = offset.saturating_add(results.len());
    let truncated = next_offset < total_matching;
    let next_cursor = truncated.then(|| {
        SnapshotCursor::new(frontier, &resolved.merkle_root, query_hash, next_offset).encode()
    });
    let mut out = json!({
        "ok": true,
        "frontier": frontier,
        "merkleRoot": resolved.merkle_root,
        "pinnedSnapshot": resolved.pinned_snapshot,
        "offset": offset,
        "limit": limit,
        "count": results.len(),
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "filtered": filtered_by_acl,
        "matches": results,
    });
    if resolved.pinned_snapshot {
        out["currentFrontier"] = json!(live_frontier);
    }
    if let Some(meta) = incoming_meta {
        out["callersOf"] = meta;
    }
    if let Some(meta) = outgoing_meta {
        out["calleesOf"] = meta;
    }
    Ok(out)
}
