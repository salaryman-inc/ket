//! Filtered semantic graph exploration, bounded regex/substring search, and polyglot
//! caller/callee traversal with read-capability enforcement.

use super::read::{
    classify_node_meta_read_access, filter_status_payload_for_policy, render_safe_code_for_meta,
    render_safe_node_code_from_meta, NodeReadAccess, RegisteredWitnesses,
};
use super::superposition::format_superpositions_for_mcp;
use super::witness_index::DiscoveredWitnessIndex;
use ket_core::{
    extract_contract_refs, CausalConflict, EdgeKind, FinalityController, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SemanticNodeMeta, SuperpositionNode,
};
use ket_crypto::CapabilityPolicy;
use regex_automata::meta::{Builder as RegexBuilder, Config as RegexConfig, Regex};
use regex_automata::util::syntax::Config as SyntaxConfig;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_EXPLORE_LIMIT: usize = 1000;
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
pub(crate) fn effective_file_path(node: &SemanticNode) -> Option<String> {
    ket_core::effective_file_path_for_node(node)
}

pub(crate) const fn node_kind_str(kind: &NodeKind) -> &'static str {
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

fn parse_positive_limit(args: &Value, max: usize) -> Result<Option<usize>, String> {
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

fn parse_cursor(args: &Value) -> Result<Option<usize>, String> {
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

/// Returns `true` when `args` requests filtered, paginated, or summary-only `ket_explore` output
/// that can be computed directly from the graph without materializing a full `ket_status` payload.
pub(crate) fn has_explore_options(args: &Value) -> bool {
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
pub(crate) struct DirectExploreInput<'a> {
    pub(crate) frontier: &'a str,
    pub(crate) graph: &'a SemanticGraph,
    pub(crate) pending_patch_ids: &'a [String],
    pub(crate) quarantined_patch_count: usize,
    pub(crate) active_superpositions: &'a [SuperpositionNode],
    pub(crate) active_causal_conflicts: &'a [CausalConflict],
    pub(crate) finality: &'a FinalityController,
    pub(crate) registered_witnesses: RegisteredWitnesses<'a>,
    pub(crate) discovered_witnesses: Option<&'a DiscoveredWitnessIndex>,
    pub(crate) secret_audit_filtered: bool,
}

fn causal_conflict_allowed(
    conflict: &CausalConflict,
    graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> bool {
    let target_id = match &conflict.assumption {
        ket_core::Assumption::Contract { node_id, .. }
        | ket_core::Assumption::BehaviorTag { node_id, .. } => Some(node_id.as_str()),
        ket_core::Assumption::Query { .. } => None,
    };
    target_id.is_none_or(|nid| {
        graph
            .get_node_meta(nid)
            .is_none_or(|n| classify_node_meta_read_access(&n, Some(policy)) != NodeReadAccess::Denied)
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
pub(crate) fn build_explore_direct(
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
    let summary_only = args["summaryOnly"].as_bool().unwrap_or(false);
    let raw_superpositions = args["raw"].as_bool().unwrap_or(false);

    let has_node_filters = module_filter.is_some()
        || file_filter.is_some()
        || kind_filter.is_some()
        || query_filter.is_some();

    let formatted_superpositions = format_superpositions_for_mcp(
        input.active_superpositions,
        input.graph,
        policy,
        None,
        Some(input.finality),
        raw_superpositions,
    );

    let mut acl_filtered = input.secret_audit_filtered
        || (formatted_superpositions.len() < input.active_superpositions.len() && policy.is_some())
        || policy.is_some_and(|pol| graph_has_any_denied_node(input.graph, pol));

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

    let active_superpositions: Vec<Value> = if has_node_filters {
        let matching_ids: BTreeSet<&str> = matching.iter().map(|(n, _)| n.id.as_str()).collect();
        formatted_superpositions
            .into_iter()
            .filter(|sup| {
                sup["nodeId"]
                    .as_str()
                    .is_some_and(|nid| matching_ids.contains(nid))
            })
            .collect()
    } else {
        formatted_superpositions
    };

    let active_causal_conflicts: Vec<Value> = input
        .active_causal_conflicts
        .iter()
        .filter(|c| {
            let allowed = policy.is_none_or(|p| causal_conflict_allowed(c, input.graph, p));
            if !allowed {
                acl_filtered = true;
            }
            allowed
        })
        .map(|c| json!(c))
        .collect();

    if summary_only {
        let mut sup_by_module: BTreeMap<String, usize> = BTreeMap::new();
        for sup in &active_superpositions {
            if let Some(nid) = sup["nodeId"].as_str() {
                if let Some(node) = input.graph.get_node_meta(nid) {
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
        let modules: Vec<Value> = modules_map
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
            "nodeCount": matching.len(),
            "totalMatching": matching.len(),
            "moduleCount": modules.len(),
            "modules": modules,
            "byKind": by_kind_total,
            "activeSuperpositionCount": active_superpositions.len(),
            "activeCausalConflictCount": active_causal_conflicts.len(),
            "totalConflictCount": active_superpositions.len() + active_causal_conflicts.len(),
            "pendingPatchCount": input.pending_patch_ids.len(),
            "quarantinedPatchCount": input.quarantined_patch_count,
            "witnessCount": registered_count + discovered_count,
            "finalityCount": input.finality.records.len(),
        });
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
        "frontier": input.frontier,
        "nodeCount": returned,
        "totalMatching": total_matching,
        "truncated": truncated,
        "nextCursor": next_cursor,
        "nodes": page_nodes,
        "pendingPatches": input.pending_patch_ids,
        "activeSuperpositions": active_superpositions,
        "activeCausalConflicts": active_causal_conflicts,
    });
    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

/// Build the `ket_explore` response from a base status payload and graph, applying read
/// capabilities, optional filters (`module`, `file`, `kind`, `query`), deterministic pagination
/// (`limit`, `cursor`), and `summaryOnly` compaction while staying backwards compatible when
/// called with no filter arguments.
pub(crate) fn build_explore_response(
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
        let modules: Vec<Value> = modules_map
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
            "nodeCount": matching.len(),
            "totalMatching": matching.len(),
            "moduleCount": modules.len(),
            "modules": modules,
            "byKind": by_kind_total,
            "activeSuperpositionCount": active_superpositions.len(),
            "activeCausalConflictCount": active_causal_conflicts.len(),
            "totalConflictCount": active_superpositions.len() + active_causal_conflicts.len(),
            "pendingPatchCount": pending_count,
            "quarantinedPatchCount": quarantined_count,
            "witnessCount": witness_count,
            "finalityCount": finality_count,
        });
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

/// Execute `ket_search` using an optional [`super::search_index::SearchIndexCache`] for
/// indexed candidate lookup, falling back to direct execution for graph queries (`callersOf` /
/// `calleesOf`) and pinned historical snapshots.
pub(crate) fn execute_search_with_index<'a, S, M>(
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
