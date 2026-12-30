//! Strict information-flow lattice ("no write-down") and Git-bridge export policy types.
//!
//! Enforces `Public < BodyOnly < OpaqueScope < PrivateLens`:
//! - Higher-secrecy scopes may depend on lower-secrecy or public nodes.
//! - Public and `BodyOnly` patches may reference the public contract (`NodeId` / stub) of a
//!   `BodyOnly` node, but must never reference `OpaqueScope` or private-lens `NodeId`s,
//!   modules, or paths via edges, symbol spans, assumptions, intents, or bodies.

use crate::graph::SemanticGraph;
use crate::secrets::{
    ConfidentialityEnvelope, ConfidentialityMode, OPAQUE_SCOPE_LANGUAGE, OPAQUE_SCOPE_MODULE,
};
use crate::types::{Assumption, CausalPatch, GraphOp, NodeId, SemanticNode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Module prefix reserved for private encrypted lens nodes.
pub const PRIVATE_LENS_MODULE_PREFIX: &str = "__private_lens__";

/// Language identifier reserved for private encrypted lens nodes.
pub const PRIVATE_LENS_LANGUAGE: &str = "private_lens";

/// Directory prefix reserved for private encrypted lens artifacts.
pub const PRIVATE_LENS_DIR_PREFIX: &str = ".ket-private-lens/";

/// Default maximum `BlobRef` size (50 MiB) exported inline into Git commits.
pub const DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES: u64 = 50 * 1024 * 1024;

/// Policy governing how `ConfidentialityMode::BodyOnly` nodes are projected during Git export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyOnlyExportPolicy {
    /// Emit compilable contract stubs (`.d.ts`, `.pyi`, Rust `unimplemented!()` stubs).
    #[default]
    ContractStubs,
    /// Omit `BodyOnly` confidential nodes completely from exported Git trees.
    Omit,
}

impl BodyOnlyExportPolicy {
    /// Parse a CLI or config string into a [`BodyOnlyExportPolicy`].
    pub fn parse_policy(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "contract_stubs" | "stubs" => Ok(Self::ContractStubs),
            "omit" | "skip" => Ok(Self::Omit),
            other => Err(format!(
                "Unsupported BodyOnly export policy '{other}' (expected 'contract-stubs' or 'omit')"
            )),
        }
    }

    /// Canonical lowercase kebab-case representation for CLI and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContractStubs => "contract-stubs",
            Self::Omit => "omit",
        }
    }
}

/// Action taken when a `BlobRef` asset exceeds `GitExportBlobPolicy::max_blob_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OversizedBlobMode {
    /// Reject the Git export before staging or creating any commit.
    #[default]
    FailClosed,
    /// Omit oversized binary blobs from Git and emit a deterministic `.ket-blob-manifest.json`.
    SkipWithManifest,
    /// Replace oversized binary blobs with valid Git LFS v1 pointer files computed via streaming SHA-256.
    GitLfsPointer,
}

impl OversizedBlobMode {
    /// Parse a CLI or config string into an [`OversizedBlobMode`].
    pub fn parse_mode(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "fail_closed" | "fail" => Ok(Self::FailClosed),
            "skip_with_manifest" | "manifest" => Ok(Self::SkipWithManifest),
            "git_lfs_pointer" | "lfs" => Ok(Self::GitLfsPointer),
            other => Err(format!(
                "Unsupported oversized blob mode '{other}' (expected 'fail-closed', 'skip-with-manifest', or 'git-lfs-pointer')"
            )),
        }
    }

    /// Canonical lowercase kebab-case representation for CLI and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail-closed",
            Self::SkipWithManifest => "skip-with-manifest",
            Self::GitLfsPointer => "git-lfs-pointer",
        }
    }
}

const fn default_max_blob_bytes() -> u64 {
    DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES
}

/// Configurable `BlobRef` size policy enforced by `ket git-export` and `ket git-sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitExportBlobPolicy {
    #[serde(default = "default_max_blob_bytes")]
    pub max_blob_bytes: u64,
    #[serde(default)]
    pub oversized_mode: OversizedBlobMode,
}

impl Default for GitExportBlobPolicy {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES,
            oversized_mode: OversizedBlobMode::FailClosed,
        }
    }
}

/// Repository-level policy governing public-surface Git-bridge exports.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitExportPolicy {
    #[serde(default)]
    pub body_only_policy: BodyOnlyExportPolicy,
    #[serde(default)]
    pub blob_policy: GitExportBlobPolicy,
}

/// Single deterministic entry recorded in `.ket-blob-manifest.json` under `SkipWithManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitBlobManifestEntry {
    pub path: String,
    pub sha512: String,
    pub byte_len: u64,
    pub media_type: String,
    pub codec_id: String,
}

/// Deterministic manifest emitted at `.ket-blob-manifest.json` when oversized blobs are skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitBlobManifest {
    pub version: u32,
    pub max_blob_bytes: u64,
    pub entries: Vec<GitBlobManifestEntry>,
}

/// Explicit information-flow confidentiality lattice:
/// `Public < BodyOnly < OpaqueScope < PrivateLens`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityLevel {
    /// Standard cleartext public semantic node.
    #[default]
    Public,
    /// Encrypted implementation body with a public contract surface.
    BodyOnly,
    /// Fully opaque encrypted scope hiding names, paths, contracts, and bodies.
    OpaqueScope,
    /// Private encrypted lens scope isolated from shared public and opaque frontiers.
    PrivateLens,
}

impl ConfidentialityLevel {
    /// Canonical lowercase label for diagnostics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::BodyOnly => "body_only",
            Self::OpaqueScope => "opaque_scope",
            Self::PrivateLens => "private_lens",
        }
    }

    /// Returns `true` when a node/patch at secrecy level `self` is permitted to depend on or
    /// reference a target at secrecy level `target`.
    ///
    /// Public and `BodyOnly` scopes may reference `Public` and `BodyOnly` contracts, but may
    /// never reference `OpaqueScope` or `PrivateLens`. Higher-secrecy scopes may depend on
    /// lower-secrecy scopes.
    pub const fn may_depend_on(self, target: Self) -> bool {
        match (self, target) {
            (Self::Public | Self::BodyOnly, Self::Public | Self::BodyOnly)
            | (Self::OpaqueScope, Self::Public | Self::BodyOnly | Self::OpaqueScope)
            | (Self::PrivateLens, _) => true,
            (Self::Public | Self::BodyOnly, Self::OpaqueScope | Self::PrivateLens)
            | (Self::OpaqueScope, Self::PrivateLens) => false,
        }
    }

    /// Returns `true` for restricted secrecy levels (`OpaqueScope` and `PrivateLens`) that
    /// cannot be referenced from public or `BodyOnly` scopes.
    pub const fn is_restricted_target(self) -> bool {
        matches!(self, Self::OpaqueScope | Self::PrivateLens)
    }
}

/// Returns `true` when `scope_id` designates a private encrypted lens scope.
pub fn is_private_lens_scope(scope_id: &str) -> bool {
    let lower = scope_id.to_ascii_lowercase();
    lower == "private_lens"
        || lower == "private-lens"
        || lower.starts_with("private_lens/")
        || lower.starts_with("private-lens/")
        || lower.starts_with("lens/")
        || lower.starts_with("lenses/private/")
}

/// Returns `true` when `path` belongs to a private encrypted lens or opaque scope directory.
pub fn is_restricted_export_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.starts_with(PRIVATE_LENS_DIR_PREFIX)
        || normalized.contains("/.ket-private-lens/")
        || normalized.starts_with("__private_lens__/")
        || normalized.contains("/__private_lens__/")
        || normalized.starts_with("__opaque__/")
        || normalized.contains("/__opaque__/")
}

/// Returns `true` when `node` belongs to a private encrypted lens.
pub fn is_private_lens_node(node: &SemanticNode) -> bool {
    if node
        .confidentiality
        .as_ref()
        .is_some_and(|c| is_private_lens_scope(&c.scope_id))
    {
        return true;
    }
    if node.module.starts_with(PRIVATE_LENS_MODULE_PREFIX)
        || node.language == PRIVATE_LENS_LANGUAGE
        || node.id.starts_with("private_lens_")
    {
        return true;
    }
    if node
        .file_path
        .as_deref()
        .is_some_and(is_restricted_export_path)
    {
        return true;
    }
    if node.contract.behavior_tags.iter().any(|t| {
        t == "private_lens"
            || t == "private-lens"
            || t.starts_with("private_lens:")
            || t.starts_with("private-lens:")
    }) {
        return true;
    }
    ConfidentialityEnvelope::try_parse_from_body(&node.body)
        .is_some_and(|c| is_private_lens_scope(&c.scope_id))
}

/// Classify the effective [`ConfidentialityLevel`] of `node`.
pub fn node_confidentiality_level(node: &SemanticNode) -> ConfidentialityLevel {
    if is_private_lens_node(node) {
        return ConfidentialityLevel::PrivateLens;
    }
    if node.is_opaque_scope()
        || node.module == OPAQUE_SCOPE_MODULE
        || node.language == OPAQUE_SCOPE_LANGUAGE
    {
        return ConfidentialityLevel::OpaqueScope;
    }
    if node.is_body_only() {
        return ConfidentialityLevel::BodyOnly;
    }
    if let Some(env) = ConfidentialityEnvelope::try_parse_from_body(&node.body) {
        if is_private_lens_scope(&env.scope_id) {
            return ConfidentialityLevel::PrivateLens;
        }
        return match env.mode {
            ConfidentialityMode::Public => ConfidentialityLevel::Public,
            ConfidentialityMode::BodyOnly => ConfidentialityLevel::BodyOnly,
            ConfidentialityMode::OpaqueScope => ConfidentialityLevel::OpaqueScope,
        };
    }
    ConfidentialityLevel::Public
}

/// Returns `true` when lightweight `meta` belongs to a private encrypted lens.
pub fn is_private_lens_meta(meta: &crate::types::SemanticNodeMeta) -> bool {
    if meta
        .confidentiality_scope
        .as_deref()
        .is_some_and(is_private_lens_scope)
    {
        return true;
    }
    if meta.module.starts_with(PRIVATE_LENS_MODULE_PREFIX)
        || meta.language == PRIVATE_LENS_LANGUAGE
        || meta.id.starts_with("private_lens_")
    {
        return true;
    }
    if meta
        .file_path
        .as_deref()
        .is_some_and(is_restricted_export_path)
    {
        return true;
    }
    meta.contract.behavior_tags.iter().any(|t| {
        t == "private_lens"
            || t == "private-lens"
            || t.starts_with("private_lens:")
            || t.starts_with("private-lens:")
    })
}

/// Classify the effective [`ConfidentialityLevel`] of lightweight `meta` without decoding node bodies.
pub fn node_meta_confidentiality_level(meta: &crate::types::SemanticNodeMeta) -> ConfidentialityLevel {
    if is_private_lens_meta(meta) {
        return ConfidentialityLevel::PrivateLens;
    }
    if meta.is_opaque_scope()
        || meta.module == OPAQUE_SCOPE_MODULE
        || meta.language == OPAQUE_SCOPE_LANGUAGE
    {
        return ConfidentialityLevel::OpaqueScope;
    }
    if meta.is_body_only() {
        return ConfidentialityLevel::BodyOnly;
    }
    ConfidentialityLevel::Public
}

fn envelope_level(body: &str) -> Option<ConfidentialityLevel> {
    let env = ConfidentialityEnvelope::try_parse_from_body(body)?;
    if is_private_lens_scope(&env.scope_id) {
        return Some(ConfidentialityLevel::PrivateLens);
    }
    Some(match env.mode {
        ConfidentialityMode::Public => ConfidentialityLevel::Public,
        ConfidentialityMode::BodyOnly => ConfidentialityLevel::BodyOnly,
        ConfidentialityMode::OpaqueScope => ConfidentialityLevel::OpaqueScope,
    })
}

/// Category of an information-flow ("no write-down") violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfoFlowViolationKind {
    EdgeToRestrictedScope,
    SpanRefToRestrictedScope,
    AssumptionOnRestrictedScope,
    IntentMentionsRestrictedScope,
    TextMentionsRestrictedScope,
    ReadDepOnRestrictedScope,
    MoveToRestrictedModule,
}

/// Structured diagnostic returned when a patch violates the confidentiality lattice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InfoFlowViolation {
    pub kind: InfoFlowViolationKind,
    pub source_level: ConfidentialityLevel,
    pub target_level: ConfidentialityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_node_id: Option<NodeId>,
    pub target_ref: String,
    pub message: String,
}

/// Optional supplementary context supplying known `OpaqueScope` / private-lens identifiers
/// (for example decrypted module names, symbol names, or file paths held in memory).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfoFlowContext {
    pub opaque_node_ids: BTreeSet<NodeId>,
    pub private_lens_node_ids: BTreeSet<NodeId>,
    pub restricted_module_names: BTreeSet<String>,
    pub restricted_file_paths: BTreeSet<String>,
    pub restricted_symbol_names: BTreeSet<String>,
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(needle) {
        let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let right_idx = idx + needle.len();
        let right_ok = right_idx == bytes.len() || !is_ident_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn is_restricted_module_target(target: &str, extra: Option<&InfoFlowContext>) -> Option<ConfidentialityLevel> {
    if target.starts_with(PRIVATE_LENS_MODULE_PREFIX) || is_private_lens_scope(target) {
        return Some(ConfidentialityLevel::PrivateLens);
    }
    if target == OPAQUE_SCOPE_MODULE {
        return Some(ConfidentialityLevel::OpaqueScope);
    }
    if let Some(ctx) = extra {
        if ctx.restricted_module_names.contains(target) {
            return Some(ConfidentialityLevel::OpaqueScope);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_text_for_restricted_refs(
    text: &str,
    source_level: ConfidentialityLevel,
    source_node_id: Option<&str>,
    kind: InfoFlowViolationKind,
    restricted_nodes: &BTreeMap<NodeId, ConfidentialityLevel>,
    extra: Option<&InfoFlowContext>,
    field_label: &str,
    out: &mut Vec<InfoFlowViolation>,
) {
    if text.is_empty() {
        return;
    }
    for (target_id, &target_level) in restricted_nodes {
        if source_level.may_depend_on(target_level) {
            continue;
        }
        if contains_token_boundary(text, target_id) {
            out.push(InfoFlowViolation {
                kind,
                source_level,
                target_level,
                source_node_id: source_node_id.map(String::from),
                target_ref: target_id.clone(),
                message: format!(
                    "Information-flow violation ({}): {} at level '{}' must not mention {} node '{}'",
                    field_label,
                    source_node_id.unwrap_or("patch"),
                    source_level.as_str(),
                    target_level.as_str(),
                    target_id
                ),
            });
        }
    }
    if !source_level.may_depend_on(ConfidentialityLevel::OpaqueScope) {
        if contains_token_boundary(text, OPAQUE_SCOPE_MODULE) {
            out.push(InfoFlowViolation {
                kind,
                source_level,
                target_level: ConfidentialityLevel::OpaqueScope,
                source_node_id: source_node_id.map(String::from),
                target_ref: OPAQUE_SCOPE_MODULE.to_string(),
                message: format!(
                    "Information-flow violation ({}): {} at level '{}' must not reference opaque module '{}'",
                    field_label,
                    source_node_id.unwrap_or("patch"),
                    source_level.as_str(),
                    OPAQUE_SCOPE_MODULE
                ),
            });
        }
        if let Some(ctx) = extra {
            for path in &ctx.restricted_file_paths {
                if !path.is_empty() && text.contains(path.as_str()) {
                    out.push(InfoFlowViolation {
                        kind,
                        source_level,
                        target_level: ConfidentialityLevel::OpaqueScope,
                        source_node_id: source_node_id.map(String::from),
                        target_ref: "<REDACTED:opaque_scope>".to_string(),
                        message: format!(
                            "Information-flow violation ({}): {} at level '{}' must not mention restricted opaque scope path",
                            field_label,
                            source_node_id.unwrap_or("patch"),
                            source_level.as_str()
                        ),
                    });
                    break;
                }
            }
            for module_name in &ctx.restricted_module_names {
                if module_name.len() >= 3 && contains_token_boundary(text, module_name) {
                    out.push(InfoFlowViolation {
                        kind,
                        source_level,
                        target_level: ConfidentialityLevel::OpaqueScope,
                        source_node_id: source_node_id.map(String::from),
                        target_ref: "<REDACTED:opaque_scope>".to_string(),
                        message: format!(
                            "Information-flow violation ({}): {} at level '{}' must not mention restricted opaque module name",
                            field_label,
                            source_node_id.unwrap_or("patch"),
                            source_level.as_str()
                        ),
                    });
                    break;
                }
            }
            for sym in &ctx.restricted_symbol_names {
                if sym.len() >= 4 && contains_token_boundary(text, sym) {
                    out.push(InfoFlowViolation {
                        kind,
                        source_level,
                        target_level: ConfidentialityLevel::OpaqueScope,
                        source_node_id: source_node_id.map(String::from),
                        target_ref: "<REDACTED:opaque_scope>".to_string(),
                        message: format!(
                            "Information-flow violation ({}): {} at level '{}' must not mention restricted opaque symbol",
                            field_label,
                            source_node_id.unwrap_or("patch"),
                            source_level.as_str()
                        ),
                    });
                    break;
                }
            }
        }
    }
    if !source_level.may_depend_on(ConfidentialityLevel::PrivateLens)
        && (text.contains(PRIVATE_LENS_MODULE_PREFIX) || text.contains(PRIVATE_LENS_DIR_PREFIX))
    {
        out.push(InfoFlowViolation {
            kind,
            source_level,
            target_level: ConfidentialityLevel::PrivateLens,
            source_node_id: source_node_id.map(String::from),
            target_ref: PRIVATE_LENS_MODULE_PREFIX.to_string(),
            message: format!(
                "Information-flow violation ({}): {} at level '{}' must not reference private-lens artifacts",
                field_label,
                source_node_id.unwrap_or("patch"),
                source_level.as_str()
            ),
        });
    }
}

fn check_assumptions(
    assumptions: &[Assumption],
    source_level: ConfidentialityLevel,
    source_node_id: Option<&str>,
    restricted_nodes: &BTreeMap<NodeId, ConfidentialityLevel>,
    extra: Option<&InfoFlowContext>,
    out: &mut Vec<InfoFlowViolation>,
) {
    for assumption in assumptions {
        match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                if let Some(&target_level) = restricted_nodes.get(node_id) {
                    if !source_level.may_depend_on(target_level) {
                        out.push(InfoFlowViolation {
                            kind: InfoFlowViolationKind::AssumptionOnRestrictedScope,
                            source_level,
                            target_level,
                            source_node_id: source_node_id.map(String::from),
                            target_ref: node_id.clone(),
                            message: format!(
                                "Information-flow violation (assumption): {} at level '{}' cannot assume contract/tag of {} node '{}'",
                                source_node_id.unwrap_or("patch"),
                                source_level.as_str(),
                                target_level.as_str(),
                                node_id
                            ),
                        });
                    }
                }
            }
            Assumption::Query {
                target,
                expected_node_ids,
                ..
            } => {
                if let Some(target_level) = is_restricted_module_target(target, extra) {
                    if !source_level.may_depend_on(target_level) {
                        out.push(InfoFlowViolation {
                            kind: InfoFlowViolationKind::AssumptionOnRestrictedScope,
                            source_level,
                            target_level,
                            source_node_id: source_node_id.map(String::from),
                            target_ref: target.clone(),
                            message: format!(
                                "Information-flow violation (query assumption): {} at level '{}' cannot query {} target",
                                source_node_id.unwrap_or("patch"),
                                source_level.as_str(),
                                target_level.as_str()
                            ),
                        });
                    }
                }
                if let Some(&target_level) = restricted_nodes.get(target) {
                    if !source_level.may_depend_on(target_level) {
                        out.push(InfoFlowViolation {
                            kind: InfoFlowViolationKind::AssumptionOnRestrictedScope,
                            source_level,
                            target_level,
                            source_node_id: source_node_id.map(String::from),
                            target_ref: target.clone(),
                            message: format!(
                                "Information-flow violation (query assumption): {} at level '{}' cannot query {} node '{}'",
                                source_node_id.unwrap_or("patch"),
                                source_level.as_str(),
                                target_level.as_str(),
                                target
                            ),
                        });
                    }
                }
                for nid in expected_node_ids {
                    if let Some(&target_level) = restricted_nodes.get(nid) {
                        if !source_level.may_depend_on(target_level) {
                            out.push(InfoFlowViolation {
                                kind: InfoFlowViolationKind::AssumptionOnRestrictedScope,
                                source_level,
                                target_level,
                                source_node_id: source_node_id.map(String::from),
                                target_ref: nid.clone(),
                                message: format!(
                                    "Information-flow violation (query assumption): {} at level '{}' cannot expect {} node '{}'",
                                    source_node_id.unwrap_or("patch"),
                                    source_level.as_str(),
                                    target_level.as_str(),
                                    nid
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
}

/// Validate `patch` against the strict information-flow lattice ("no write-down") relative to `graph`.
///
/// Rejects any patch targeting a lower-secrecy scope (`Public` or `BodyOnly`, or `OpaqueScope`
/// referencing `PrivateLens`) that introduces edges, symbol/signature spans, assumptions,
/// read dependencies, intents, bodies, or contract signatures referencing a higher-secrecy
/// `OpaqueScope` or `PrivateLens` node or scope.
pub fn validate_patch_info_flow(
    graph: &SemanticGraph,
    patch: &CausalPatch,
    extra: Option<&InfoFlowContext>,
) -> Result<(), Vec<InfoFlowViolation>> {
    let mut restricted_nodes: BTreeMap<NodeId, ConfidentialityLevel> = BTreeMap::new();
    for nid in graph.restricted_node_ids() {
        if let Some(node) = graph.get_node(&nid) {
            let lvl = node_confidentiality_level(node);
            if lvl.is_restricted_target() {
                restricted_nodes.insert(node.id.clone(), lvl);
            }
        }
    }
    if let Some(ctx) = extra {
        for nid in &ctx.opaque_node_ids {
            restricted_nodes
                .entry(nid.clone())
                .or_insert(ConfidentialityLevel::OpaqueScope);
        }
        for nid in &ctx.private_lens_node_ids {
            restricted_nodes.insert(nid.clone(), ConfidentialityLevel::PrivateLens);
        }
    }
    for op in &patch.mutates {
        match op {
            GraphOp::AddNode { node } => {
                let lvl = node_confidentiality_level(node);
                if lvl.is_restricted_target() {
                    restricted_nodes.insert(node.id.clone(), lvl);
                }
            }
            GraphOp::MutateBody {
                node_id, new_body, ..
            }
            | GraphOp::ChangeContract {
                node_id, new_body, ..
            }
            | GraphOp::ResolveSuperposition {
                node_id,
                unified_body: new_body,
                ..
            } => {
                if let Some(lvl) = envelope_level(new_body) {
                    if lvl.is_restricted_target() {
                        restricted_nodes.insert(node_id.clone(), lvl);
                    }
                }
            }
            _ => {}
        }
    }

    let has_added_restricted = patch.mutates.iter().any(|op| {
        matches!(
            op,
            GraphOp::AddNode { node } if node_confidentiality_level(node).is_restricted_target()
        )
    });
    let is_upward_encryption_migration = has_added_restricted
        && patch.mutates.iter().all(|op| match op {
            GraphOp::RemoveNode { .. } => true,
            GraphOp::AddNode { node } => node_confidentiality_level(node).is_restricted_target(),
            _ => false,
        });

    let mut violations = Vec::new();
    let mut min_patch_target_level: Option<ConfidentialityLevel> = None;

    for op in &patch.mutates {
        if is_upward_encryption_migration && matches!(op, GraphOp::RemoveNode { .. }) {
            continue;
        }
        let op_target_id = op.target_node_id();
        let existing_level = graph
            .get_node(op_target_id)
            .map_or(ConfidentialityLevel::Public, node_confidentiality_level);
        let source_level = match op {
            GraphOp::AddNode { node } => node_confidentiality_level(node),
            GraphOp::MutateBody { new_body, .. }
            | GraphOp::ChangeContract { new_body, .. }
            | GraphOp::ResolveSuperposition {
                unified_body: new_body,
                ..
            } => envelope_level(new_body).map_or(existing_level, |env_lvl| env_lvl.max(existing_level)),
            _ => existing_level,
        };

        min_patch_target_level = Some(match min_patch_target_level {
            Some(cur) => cur.min(source_level),
            None => source_level,
        });

        for edge in op.edges() {
            if let Some(&target_level) = restricted_nodes.get(edge.to.as_str()) {
                if !source_level.may_depend_on(target_level) {
                    violations.push(InfoFlowViolation {
                        kind: InfoFlowViolationKind::EdgeToRestrictedScope,
                        source_level,
                        target_level,
                        source_node_id: Some(op_target_id.to_string()),
                        target_ref: edge.to.as_str().to_owned(),
                        message: format!(
                            "Information-flow violation (edge): node '{}' ({}) cannot add {:?} edge to {} node '{}'",
                            op_target_id,
                            source_level.as_str(),
                            edge.kind,
                            target_level.as_str(),
                            edge.to
                        ),
                    });
                }
            }
        }

        let check_spans = |spans: &[crate::types::SymbolSpanRef],
                           field: &str,
                           out: &mut Vec<InfoFlowViolation>| {
            for span in spans {
                if let Some(target_id) = span.target_node_id() {
                    if let Some(&target_level) = restricted_nodes.get(target_id) {
                        if !source_level.may_depend_on(target_level) {
                            out.push(InfoFlowViolation {
                                kind: InfoFlowViolationKind::SpanRefToRestrictedScope,
                                source_level,
                                target_level,
                                source_node_id: Some(op_target_id.to_string()),
                                target_ref: target_id.to_string(),
                                message: format!(
                                    "Information-flow violation ({field}): node '{}' ({}) cannot reference {} node '{}'",
                                    op_target_id,
                                    source_level.as_str(),
                                    target_level.as_str(),
                                    target_id
                                ),
                            });
                        }
                    }
                }
            }
        };

        match op {
            GraphOp::AddNode { node } => {
                check_spans(&node.symbol_spans, "symbol_spans", &mut violations);
                check_spans(
                    &node.contract.signature_spans,
                    "contract.signature_spans",
                    &mut violations,
                );
                check_assumptions(
                    &node.assumptions,
                    source_level,
                    Some(&node.id),
                    &restricted_nodes,
                    extra,
                    &mut violations,
                );
                if !source_level.is_restricted_target() {
                    if ConfidentialityEnvelope::try_parse_from_body(&node.body).is_none() {
                        scan_text_for_restricted_refs(
                            &node.body,
                            source_level,
                            Some(&node.id),
                            InfoFlowViolationKind::TextMentionsRestrictedScope,
                            &restricted_nodes,
                            extra,
                            "body",
                            &mut violations,
                        );
                    }
                    scan_text_for_restricted_refs(
                        &node.contract.signature,
                        source_level,
                        Some(&node.id),
                        InfoFlowViolationKind::TextMentionsRestrictedScope,
                        &restricted_nodes,
                        extra,
                        "contract.signature",
                        &mut violations,
                    );
                }
            }
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_symbol_spans,
                ..
            } => {
                if let Some(spans) = new_symbol_spans {
                    check_spans(spans, "symbol_spans", &mut violations);
                }
                if !source_level.is_restricted_target()
                    && ConfidentialityEnvelope::try_parse_from_body(new_body).is_none()
                {
                    scan_text_for_restricted_refs(
                        new_body,
                        source_level,
                        Some(node_id),
                        InfoFlowViolationKind::TextMentionsRestrictedScope,
                        &restricted_nodes,
                        extra,
                        "body",
                        &mut violations,
                    );
                }
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_symbol_spans,
                ..
            } => {
                if let Some(spans) = new_symbol_spans {
                    check_spans(spans, "symbol_spans", &mut violations);
                }
                check_spans(
                    &new_contract.signature_spans,
                    "contract.signature_spans",
                    &mut violations,
                );
                if !source_level.is_restricted_target() {
                    if ConfidentialityEnvelope::try_parse_from_body(new_body).is_none() {
                        scan_text_for_restricted_refs(
                            new_body,
                            source_level,
                            Some(node_id),
                            InfoFlowViolationKind::TextMentionsRestrictedScope,
                            &restricted_nodes,
                            extra,
                            "body",
                            &mut violations,
                        );
                    }
                    scan_text_for_restricted_refs(
                        &new_contract.signature,
                        source_level,
                        Some(node_id),
                        InfoFlowViolationKind::TextMentionsRestrictedScope,
                        &restricted_nodes,
                        extra,
                        "contract.signature",
                        &mut violations,
                    );
                }
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_contract,
                unified_body,
                unified_symbol_spans,
                ..
            } => {
                if let Some(spans) = unified_symbol_spans {
                    check_spans(spans, "symbol_spans", &mut violations);
                }
                check_spans(
                    &unified_contract.signature_spans,
                    "contract.signature_spans",
                    &mut violations,
                );
                if !source_level.is_restricted_target() {
                    if ConfidentialityEnvelope::try_parse_from_body(unified_body).is_none() {
                        scan_text_for_restricted_refs(
                            unified_body,
                            source_level,
                            Some(node_id),
                            InfoFlowViolationKind::TextMentionsRestrictedScope,
                            &restricted_nodes,
                            extra,
                            "body",
                            &mut violations,
                        );
                    }
                    scan_text_for_restricted_refs(
                        &unified_contract.signature,
                        source_level,
                        Some(node_id),
                        InfoFlowViolationKind::TextMentionsRestrictedScope,
                        &restricted_nodes,
                        extra,
                        "contract.signature",
                        &mut violations,
                    );
                }
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                target_file_path,
            } => {
                if let Some(target_level) = is_restricted_module_target(target_module, extra) {
                    if !source_level.may_depend_on(target_level) {
                        violations.push(InfoFlowViolation {
                            kind: InfoFlowViolationKind::MoveToRestrictedModule,
                            source_level,
                            target_level,
                            source_node_id: Some(node_id.clone()),
                            target_ref: target_module.clone(),
                            message: format!(
                                "Information-flow violation (move): node '{}' ({}) cannot move into {} module",
                                node_id,
                                source_level.as_str(),
                                target_level.as_str()
                            ),
                        });
                    }
                }
                if let Some(fp) = target_file_path {
                    if is_restricted_export_path(fp) && !source_level.is_restricted_target() {
                        violations.push(InfoFlowViolation {
                            kind: InfoFlowViolationKind::MoveToRestrictedModule,
                            source_level,
                            target_level: ConfidentialityLevel::PrivateLens,
                            source_node_id: Some(node_id.clone()),
                            target_ref: fp.clone(),
                            message: format!(
                                "Information-flow violation (move): node '{}' ({}) cannot move to restricted path '{fp}'",
                                node_id,
                                source_level.as_str()
                            ),
                        });
                    }
                }
            }
            GraphOp::RenameSymbol { .. }
            | GraphOp::SetProjection { .. }
            | GraphOp::RemoveNode { .. } => {}
        }
    }

    let patch_level = min_patch_target_level.unwrap_or(ConfidentialityLevel::Public);
    check_assumptions(
        &patch.assumes,
        patch_level,
        None,
        &restricted_nodes,
        extra,
        &mut violations,
    );
    scan_text_for_restricted_refs(
        &patch.intent,
        patch_level,
        None,
        InfoFlowViolationKind::IntentMentionsRestrictedScope,
        &restricted_nodes,
        extra,
        "intent",
        &mut violations,
    );
    for dep in &patch.read_deps {
        if let Some(&target_level) = restricted_nodes.get(dep) {
            if !patch_level.may_depend_on(target_level) {
                violations.push(InfoFlowViolation {
                    kind: InfoFlowViolationKind::ReadDepOnRestrictedScope,
                    source_level: patch_level,
                    target_level,
                    source_node_id: None,
                    target_ref: dep.clone(),
                    message: format!(
                        "Information-flow violation (readDeps): patch at level '{}' cannot record read dependency on {} node '{}'",
                        patch_level.as_str(),
                        target_level.as_str(),
                        dep
                    ),
                });
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Format one or more [`InfoFlowViolation`] records into a single concise error string.
pub fn format_info_flow_violations(violations: &[InfoFlowViolation]) -> String {
    violations
        .iter()
        .map(|v| v.message.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}
