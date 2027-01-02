use crate::intern::{SharedExternalImports, SharedStr};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > 16 {
        return Err("metadata accepts at most 16 entries".into());
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > 64 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("metadata keys must contain 1–64 visible ASCII characters".into());
        }
        if value.chars().count() > 256 || value.chars().any(char::is_control) {
            return Err(
                "metadata values must contain at most 256 characters without controls".into(),
            );
        }
    }
    Ok(())
}

pub fn deserialize_metadata<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    use serde::de::{Error, MapAccess, Visitor};
    struct MetadataVisitor;
    impl<'de> Visitor<'de> for MetadataVisitor {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("a metadata object with string values")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if entries.insert(key, value).is_some() {
                    return Err(A::Error::custom("duplicate metadata key"));
                }
                if entries.len() > 16 {
                    return Err(A::Error::custom("metadata accepts at most 16 entries"));
                }
            }
            validate_metadata(&entries).map_err(A::Error::custom)?;
            Ok(entries)
        }
    }
    d.deserialize_map(MetadataVisitor)
}

/// Canonical `CausalPatch.metadata` key binding a patch to a client operation ID
/// for cross-process idempotency and uncertain-submission reconciliation.
pub const OPERATION_ID_METADATA_KEY: &str = "ket.operationId";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchCorrelation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
}

impl PatchCorrelation {
    /// Actor-scoped idempotency key for signed MCP edits. Publication order
    /// belongs to the log and must never change the bytes a client signs.
    pub fn operation_patch_id(&self, actor: &str) -> Option<PatchId> {
        use sha2::{Digest, Sha256};

        let operation = self.metadata.get(OPERATION_ID_METADATA_KEY)?;
        let mut hash = Sha256::new();
        hash.update(b"ket-mcp-patch-id-v1:");
        hash.update((actor.len() as u64).to_be_bytes());
        hash.update(actor.as_bytes());
        hash.update(operation.as_bytes());
        Some(format!("p_op_{:x}", hash.finalize()))
    }

    pub fn from_args(args: &serde_json::Value) -> Result<Self, String> {
        let mut corr =
            Self::deserialize(args).map_err(|e| format!("Invalid patch correlation: {e}"))?;
        if let Some(op_id) = args["operationId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            corr.attach_operation_id(op_id)?;
        }
        Ok(corr)
    }

    pub fn attach_operation_id(&mut self, operation_id: &str) -> Result<(), String> {
        let trimmed = operation_id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 200
            || trimmed.chars().any(char::is_control)
            || trimmed != operation_id
        {
            return Err(
                "operationId must be 1–200 characters without leading/trailing whitespace or control characters"
                    .into(),
            );
        }
        if let Some(existing) = self.metadata.get(OPERATION_ID_METADATA_KEY) {
            if existing != operation_id {
                return Err(format!(
                    "Conflicting operationId: metadata has '{existing}', argument has '{operation_id}'"
                ));
            }
            return Ok(());
        }
        self.metadata
            .insert(OPERATION_ID_METADATA_KEY.to_owned(), operation_id.to_owned());
        validate_metadata(&self.metadata)
    }
}

impl CausalPatch {
    pub fn session_id(&self) -> Option<&str> {
        self.principal.as_ref()?.session_id.as_deref()
    }

    pub fn correlation(&self) -> PatchCorrelation {
        PatchCorrelation {
            goal_id: self.goal_id.clone(),
            session_id: self.session_id().map(str::to_owned),
            metadata: self.metadata.clone(),
        }
    }
}

pub type NodeId = String;
pub type ModuleName = String;
pub type PatchId = String;
pub type FrontierId = String;
pub type ActorId = String;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Function,
    Type,
    Const,
    Class,
    Statement,
    Asset,
    DbTable,
    DbColumn,
    DbMigration,
    HttpRoute,
    TauriCommand,
    GraphQlType,
    GraphQlOperation,
    EnvVar,
    PackageDep,
    Secret,
    ResourceDocument,
    ResourceEntry,
    ResourceSchema,
    Heading,
    Section,
    CodeBlock,
}

impl NodeKind {
    pub const fn rank(&self) -> u8 {
        match self {
            Self::Type => 0,
            Self::Const => 1,
            Self::Class => 2,
            Self::Function => 3,
            Self::Statement => 4,
            Self::DbTable => 5,
            Self::DbColumn => 6,
            Self::DbMigration => 7,
            Self::HttpRoute
            | Self::TauriCommand
            | Self::GraphQlType
            | Self::GraphQlOperation => 8,
            Self::EnvVar => 9,
            Self::PackageDep => 10,
            Self::Asset => 11,
            Self::Secret => 12,
            Self::ResourceDocument => 13,
            Self::ResourceEntry => 14,
            Self::ResourceSchema => 15,
            Self::Heading => 16,
            Self::Section => 17,
            Self::CodeBlock => 18,
        }
    }

    /// Returns `true` for first-class encrypted `.env` / secret nodes.
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::Secret)
    }

    /// Returns `true` for semantic nodes decomposed by a pluggable `ResourceAdapter`.
    pub const fn is_resource_semantic(&self) -> bool {
        matches!(
            self,
            Self::ResourceDocument
                | Self::ResourceEntry
                | Self::Heading
                | Self::Section
                | Self::CodeBlock
        )
    }

    /// Returns `true` for cross-language resource/contract nodes synthesized by polyglot linkers.
    pub const fn is_polyglot_resource(&self) -> bool {
        matches!(
            self,
            Self::DbTable
                | Self::DbColumn
                | Self::DbMigration
                | Self::HttpRoute
                | Self::TauriCommand
                | Self::GraphQlType
                | Self::GraphQlOperation
                | Self::EnvVar
                | Self::PackageDep
                | Self::ResourceSchema
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Calls,
    UsesType,
    Reads,
    Implements,
    UsesResource,
    OrderedAfter,
    EffectNet,
    EffectDb,
    EffectFs,
    EffectEnv,
    References,
    DerivedFrom,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Edge {
    pub to: SharedStr,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalImport {
    pub specifier: SharedStr,
    pub clause: SharedStr,
    #[serde(default)]
    pub is_type_only: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// Target of a resolved identifier span inside lossless source text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SymbolRefTarget {
    /// The node's own declaration identifier or recursive self-reference.
    SelfDecl,
    /// A reference to another semantic node in the graph by its stable `NodeId`.
    Node {
        #[serde(rename = "nodeId")]
        node_id: SharedStr,
    },
}

/// Syntactic role of a resolved identifier span inside a node body or signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolSpanKind {
    /// Declaration identifier site (e.g. `fn foo`, `export class Foo`, `def foo`).
    Declaration,
    /// Value/expression identifier or call site.
    #[default]
    Reference,
    /// Type-position identifier reference.
    TypeReference,
    /// Shorthand object or struct property (`{ foo }`) that expands if renamed.
    ShorthandProperty,
    /// Template/markup expression interpolation (e.g. Svelte `{foo}`).
    MarkupExpression,
}

/// How an identifier span rewrites during projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanBindingMode {
    /// Standard lexical identifier replacement with `target.name`.
    #[default]
    Direct,
    /// Shorthand property: preserves `{ key }` verbatim if unchanged, expands to `{ key: target.name }` if renamed.
    ShorthandExpand,
    /// Qualified path segment replacement (e.g. `module::ident` or `Type::method`).
    QualifiedSegment,
}

/// Byte-indexed symbol reference inside lossless source text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolSpanRef {
    pub start: usize,
    pub end: usize,
    pub target: SymbolRefTarget,
    #[serde(default)]
    pub kind: SymbolSpanKind,
    #[serde(default)]
    pub binding_mode: SpanBindingMode,
}

impl SymbolSpanRef {
    /// Return the referenced external `NodeId`, or `None` for `SelfDecl`.
    pub fn target_node_id(&self) -> Option<&str> {
        match &self.target {
            SymbolRefTarget::SelfDecl => None,
            SymbolRefTarget::Node { node_id } => Some(node_id.as_str()),
        }
    }
}

/// First-class pointer-only cryptographic reference to binary or large asset bytes.
///
/// Only compact metadata is carried inside [`SemanticNode`]s, [`GraphOp`]s,
/// `CausalPatch`es, and `.ket/log.jsonl`; actual bytes live out-of-band as
/// immutable `SHA-512` content-addressed chunks and manifests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobRef {
    pub sha512: String,
    pub byte_len: u64,
    pub media_type: String,
    pub tree_root: String,
    pub codec_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_manifest: Option<String>,
}

impl BlobRef {
    /// Validate that all SHA-512 hex digests and metadata fields are well-formed.
    pub fn validate(&self) -> Result<(), String> {
        let valid_sha512 = |s: &str| {
            s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if !valid_sha512(&self.sha512) {
            return Err(format!(
                "Invalid BlobRef sha512 digest '{}': expected 128 lowercase hex chars",
                self.sha512
            ));
        }
        if !valid_sha512(&self.tree_root) {
            return Err(format!(
                "Invalid BlobRef tree_root digest '{}': expected 128 lowercase hex chars",
                self.tree_root
            ));
        }
        if let Some(ref manifest) = self.chunk_manifest {
            if !valid_sha512(manifest) {
                return Err(format!(
                    "Invalid BlobRef chunk_manifest digest '{manifest}': expected 128 lowercase hex chars"
                ));
            }
        }
        if self.media_type.trim().is_empty() || self.media_type.len() > 256 {
            return Err(format!("Invalid BlobRef media_type '{}'", self.media_type));
        }
        if self.codec_id.trim().is_empty() || self.codec_id.len() > 128 {
            return Err(format!("Invalid BlobRef codec_id '{}'", self.codec_id));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contract {
    pub signature: String,
    #[serde(default)]
    pub behavior_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_spans: Vec<SymbolSpanRef>,
}

/// Snapshot of a resolved import dependency recorded with a file's [`SourceLayout`].
///
/// Used at projection time to detect renames, moves, deletions, kind changes, or
/// confidentiality transitions that invalidate preserved import syntax.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceImportDep {
    pub node_id: SharedStr,
    pub module: SharedStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<SharedStr>,
    pub name: String,
    pub kind: NodeKind,
    #[serde(default)]
    pub used: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub target_is_body_only: bool,
    /// Local binding name when aliased (e.g. `helper as runHelper` -> `Some("runHelper")`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_name: Option<String>,
    /// Original import specifier in the file header (`./util`, `@/util`, `crate::util`).
    /// `None` when referenced only via a qualified path without an import statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub specifier: Option<SharedStr>,
    /// Whether the original import binding was type-only (e.g. TypeScript `import type`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_type_only: bool,
    /// Whether the original import binding used default-import syntax.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_default: bool,
}

/// Lossless source-layout frame for a single [`SemanticNode`] in its originating file.
///
/// Partitions all non-declaration bytes of a source file across module-level header/tail
/// fields (`file_header`, `header_sep`, `file_suffix`) and per-node inter-declaration gaps
/// plus attached trivia (`prefix`, split at `prefix_sep_len`) without duplicating any
/// declaration body. Module-level metadata is carried on one node in the module and handed
/// off to the next surviving peer when that node is removed or moved out.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceLayout {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prefix_sep_len: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suffix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_sep: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_suffix: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_node_ids: Vec<SharedStr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_deps: Vec<SourceImportDep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_projection_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticNode {
    pub id: NodeId,
    pub module: SharedStr,
    pub kind: NodeKind,
    pub name: String,
    #[serde(default = "default_ts_lang")]
    pub language: SharedStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_rank: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_trivia: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_names: Vec<String>,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub is_default_export: bool,
    #[serde(default)]
    pub contract: Contract,
    pub body: String,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "SharedExternalImports::is_empty")]
    pub external_imports: SharedExternalImports,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_spans: Vec<SymbolSpanRef>,
    /// When `true`, `body` stores lossless raw source bytes and `symbol_spans` is authoritative
    /// (even when empty, so literal `@{...}` text is never interpolated). Defaults to `false`
    /// for backward compatibility with pre-#39 persisted snapshots.
    #[serde(default, skip_serializing_if = "is_false")]
    pub span_indexed: bool,
    /// Cross-language resource/contract assumptions recorded for this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<Assumption>,
    /// Optional pointer-only binary asset reference (never embeds raw or base64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<Box<BlobRef>>,
    /// Typed public schema contract and per-environment encrypted values for `NodeKind::Secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_metadata: Option<Box<crate::secrets::SecretMetadata>>,
    /// Optional confidentiality scope envelope for `BodyOnly` or `OpaqueScope` encrypted nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidentiality: Option<Box<crate::secrets::ConfidentialityEnvelope>>,
    /// Optional lossless source-layout partition metadata for exact round-trip projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_layout: Option<Box<SourceLayout>>,
}

fn default_ts_lang() -> SharedStr {
    SharedStr::new("ts")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Witness {
    pub id: String,
    pub description: String,
    pub code: String,
    #[serde(default)]
    pub target_nodes: Vec<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionVariant {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub patch_id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<FrontierId>,
    pub contract: Contract,
    pub body: String,
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub witnesses: Vec<Witness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_spans: Option<Vec<SymbolSpanRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<BlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionOwnership {
    pub owner_actor_id: ActorId,
    pub created_at: u64,
    pub attempt_count: u32,
    pub can_self_resolve: bool,
    pub escalated: bool,
    pub escalation_reason: Option<String>,
    pub target_track: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionNode {
    #[serde(flatten, default)]
    pub resolution: Option<ResolutionOwnership>,
    pub node_id: NodeId,
    pub base: SemanticNode,
    pub variants: Vec<SuperpositionVariant>,
}

impl ResolutionOwnership {
    pub fn escalate(&mut self, reason: &str) {
        self.escalated = true;
        self.can_self_resolve = false;
        self.escalation_reason = Some(reason.into());
    }
}

impl std::fmt::Display for ResolutionOwnership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let age = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(self.created_at);
        write!(
            f,
            "Owner {} · age {age}s · {} failed attempts · canSelfResolve={} · escalated={}",
            self.owner_actor_id, self.attempt_count, self.can_self_resolve, self.escalated
        )?;
        if let Some(reason) = &self.escalation_reason {
            write!(f, " ({reason})")?;
        }
        Ok(())
    }
}

/// Source layout and import metadata that must survive signed patch replay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeProjection {
    pub file_path: Option<SharedStr>,
    pub directive: Option<SharedStr>,
    pub order_rank: Option<i64>,
    pub leading_trivia: Option<String>,
    pub exported: bool,
    pub is_default_export: bool,
    pub external_imports: SharedExternalImports,
}

impl SemanticNode {
    /// Returns `true` when this node uses lossless span-indexed projection rather than legacy `@{...}` templates.
    pub const fn is_span_indexed(&self) -> bool {
        self.span_indexed || !self.symbol_spans.is_empty()
    }

    /// Return the active [`crate::secrets::ConfidentialityMode`] for this node.
    pub fn confidentiality_mode(&self) -> crate::secrets::ConfidentialityMode {
        self.confidentiality
            .as_ref()
            .map_or(crate::secrets::ConfidentialityMode::Public, |c| c.mode)
    }

    /// Return the confidentiality scope identifier if this node is encrypted (`BodyOnly` or `OpaqueScope`).
    pub fn confidentiality_scope(&self) -> Option<&str> {
        self.confidentiality
            .as_ref()
            .filter(|c| c.mode != crate::secrets::ConfidentialityMode::Public)
            .map(|c| c.scope_id.as_str())
    }

    /// Returns `true` if this node carries a non-public confidentiality envelope.
    pub fn is_confidential(&self) -> bool {
        self.confidentiality_mode() != crate::secrets::ConfidentialityMode::Public
    }

    /// Returns `true` if this node is encrypted in `ConfidentialityMode::BodyOnly` mode.
    pub fn is_body_only(&self) -> bool {
        self.confidentiality_mode() == crate::secrets::ConfidentialityMode::BodyOnly
    }

    /// Returns `true` if this node is encrypted in `ConfidentialityMode::OpaqueScope` mode.
    pub fn is_opaque_scope(&self) -> bool {
        self.confidentiality_mode() == crate::secrets::ConfidentialityMode::OpaqueScope
    }

    /// Shrink over-allocated collection and string buffers to match their live lengths.
    pub fn compact(&mut self) {
        fn shrink_str(s: &mut String) {
            if s.capacity() > s.len() {
                s.shrink_to_fit();
            }
        }
        fn shrink_opt_str(opt: &mut Option<String>) {
            if let Some(s) = opt {
                shrink_str(s);
            }
        }
        shrink_str(&mut self.id);
        shrink_str(&mut self.name);
        shrink_opt_str(&mut self.leading_trivia);
        shrink_str(&mut self.contract.signature);
        shrink_str(&mut self.body);
        if self.previous_names.capacity() > self.previous_names.len() {
            self.previous_names.shrink_to_fit();
        }
        if self.contract.behavior_tags.capacity() > self.contract.behavior_tags.len() {
            self.contract.behavior_tags.shrink_to_fit();
        }
        if self.contract.signature_spans.capacity() > self.contract.signature_spans.len() {
            self.contract.signature_spans.shrink_to_fit();
        }
        if self.edges.capacity() > self.edges.len() {
            self.edges.shrink_to_fit();
        }
        if self.symbol_spans.capacity() > self.symbol_spans.len() {
            self.symbol_spans.shrink_to_fit();
        }
        if self.assumptions.capacity() > self.assumptions.len() {
            self.assumptions.shrink_to_fit();
        }
        if let Some(ref mut layout) = self.source_layout {
            shrink_str(&mut layout.prefix);
            shrink_str(&mut layout.suffix);
            shrink_opt_str(&mut layout.file_header);
            if layout.module_node_ids.capacity() > layout.module_node_ids.len() {
                layout.module_node_ids.shrink_to_fit();
            }
            if layout.import_deps.capacity() > layout.import_deps.len() {
                layout.import_deps.shrink_to_fit();
            }
        }
    }

    pub fn projection(&self) -> NodeProjection {
        NodeProjection {
            file_path: self.file_path.clone(),
            directive: self.directive.clone(),
            order_rank: self.order_rank,
            leading_trivia: self.leading_trivia.clone(),
            exported: self.exported,
            is_default_export: self.is_default_export,
            external_imports: self.external_imports.clone(),
        }
    }
}

/// Normalize a workspace-relative file path without allocating when already clean.
pub fn normalize_rel_path_cow(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim();
    if !trimmed.as_bytes().contains(&b'\\') {
        let mut s = trimmed;
        while let Some(stripped) = s.strip_prefix("./") {
            s = stripped;
        }
        return Cow::Borrowed(s);
    }
    let mut normalized = trimmed.replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    Cow::Owned(normalized)
}

/// Normalize a workspace-relative file path using forward slashes and stripping leading `./`.
pub fn normalize_rel_path_str(path: &str) -> String {
    normalize_rel_path_cow(path).into_owned()
}

/// Derive the canonical workspace-relative file path without allocating when `file_path` is clean.
pub fn effective_file_path_for_parts_cow<'a>(
    file_path: Option<&'a str>,
    kind: &NodeKind,
    name: &'a str,
    module: &str,
    language: &str,
) -> Option<Cow<'a, str>> {
    if let Some(fp) = file_path {
        let norm = normalize_rel_path_cow(fp);
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    if *kind == NodeKind::Asset {
        let norm = normalize_rel_path_cow(name);
        return (!norm.is_empty()).then_some(norm);
    }
    if kind.is_polyglot_resource() || kind.is_secret() {
        return None;
    }
    let mod_path = module.replace("__", "/");
    match language {
        "ts" | "tsx" => Some(Cow::Owned(format!("{mod_path}.ts"))),
        "py" => Some(Cow::Owned(format!("{mod_path}.py"))),
        "rs" => Some(Cow::Owned(format!("src/{mod_path}.rs"))),
        "svelte" => Some(Cow::Owned(format!("{mod_path}.svelte"))),
        _ => None,
    }
}

/// Derive the canonical workspace-relative file path from lightweight node identity fields.
pub fn effective_file_path_for_parts(
    file_path: Option<&str>,
    kind: &NodeKind,
    name: &str,
    module: &str,
    language: &str,
) -> Option<String> {
    effective_file_path_for_parts_cow(file_path, kind, name, module, language).map(Cow::into_owned)
}

/// Derive the canonical workspace-relative file path for `node` without allocating when clean.
pub fn effective_file_path_for_node_cow(node: &SemanticNode) -> Option<Cow<'_, str>> {
    effective_file_path_for_parts_cow(
        node.file_path.as_deref(),
        &node.kind,
        &node.name,
        &node.module,
        &node.language,
    )
}

/// Derive the canonical workspace-relative file path for `node`.
pub fn effective_file_path_for_node(node: &SemanticNode) -> Option<String> {
    effective_file_path_for_node_cow(node).map(Cow::into_owned)
}

/// Lightweight identity, relationship, authorization, and search metadata for a [`SemanticNode`].
///
/// Intentionally omits heavy body payloads (`body`, `symbol_spans`, `leading_trivia`,
/// `source_layout`, `assumptions`, and encrypted ciphertexts) so symbol lookup, ACL checks,
/// caller/callee traversal, witness lookup, contract-stub rendering, and selective search can
/// run without decoding unrelated node bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticNodeMeta {
    pub id: NodeId,
    pub module: SharedStr,
    pub kind: NodeKind,
    pub name: String,
    pub language: SharedStr,
    pub file_path: Option<SharedStr>,
    pub directive: Option<SharedStr>,
    pub order_rank: Option<i64>,
    pub previous_names: Vec<String>,
    pub exported: bool,
    pub is_default_export: bool,
    pub contract: Contract,
    pub edges: Vec<Edge>,
    pub external_imports: SharedExternalImports,
    pub span_indexed: bool,
    /// Sorted, deduplicated external `NodeId`s referenced by body spans or legacy templates.
    pub body_refs: Vec<SharedStr>,
    /// True when the raw body contains `#[test]` or `#[tokio::test]`.
    pub body_has_test_attr: bool,
    /// Raw `body.len()` in bytes for diagnostics without decoding the body.
    pub body_byte_len: u32,
    pub confidentiality_mode: crate::secrets::ConfidentialityMode,
    pub confidentiality_scope: Option<String>,
    pub confidentiality_envelope_sha512: Option<String>,
    pub secret_meta: Option<Box<crate::secrets::SecretMetaSummary>>,
    pub blob_ref: Option<Box<BlobRef>>,
}

#[inline]
const fn malloc_chunk_bytes(payload_bytes: usize) -> usize {
    if payload_bytes == 0 {
        0
    } else {
        let with_header = payload_bytes.saturating_add(8);
        let min_chunk = if with_header < 24 { 24 } else { with_header };
        min_chunk.saturating_add(15) & !15
    }
}

#[inline]
fn shared_str_heap_bytes(s: &SharedStr) -> usize {
    if s.is_empty() {
        return 0;
    }
    let count = s.strong_count().max(1);
    malloc_chunk_bytes(16usize.saturating_add(s.len())).div_ceil(count)
}

impl SemanticNodeMeta {
    /// Extract lightweight metadata from a full [`SemanticNode`].
    pub fn from_node(node: &SemanticNode) -> Self {
        let confidentiality_mode = node.confidentiality_mode();
        let (confidentiality_scope, confidentiality_envelope_sha512) = match &node.confidentiality {
            Some(c) if c.mode != crate::secrets::ConfidentialityMode::Public => (
                Some(c.scope_id.clone()),
                Some(c.envelope.envelope_sha512.clone()),
            ),
            _ => (None, None),
        };
        let secret_meta = node
            .secret_metadata
            .as_deref()
            .map(crate::secrets::SecretMetaSummary::from_secret_metadata)
            .map(Box::new);
        let body_has_test_attr =
            node.body.contains("#[test]") || node.body.contains("#[tokio::test]");
        let body_refs: Vec<SharedStr> = crate::graph::extract_node_refs_shared(node);
        Self {
            id: node.id.clone(),
            module: node.module.clone(),
            kind: node.kind.clone(),
            name: node.name.clone(),
            language: node.language.clone(),
            file_path: node.file_path.clone(),
            directive: node.directive.clone(),
            order_rank: node.order_rank,
            previous_names: node.previous_names.clone(),
            exported: node.exported,
            is_default_export: node.is_default_export,
            contract: node.contract.clone(),
            edges: node.edges.clone(),
            external_imports: node.external_imports.clone(),
            span_indexed: node.is_span_indexed(),
            body_refs,
            body_has_test_attr,
            body_byte_len: u32::try_from(node.body.len()).unwrap_or(u32::MAX),
            confidentiality_mode,
            confidentiality_scope,
            confidentiality_envelope_sha512,
            secret_meta,
            blob_ref: node.blob_ref.clone(),
        }
    }

    /// Returns `true` when this node uses span-indexed projection rather than legacy templates.
    pub const fn is_span_indexed(&self) -> bool {
        self.span_indexed
    }

    /// Return the active [`crate::secrets::ConfidentialityMode`] for this node.
    pub const fn confidentiality_mode(&self) -> crate::secrets::ConfidentialityMode {
        self.confidentiality_mode
    }

    /// Return the confidentiality scope identifier if this node is encrypted (`BodyOnly` or `OpaqueScope`).
    pub fn confidentiality_scope(&self) -> Option<&str> {
        if self.confidentiality_mode == crate::secrets::ConfidentialityMode::Public {
            None
        } else {
            self.confidentiality_scope.as_deref()
        }
    }

    /// Returns `true` if this node carries a non-public confidentiality envelope.
    pub fn is_confidential(&self) -> bool {
        self.confidentiality_mode != crate::secrets::ConfidentialityMode::Public
    }

    /// Returns `true` if this node is encrypted in `ConfidentialityMode::BodyOnly` mode.
    pub fn is_body_only(&self) -> bool {
        self.confidentiality_mode == crate::secrets::ConfidentialityMode::BodyOnly
    }

    /// Returns `true` if this node is encrypted in `ConfidentialityMode::OpaqueScope` mode.
    pub fn is_opaque_scope(&self) -> bool {
        self.confidentiality_mode == crate::secrets::ConfidentialityMode::OpaqueScope
    }

    /// Derive the canonical workspace-relative file path for this node metadata.
    pub fn effective_file_path(&self) -> Option<String> {
        effective_file_path_for_parts(
            self.file_path.as_deref(),
            &self.kind,
            &self.name,
            &self.module,
            &self.language,
        )
    }

    /// Approximate heap byte cost for bounded cache accounting (includes `Arc` and allocator chunk overhead).
    pub fn approx_heap_bytes(&self) -> usize {
        let mut bytes = malloc_chunk_bytes(std::mem::size_of::<Self>().saturating_add(16))
            .saturating_add(malloc_chunk_bytes(self.id.capacity()))
            .saturating_add(shared_str_heap_bytes(&self.module))
            .saturating_add(malloc_chunk_bytes(self.name.capacity()))
            .saturating_add(shared_str_heap_bytes(&self.language))
            .saturating_add(self.file_path.as_ref().map_or(0, shared_str_heap_bytes))
            .saturating_add(self.directive.as_ref().map_or(0, shared_str_heap_bytes))
            .saturating_add(malloc_chunk_bytes(self.contract.signature.capacity()));

        if self.previous_names.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.previous_names.capacity() * std::mem::size_of::<String>(),
            ));
            for pn in &self.previous_names {
                bytes = bytes.saturating_add(malloc_chunk_bytes(pn.capacity()));
            }
        }
        if self.contract.behavior_tags.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.contract.behavior_tags.capacity() * std::mem::size_of::<String>(),
            ));
            for tag in &self.contract.behavior_tags {
                bytes = bytes.saturating_add(malloc_chunk_bytes(tag.capacity()));
            }
        }
        if self.contract.signature_spans.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.contract.signature_spans.capacity() * std::mem::size_of::<SymbolSpanRef>(),
            ));
            for span in &self.contract.signature_spans {
                if let SymbolRefTarget::Node { ref node_id } = span.target {
                    bytes = bytes.saturating_add(shared_str_heap_bytes(node_id));
                }
            }
        }
        if self.edges.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.edges.capacity() * std::mem::size_of::<Edge>(),
            ));
            for edge in &self.edges {
                bytes = bytes.saturating_add(shared_str_heap_bytes(&edge.to));
            }
        }
        if !self.external_imports.is_empty() {
            let count = self.external_imports.strong_count().max(1);
            let mut ext_total = malloc_chunk_bytes(
                16usize.saturating_add(
                    self.external_imports.len() * std::mem::size_of::<ExternalImport>(),
                ),
            );
            for imp in &self.external_imports {
                ext_total = ext_total
                    .saturating_add(shared_str_heap_bytes(&imp.specifier))
                    .saturating_add(shared_str_heap_bytes(&imp.clause));
            }
            bytes = bytes.saturating_add(ext_total.div_ceil(count));
        }
        if self.body_refs.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.body_refs.capacity() * std::mem::size_of::<SharedStr>(),
            ));
            for r in &self.body_refs {
                bytes = bytes.saturating_add(shared_str_heap_bytes(r));
            }
        }
        if let Some(ref s) = self.confidentiality_scope {
            bytes = bytes.saturating_add(malloc_chunk_bytes(s.capacity()));
        }
        if let Some(ref s) = self.confidentiality_envelope_sha512 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(s.capacity()));
        }
        if self.secret_meta.is_some() {
            bytes = bytes.saturating_add(malloc_chunk_bytes(std::mem::size_of::<
                crate::secrets::SecretMetaSummary,
            >()));
        }
        if let Some(ref b) = self.blob_ref {
            bytes = bytes.saturating_add(
                malloc_chunk_bytes(std::mem::size_of::<BlobRef>())
                    .saturating_add(malloc_chunk_bytes(b.sha512.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.media_type.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.tree_root.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.codec_id.capacity()))
                    .saturating_add(
                        b.chunk_manifest
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    ),
            );
        }
        bytes
    }
}

impl SemanticNode {
    /// Approximate heap byte cost of this full [`SemanticNode`] for bounded cache accounting.
    pub fn approx_heap_bytes(&self) -> usize {
        let mut bytes = malloc_chunk_bytes(std::mem::size_of::<Self>().saturating_add(16))
            .saturating_add(malloc_chunk_bytes(self.id.capacity()))
            .saturating_add(shared_str_heap_bytes(&self.module))
            .saturating_add(malloc_chunk_bytes(self.name.capacity()))
            .saturating_add(shared_str_heap_bytes(&self.language))
            .saturating_add(malloc_chunk_bytes(self.body.capacity()))
            .saturating_add(self.file_path.as_ref().map_or(0, shared_str_heap_bytes))
            .saturating_add(self.directive.as_ref().map_or(0, shared_str_heap_bytes))
            .saturating_add(
                self.leading_trivia
                    .as_ref()
                    .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
            )
            .saturating_add(malloc_chunk_bytes(self.contract.signature.capacity()));
        if self.previous_names.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.previous_names.capacity() * std::mem::size_of::<String>(),
            ));
            for pn in &self.previous_names {
                bytes = bytes.saturating_add(malloc_chunk_bytes(pn.capacity()));
            }
        }
        if self.contract.behavior_tags.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.contract.behavior_tags.capacity() * std::mem::size_of::<String>(),
            ));
            for tag in &self.contract.behavior_tags {
                bytes = bytes.saturating_add(malloc_chunk_bytes(tag.capacity()));
            }
        }
        if self.contract.signature_spans.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.contract.signature_spans.capacity() * std::mem::size_of::<SymbolSpanRef>(),
            ));
            for span in &self.contract.signature_spans {
                if let SymbolRefTarget::Node { ref node_id } = span.target {
                    bytes = bytes.saturating_add(shared_str_heap_bytes(node_id));
                }
            }
        }
        if self.edges.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.edges.capacity() * std::mem::size_of::<Edge>(),
            ));
            for edge in &self.edges {
                bytes = bytes.saturating_add(shared_str_heap_bytes(&edge.to));
            }
        }
        if !self.external_imports.is_empty() {
            let count = self.external_imports.strong_count().max(1);
            let mut ext_total = malloc_chunk_bytes(
                16usize.saturating_add(
                    self.external_imports.len() * std::mem::size_of::<ExternalImport>(),
                ),
            );
            for imp in &self.external_imports {
                ext_total = ext_total
                    .saturating_add(shared_str_heap_bytes(&imp.specifier))
                    .saturating_add(shared_str_heap_bytes(&imp.clause));
            }
            bytes = bytes.saturating_add(ext_total.div_ceil(count));
        }
        if self.symbol_spans.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.symbol_spans.capacity() * std::mem::size_of::<SymbolSpanRef>(),
            ));
            for span in &self.symbol_spans {
                if let SymbolRefTarget::Node { ref node_id } = span.target {
                    bytes = bytes.saturating_add(shared_str_heap_bytes(node_id));
                }
            }
        }
        if self.assumptions.capacity() > 0 {
            bytes = bytes.saturating_add(malloc_chunk_bytes(
                self.assumptions.capacity() * (std::mem::size_of::<Assumption>() + 64),
            ));
        }
        if let Some(ref b) = self.blob_ref {
            bytes = bytes.saturating_add(
                malloc_chunk_bytes(std::mem::size_of::<BlobRef>())
                    .saturating_add(malloc_chunk_bytes(b.sha512.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.media_type.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.tree_root.capacity()))
                    .saturating_add(malloc_chunk_bytes(b.codec_id.capacity()))
                    .saturating_add(
                        b.chunk_manifest
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    ),
            );
        }
        if let Some(ref sm) = self.secret_metadata {
            bytes = bytes.saturating_add(
                malloc_chunk_bytes(std::mem::size_of::<crate::secrets::SecretMetadata>())
                    .saturating_add(malloc_chunk_bytes(sm.scope_id.capacity()))
                    .saturating_add(malloc_chunk_bytes(sm.key_name.capacity()))
                    .saturating_add(
                        sm.description
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    )
                    .saturating_add(sm.required_envs.len() * 48)
                    .saturating_add(sm.encrypted_values.len() * 288),
            );
        }
        if let Some(ref conf) = self.confidentiality {
            bytes = bytes.saturating_add(
                malloc_chunk_bytes(std::mem::size_of::<crate::secrets::ConfidentialityEnvelope>())
                    .saturating_add(malloc_chunk_bytes(conf.scope_id.capacity()))
                    .saturating_add(malloc_chunk_bytes(conf.envelope.ciphertext_b64.capacity()))
                    .saturating_add(malloc_chunk_bytes(conf.envelope.envelope_sha512.capacity()))
                    .saturating_add(malloc_chunk_bytes(conf.envelope.nonce_b64.capacity()))
                    .saturating_add(
                        conf.envelope
                            .signature
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    ),
            );
        }
        if let Some(ref layout) = self.source_layout {
            bytes = bytes.saturating_add(
                malloc_chunk_bytes(std::mem::size_of::<SourceLayout>())
                    .saturating_add(malloc_chunk_bytes(layout.prefix.capacity()))
                    .saturating_add(malloc_chunk_bytes(layout.suffix.capacity()))
                    .saturating_add(
                        layout
                            .file_header
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    )
                    .saturating_add(layout.header_sep.as_ref().map_or(0, shared_str_heap_bytes))
                    .saturating_add(layout.file_suffix.as_ref().map_or(0, shared_str_heap_bytes))
                    .saturating_add(layout.module.as_ref().map_or(0, shared_str_heap_bytes))
                    .saturating_add(layout.file_path.as_ref().map_or(0, shared_str_heap_bytes))
                    .saturating_add(
                        layout
                            .projection_digest
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    )
                    .saturating_add(
                        layout
                            .node_projection_digest
                            .as_ref()
                            .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                    ),
            );
            if layout.module_node_ids.capacity() > 0 {
                bytes = bytes.saturating_add(malloc_chunk_bytes(
                    layout.module_node_ids.capacity() * std::mem::size_of::<SharedStr>(),
                ));
                for mid in &layout.module_node_ids {
                    bytes = bytes.saturating_add(shared_str_heap_bytes(mid));
                }
            }
            if layout.import_deps.capacity() > 0 {
                bytes = bytes.saturating_add(malloc_chunk_bytes(
                    layout.import_deps.capacity() * std::mem::size_of::<SourceImportDep>(),
                ));
                for dep in &layout.import_deps {
                    bytes = bytes
                        .saturating_add(shared_str_heap_bytes(&dep.node_id))
                        .saturating_add(shared_str_heap_bytes(&dep.module))
                        .saturating_add(dep.file_path.as_ref().map_or(0, shared_str_heap_bytes))
                        .saturating_add(malloc_chunk_bytes(dep.name.capacity()))
                        .saturating_add(
                            dep.local_name
                                .as_ref()
                                .map_or(0, |s| malloc_chunk_bytes(s.capacity())),
                        )
                        .saturating_add(dep.specifier.as_ref().map_or(0, shared_str_heap_bytes));
                }
            }
        }
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
#[allow(clippy::large_enum_variant)]
pub enum GraphOp {
    SetProjection {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        projection: NodeProjection,
    },
    AddNode {
        node: SemanticNode,
    },
    RemoveNode {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
    },
    MutateBody {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newBody")]
        new_body: String,
        #[serde(rename = "newEdges")]
        new_edges: Vec<Edge>,
        #[serde(default, rename = "newSymbolSpans", skip_serializing_if = "Option::is_none")]
        new_symbol_spans: Option<Vec<SymbolSpanRef>>,
        #[serde(default, rename = "newBlobRef", skip_serializing_if = "Option::is_none")]
        new_blob_ref: Option<BlobRef>,
    },
    ChangeContract {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newContract")]
        new_contract: Contract,
        #[serde(rename = "newBody")]
        new_body: String,
        #[serde(rename = "newEdges")]
        new_edges: Vec<Edge>,
        #[serde(default, rename = "newSymbolSpans", skip_serializing_if = "Option::is_none")]
        new_symbol_spans: Option<Vec<SymbolSpanRef>>,
        #[serde(default, rename = "newBlobRef", skip_serializing_if = "Option::is_none")]
        new_blob_ref: Option<BlobRef>,
    },
    RenameSymbol {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newName")]
        new_name: String,
    },
    MoveNode {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "targetModule")]
        target_module: ModuleName,
        #[serde(
            default,
            rename = "targetFilePath",
            skip_serializing_if = "Option::is_none"
        )]
        target_file_path: Option<String>,
    },
    ResolveSuperposition {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "unifiedContract")]
        unified_contract: Contract,
        #[serde(rename = "unifiedBody")]
        unified_body: String,
        #[serde(rename = "unifiedEdges")]
        unified_edges: Vec<Edge>,
        supersedes: Vec<PatchId>,
        #[serde(
            default,
            rename = "unifiedSymbolSpans",
            skip_serializing_if = "Option::is_none"
        )]
        unified_symbol_spans: Option<Vec<SymbolSpanRef>>,
        #[serde(
            default,
            rename = "unifiedBlobRef",
            skip_serializing_if = "Option::is_none"
        )]
        unified_blob_ref: Option<BlobRef>,
    },
}

impl GraphOp {
    pub fn target_node_id(&self) -> &str {
        match self {
            Self::AddNode { node } => &node.id,
            Self::SetProjection { node_id, .. }
            | Self::RemoveNode { node_id }
            | Self::MutateBody { node_id, .. }
            | Self::ChangeContract { node_id, .. }
            | Self::RenameSymbol { node_id, .. }
            | Self::MoveNode { node_id, .. }
            | Self::ResolveSuperposition { node_id, .. } => node_id,
        }
    }

    pub fn edges(&self) -> &[Edge] {
        match self {
            Self::AddNode { node } => &node.edges,
            Self::MutateBody { new_edges, .. } | Self::ChangeContract { new_edges, .. } => {
                new_edges
            }
            Self::ResolveSuperposition { unified_edges, .. } => unified_edges,
            _ => &[],
        }
    }

    /// Return the [`BlobRef`] carried by this operation, if any.
    pub fn blob_ref(&self) -> Option<&BlobRef> {
        match self {
            Self::AddNode { node } => node.blob_ref.as_deref(),
            Self::MutateBody { new_blob_ref, .. }
            | Self::ChangeContract { new_blob_ref, .. } => new_blob_ref.as_ref(),
            Self::ResolveSuperposition {
                unified_blob_ref, ..
            } => unified_blob_ref.as_ref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    ModuleNodes,
    Implementors,
    Callers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Assumption {
    Contract {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "expectedContractHash")]
        expected_contract_hash: String,
        #[serde(rename = "expectedSummary")]
        expected_summary: String,
    },
    BehaviorTag {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        tag: String,
        #[serde(rename = "expectedPresent")]
        expected_present: bool,
    },
    Query {
        query: QueryKind,
        target: String,
        #[serde(rename = "expectedNodeIds")]
        expected_node_ids: Vec<NodeId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Agent,
    Synthesizer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    pub actor_id: ActorId,
    pub actor_type: ActorType,
    pub delegated_by: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LandingAuthorization {
    pub version: u32,
    pub patch_digest_sha512: String,
    pub workspace_id: String,
    #[serde(alias = "targetEnv")]
    pub target_track: String,
    pub solve_mode: String,
    #[serde(
        default,
        rename = "humanCosignerId",
        alias = "cosignerId",
        skip_serializing_if = "Option::is_none"
    )]
    pub cosigner_id: Option<String>,
    #[serde(
        default,
        rename = "humanCosignature",
        alias = "cosignature",
        skip_serializing_if = "Option::is_none"
    )]
    pub cosignature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalPatch {
    pub id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub base_frontier: FrontierId,
    #[serde(default)]
    pub parents: Vec<PatchId>,
    #[serde(default)]
    pub assumes: Vec<Assumption>,
    #[serde(default)]
    pub mutates: Vec<GraphOp>,
    #[serde(default)]
    pub witnesses: Vec<Witness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub read_deps: Vec<NodeId>,
    #[serde(default)]
    pub removed_witnesses: Vec<String>,
    /// Whether an independent authorized principal co-signed this patch.
    /// Serialized as `humanCoSigned` on the wire for audit-log signature compatibility.
    #[serde(default, rename = "humanCoSigned", alias = "coSigned")]
    pub co_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<LandingAuthorization>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRelation {
    Commutes,
    Superposition,
    StructuralConflict,
}

impl PairRelation {
    pub const fn as_oracle_str(&self) -> &'static str {
        match self {
            Self::Commutes => "commutes",
            Self::Superposition => "superposition",
            Self::StructuralConflict => "structural_conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalConflict {
    pub patch_id: PatchId,
    pub caused_by_patch_ids: Vec<PatchId>,
    pub assumption: Assumption,
    pub reason: String,
    pub old_reality: String,
    pub new_reality: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralConflictKind {
    DuplicateName,
    ConcurrentRename,
    ConcurrentMove,
    DeleteVsModify,
    DanglingReference,
    MissingNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuralConflict {
    pub kind: StructuralConflictKind,
    pub node_id: NodeId,
    pub patch_ids: Vec<PatchId>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxViolationKind {
    CanaryLeak,
    NetworkBlocked,
    FilesystemBlocked,
    MemoryLimitExceeded,
    ProcessLimitExceeded,
    CpuLimitExceeded,
    TimeoutExceeded,
    SandboxUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxTelemetry {
    pub backend: String,
    pub enforced: bool,
    pub network_isolated: bool,
    pub filesystem_isolated: bool,
    pub resource_limited: bool,
    pub allow_network: bool,
    pub unsafe_unsandboxed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<SandboxViolationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Single state transition step inside a model-checker or stateful property counterexample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CounterexampleStep {
    pub step: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub state: String,
}

/// Minimal or shrunk counterexample trace captured from a stateful model checker or property-based suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CounterexampleTrace {
    pub runner_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimal_input: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<CounterexampleStep>,
    #[serde(default)]
    pub shrunk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invariant_violated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_excerpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessResult {
    pub witness_id: String,
    pub description: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<CounterexampleTrace>,
}

/// Determinism and trust classification for a verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckDeterminismClass {
    /// Pure or closed-input static/semantic check whose outcome depends only on graph inputs.
    Deterministic,
    /// Check whose outcome depends on toolchain, OS/arch, native dependencies, generated files,
    /// sandbox ceilings, or scrubbed environment fingerprints.
    EnvironmentDependent,
    /// Check with network/external state, unsandboxed execution, unseeded randomness, or
    /// background probe semantics; never reused unless an explicit bounded policy permits it.
    NonDeterministic,
    /// Check requiring or backed by current trusted external attestation (`RunnerAttested`).
    ExternallyAttested,
}

/// Disposition of verification evidence for a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOutcome {
    /// Valid cached evidence matched all required inputs and skipped re-execution.
    Reused,
    /// Actual check executed after a cache miss or invalidation.
    Recomputed,
    /// Cache reuse was bypassed by policy, `--fresh`, non-determinism, or uncertain inputs.
    Bypassed,
    /// Current trusted external attestation was verified and accepted.
    ExternalVerified,
    /// Local cache hit cannot satisfy hosted/external attestation requirements.
    ExternalRequired,
}

/// Redacted, machine-readable reason explaining why evidence was reused, recomputed, or bypassed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceReason {
    CacheHitFull,
    CacheHitDirtyCone,
    CacheHitNegative,
    CacheMiss,
    FreshBypass,
    CacheDisabled,
    TamperedOrCorrupt,
    ExpiredTtl,
    PolicyChanged,
    ToolChanged,
    EnvironmentChanged,
    NonDeterministicCheck,
    PolicyDisallowsNonDeterministicReuse,
    MutableExternalInput,
    UnknownInput,
    GeneratedOrNativeDependencyChanged,
    ConfidentialOrSecretBypass,
    LocalCacheNotHostedAttestation,
    ExternalAttestationValid,
    ExternalAttestationRevokedOrUntrusted,
}

/// Bounded per-check decision provenance record exposed for `#428` diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDecision {
    pub check_id: String,
    pub class: CheckDeterminismClass,
    pub outcome: EvidenceOutcome,
    pub reason: EvidenceReason,
    pub actual_executed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Maximum number of per-check [`EvidenceDecision`] entries retained per verification result.
pub const MAX_EVIDENCE_DECISIONS_PER_RESULT: usize = 256;

/// Redacted summary of verification evidence reuse, recomputation, and invalidation reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationEvidenceSummary {
    #[serde(default)]
    pub checks_executed: u32,
    #[serde(default)]
    pub checks_reused: u32,
    #[serde(default)]
    pub checks_bypassed: u32,
    #[serde(default)]
    pub tampered_or_corrupt_rejected: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<EvidenceDecision>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_decisions: usize,
}

impl VerificationEvidenceSummary {
    /// Returns `true` when no evidence counters or decisions have been recorded.
    pub const fn is_empty(&self) -> bool {
        self.checks_executed == 0
            && self.checks_reused == 0
            && self.checks_bypassed == 0
            && self.tampered_or_corrupt_rejected == 0
            && self.decisions.is_empty()
            && self.omitted_decisions == 0
    }

    /// Record one classified check decision and update aggregate counters.
    pub fn record(&mut self, decision: EvidenceDecision) {
        if decision.actual_executed {
            self.checks_executed = self.checks_executed.saturating_add(1);
        }
        match decision.outcome {
            EvidenceOutcome::Reused => {
                self.checks_reused = self.checks_reused.saturating_add(1);
            }
            EvidenceOutcome::Bypassed => {
                self.checks_bypassed = self.checks_bypassed.saturating_add(1);
            }
            EvidenceOutcome::Recomputed
            | EvidenceOutcome::ExternalVerified
            | EvidenceOutcome::ExternalRequired => {}
        }
        if decision.reason == EvidenceReason::TamperedOrCorrupt {
            self.tampered_or_corrupt_rejected =
                self.tampered_or_corrupt_rejected.saturating_add(1);
        }
        if self.decisions.len() < MAX_EVIDENCE_DECISIONS_PER_RESULT {
            self.decisions.push(decision);
        } else {
            self.omitted_decisions = self.omitted_decisions.saturating_add(1);
        }
    }

    /// Merge another summary into `self`, preserving bounded decision list capacity.
    pub fn merge(&mut self, other: Self) {
        self.checks_executed = self.checks_executed.saturating_add(other.checks_executed);
        self.checks_reused = self.checks_reused.saturating_add(other.checks_reused);
        self.checks_bypassed = self.checks_bypassed.saturating_add(other.checks_bypassed);
        self.tampered_or_corrupt_rejected = self
            .tampered_or_corrupt_rejected
            .saturating_add(other.tampered_or_corrupt_rejected);
        self.omitted_decisions = self
            .omitted_decisions
            .saturating_add(other.omitted_decisions);
        for d in other.decisions {
            if self.decisions.len() < MAX_EVIDENCE_DECISIONS_PER_RESULT {
                self.decisions.push(d);
            } else {
                self.omitted_decisions = self.omitted_decisions.saturating_add(1);
            }
        }
    }
}

/// Explicit availability status for a test runner timing phase measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PhaseMeasurement {
    /// Phase executed and was measured in milliseconds.
    Measured {
        #[serde(rename = "durationMs")]
        duration_ms: f64,
    },
    /// Phase did not apply or could not be measured separately.
    Unavailable { reason: String },
}

impl PhaseMeasurement {
    /// Construct a measured phase duration in milliseconds.
    pub const fn measured(duration_ms: f64) -> Self {
        Self::Measured { duration_ms }
    }

    /// Construct an explicitly unavailable phase measurement with a reason.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
        }
    }

    /// Return the measured duration in milliseconds if available.
    pub const fn duration_ms(&self) -> Option<f64> {
        match self {
            Self::Measured { duration_ms } => Some(*duration_ms),
            Self::Unavailable { .. } => None,
        }
    }

    /// Combine two measurements, summing measured durations and preferring measured over unavailable.
    pub fn accumulate(&mut self, other: &Self) {
        match (&mut *self, other) {
            (
                Self::Measured { duration_ms },
                Self::Measured {
                    duration_ms: add_ms,
                },
            ) => {
                *duration_ms += *add_ms;
            }
            (Self::Unavailable { .. }, Self::Measured { duration_ms }) => {
                *self = Self::Measured {
                    duration_ms: *duration_ms,
                };
            }
            (Self::Measured { .. } | Self::Unavailable { .. }, Self::Unavailable { .. }) => {}
        }
    }
}

/// Per-runner timing breakdown and reuse counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerRunnerTimingSummary {
    pub runner_id: String,
    pub plugin_version: String,
    pub execution_mode: String,
    pub selection: PhaseMeasurement,
    pub runner_startup: PhaseMeasurement,
    pub discovery: PhaseMeasurement,
    pub compilation: PhaseMeasurement,
    pub test_execution: PhaseMeasurement,
    pub result_processing: PhaseMeasurement,
    #[serde(default)]
    pub invocations: u32,
    #[serde(default)]
    pub batched_invocations: u32,
    #[serde(default)]
    pub worker_spawns: u32,
    #[serde(default)]
    pub worker_reuses: u32,
    #[serde(default)]
    pub worker_discards: u32,
    #[serde(default)]
    pub artifact_builds: u32,
    #[serde(default)]
    pub artifact_reuses: u32,
    #[serde(default)]
    pub evidence_hits: u32,
    #[serde(default)]
    pub evidence_misses: u32,
    #[serde(default)]
    pub widened_selections: u32,
}

/// Separate phase timings and reuse counters for test runner execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerTimingBreakdown {
    pub selection: PhaseMeasurement,
    pub runner_startup: PhaseMeasurement,
    pub discovery: PhaseMeasurement,
    pub compilation: PhaseMeasurement,
    pub test_execution: PhaseMeasurement,
    pub result_processing: PhaseMeasurement,
    #[serde(default)]
    pub invocations: u32,
    #[serde(default)]
    pub batched_invocations: u32,
    #[serde(default)]
    pub worker_spawns: u32,
    #[serde(default)]
    pub worker_reuses: u32,
    #[serde(default)]
    pub worker_discards: u32,
    #[serde(default)]
    pub artifact_builds: u32,
    #[serde(default)]
    pub artifact_reuses: u32,
    #[serde(default)]
    pub evidence_hits: u32,
    #[serde(default)]
    pub evidence_misses: u32,
    #[serde(default)]
    pub widened_selections: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runners: Vec<PerRunnerTimingSummary>,
}

impl Default for RunnerTimingBreakdown {
    fn default() -> Self {
        Self {
            selection: PhaseMeasurement::unavailable("not measured"),
            runner_startup: PhaseMeasurement::unavailable("no runner started"),
            discovery: PhaseMeasurement::unavailable("not measured"),
            compilation: PhaseMeasurement::unavailable("no separate compilation phase"),
            test_execution: PhaseMeasurement::unavailable("no tests executed"),
            result_processing: PhaseMeasurement::unavailable("no results processed"),
            invocations: 0,
            batched_invocations: 0,
            worker_spawns: 0,
            worker_reuses: 0,
            worker_discards: 0,
            artifact_builds: 0,
            artifact_reuses: 0,
            evidence_hits: 0,
            evidence_misses: 0,
            widened_selections: 0,
            runners: Vec::new(),
        }
    }
}

impl RunnerTimingBreakdown {
    /// Merge another runner timing breakdown into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.selection.accumulate(&other.selection);
        self.runner_startup.accumulate(&other.runner_startup);
        self.discovery.accumulate(&other.discovery);
        self.compilation.accumulate(&other.compilation);
        self.test_execution.accumulate(&other.test_execution);
        self.result_processing.accumulate(&other.result_processing);
        self.invocations = self.invocations.saturating_add(other.invocations);
        self.batched_invocations = self
            .batched_invocations
            .saturating_add(other.batched_invocations);
        self.worker_spawns = self.worker_spawns.saturating_add(other.worker_spawns);
        self.worker_reuses = self.worker_reuses.saturating_add(other.worker_reuses);
        self.worker_discards = self.worker_discards.saturating_add(other.worker_discards);
        self.artifact_builds = self.artifact_builds.saturating_add(other.artifact_builds);
        self.artifact_reuses = self.artifact_reuses.saturating_add(other.artifact_reuses);
        self.evidence_hits = self.evidence_hits.saturating_add(other.evidence_hits);
        self.evidence_misses = self.evidence_misses.saturating_add(other.evidence_misses);
        self.widened_selections = self
            .widened_selections
            .saturating_add(other.widened_selections);
        self.runners.extend(other.runners.iter().cloned());
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationTimings {
    pub projection_ms: f64,
    pub typecheck_ms: f64,
    pub witnesses_ms: f64,
    pub total_ms: f64,
    #[serde(default)]
    pub cache_hits: u32,
    #[serde(default)]
    pub cache_misses: u32,
    #[serde(default, skip_serializing_if = "VerificationEvidenceSummary::is_empty")]
    pub evidence: VerificationEvidenceSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_breakdown: Option<RunnerTimingBreakdown>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    pub ok: bool,
    pub type_errors: Vec<String>,
    pub witness_results: Vec<WitnessResult>,
    pub timings: VerificationTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxTelemetry>,
}

impl VerificationResult {
    /// Read the verification evidence reuse/recomputation summary for this result.
    pub const fn evidence(&self) -> &VerificationEvidenceSummary {
        &self.timings.evidence
    }

    /// Mutably access the verification evidence summary for this result.
    pub const fn evidence_mut(&mut self) -> &mut VerificationEvidenceSummary {
        &mut self.timings.evidence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedModule {
    pub module_name: ModuleName,
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub generated_imports: Vec<String>,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedAsset {
    pub node_id: NodeId,
    pub file_path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentOutcome {
    Advanced,
    PartialAdvanced,
    Superposition,
    CausalConflict,
    StructuralConflict,
    VerificationFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentReport {
    pub patch_ids: Vec<PatchId>,
    pub outcome: ComponentOutcome,
    pub advanced_patch_ids: Vec<PatchId>,
    pub held_patch_ids: Vec<PatchId>,
    pub superpositions: Vec<SuperpositionNode>,
    pub causal_conflicts: Vec<CausalConflict>,
    pub structural_conflicts: Vec<StructuralConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationResult>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolveReport {
    pub previous_frontier: FrontierId,
    pub new_frontier: FrontierId,
    pub advanced_patch_ids: Vec<PatchId>,
    pub still_pending_patch_ids: Vec<PatchId>,
    pub components: Vec<ComponentReport>,
    pub active_superpositions: Vec<SuperpositionNode>,
    pub active_causal_conflicts: Vec<CausalConflict>,
}

pub type NodeMap = BTreeMap<NodeId, SemanticNode>;
