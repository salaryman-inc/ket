//! Versioned, language-aware semantic comparison keys for Rust and TypeScript declarations (#325).
//!
//! A [`SemanticComparisonKey`] distinguishes meaningful semantic edits from proven cosmetic
//! differences (such as indentation, operator spacing, line wrapping, and optional trailing
//! commas) while keeping byte-exact source, [`crate::SourceLayout`], and byte-sensitive
//! integrity hashes (`MerkleValue::merkle_digest`, `BlobRef`, checkpoint `SHA-384` digests)
//! completely separate.
//!
//! Every key records:
//! - `language`: the language adapter ID (`"rs"` or `"ts"`),
//! - `parser_version`: an explicit ruleset/parser version tag (e.g. `"rs-syn-v1"`, `"ts-oxc-v1"`),
//! - `semantic_digest`: SHA-512 hex digest of the canonicalized semantic token/AST stream,
//! - `signature_digest`: optional SHA-512 hex digest of the canonicalized declaration signature,
//! - `source_digest`: SHA-512 hex digest of the exact source bytes and semantic metadata from
//!   which the key was derived so altered stored bytes can never be masked by a stale key.

use crate::intern::SharedStr;
use crate::types::{
    Edge, EdgeKind, NodeKind, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

/// Current versioned semantic parser/canonicalizer identifier for Rust (`syn` + `proc-macro2`).
pub const RUST_SEMANTIC_PARSER_VERSION: &str = "rs-syn-v1";

/// Current versioned semantic parser/canonicalizer identifier for TypeScript/TSX/JS (`oxc_parser`).
pub const TS_SEMANTIC_PARSER_VERSION: &str = "ts-oxc-v1";

/// Return the current semantic parser version tag for `language`, or `None` for languages
/// without versioned semantic key canonicalization.
pub fn current_semantic_parser_version(language: &str) -> Option<&'static str> {
    match language {
        "rs" => Some(RUST_SEMANTIC_PARSER_VERSION),
        "ts" => Some(TS_SEMANTIC_PARSER_VERSION),
        _ => None,
    }
}

/// Versioned, language-aware semantic comparison key derived from a supported declaration.
///
/// Never substitute this key for a content or integrity hash (`MerkleValue::merkle_digest`,
/// `BlobRef::sha512`, or object-store `SHA-384` digests).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticComparisonKey {
    pub language: SharedStr,
    pub parser_version: SharedStr,
    pub semantic_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_digest: Option<String>,
    pub source_digest: String,
}

impl SemanticComparisonKey {
    /// Returns `true` when `self` and `other` prove semantic equivalence under the same
    /// language and parser version. Keys from different parser versions never compare equal.
    pub fn semantically_matches(&self, other: &Self) -> bool {
        self.language == other.language
            && self.parser_version == other.parser_version
            && self.semantic_digest == other.semantic_digest
    }

    /// Returns `true` when `self` and `other` have matching canonical signature digests under
    /// the same language and parser version.
    pub fn signature_matches(&self, other: &Self) -> bool {
        self.language == other.language
            && self.parser_version == other.parser_version
            && self
                .signature_digest
                .as_deref()
                .zip(other.signature_digest.as_deref())
                .is_some_and(|(a, b)| a == b)
    }

    /// Verify that this key was derived from the exact bytes identified by `expected_source_digest`
    /// and matches `expected_parser_version`.
    pub fn is_valid_for(&self, expected_parser_version: &str, expected_source_digest: &str) -> bool {
        self.parser_version.as_str() == expected_parser_version
            && self.source_digest == expected_source_digest
    }
}

/// Outcome of attempting to derive a versioned [`SemanticComparisonKey`] for a declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SemanticKeyOutcome {
    /// Syntax-verified semantic key derived from a supported declaration.
    Normalized { key: SemanticComparisonKey },
    /// Conservative fallback: declaration could not be safely normalized (parse error,
    /// unsupported/ambiguous syntax, location-sensitive construct, confidential/secret node,
    /// or unsupported language). Callers must treat byte differences as semantic.
    Conservative {
        language: SharedStr,
        parser_version: SharedStr,
        reason: String,
    },
}

impl SemanticKeyOutcome {
    /// Return the normalized [`SemanticComparisonKey`] if derivation succeeded.
    pub const fn key(&self) -> Option<&SemanticComparisonKey> {
        match self {
            Self::Normalized { key } => Some(key),
            Self::Conservative { .. } => None,
        }
    }

    /// Return the parser version under which this outcome was produced.
    pub fn parser_version(&self) -> &str {
        match self {
            Self::Normalized { key } => key.parser_version.as_str(),
            Self::Conservative { parser_version, .. } => parser_version.as_str(),
        }
    }
}

/// Input payload describing a single declaration for versioned semantic key derivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticKeyInput {
    pub language: SharedStr,
    pub kind: NodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<SharedStr>,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_trivia: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_spans: Vec<SymbolSpanRef>,
    #[serde(default)]
    pub span_indexed: bool,
    pub source_digest: String,
}

impl SemanticKeyInput {
    /// Construct a [`SemanticKeyInput`] from a public, non-secret [`SemanticNode`].
    pub fn from_node(node: &SemanticNode) -> Self {
        Self {
            language: node.language.clone(),
            kind: node.kind.clone(),
            file_path: node.file_path.clone(),
            body: node.body.clone(),
            leading_trivia: node.leading_trivia.clone(),
            symbol_spans: node.symbol_spans.clone(),
            span_indexed: node.is_span_indexed(),
            source_digest: compute_node_semantic_source_digest(node),
        }
    }
}

fn feed_len_str(h: &mut Sha512, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn feed_opt_len_str(h: &mut Sha512, opt: Option<&str>) {
    match opt {
        Some(s) => {
            h.update([1u8]);
            feed_len_str(h, s);
        }
        None => h.update([0u8]),
    }
}

fn feed_symbol_spans(h: &mut Sha512, spans: &[SymbolSpanRef]) {
    h.update((spans.len() as u64).to_be_bytes());
    for s in spans {
        h.update((s.start as u64).to_be_bytes());
        h.update((s.end as u64).to_be_bytes());
        match &s.target {
            SymbolRefTarget::SelfDecl => h.update([0u8]),
            SymbolRefTarget::Node { node_id } => {
                h.update([1u8]);
                feed_len_str(h, node_id.as_str());
            }
        }
        let kind_byte = match s.kind {
            SymbolSpanKind::Declaration => 0u8,
            SymbolSpanKind::Reference => 1u8,
            SymbolSpanKind::TypeReference => 2u8,
            SymbolSpanKind::ShorthandProperty => 3u8,
            SymbolSpanKind::MarkupExpression => 4u8,
        };
        let mode_byte = match s.binding_mode {
            SpanBindingMode::Direct => 0u8,
            SpanBindingMode::ShorthandExpand => 1u8,
            SpanBindingMode::QualifiedSegment => 2u8,
        };
        h.update([kind_byte, mode_byte]);
    }
}

/// Compute a byte-exact `SHA-512` hex digest over the raw declaration inputs used to derive
/// a [`SemanticComparisonKey`].
///
/// Any alteration to `body`, `leading_trivia`, `file_path` extension, `kind`, or `symbol_spans`
/// changes this digest, ensuring a cached key can never mask modified stored bytes.
pub fn compute_semantic_source_digest(
    language: &str,
    kind: &NodeKind,
    file_path: Option<&str>,
    body: &str,
    leading_trivia: Option<&str>,
    symbol_spans: &[SymbolSpanRef],
    span_indexed: bool,
) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-semantic-source-v1:");
    feed_len_str(&mut h, language);
    h.update([kind.rank()]);
    let ext = file_path.and_then(|fp| fp.rsplit_once('.').map(|(_, e)| e));
    feed_opt_len_str(&mut h, ext);
    feed_len_str(&mut h, body);
    feed_opt_len_str(&mut h, leading_trivia);
    h.update([u8::from(span_indexed)]);
    feed_symbol_spans(&mut h, symbol_spans);
    hex::encode(h.finalize())
}

/// Compute [`compute_semantic_source_digest`] for a [`SemanticNode`].
pub fn compute_node_semantic_source_digest(node: &SemanticNode) -> String {
    compute_semantic_source_digest(
        node.language.as_str(),
        &node.kind,
        node.file_path.as_deref(),
        &node.body,
        node.leading_trivia.as_deref(),
        &node.symbol_spans,
        node.is_span_indexed(),
    )
}

/// Return canonical sorted `(kind_rank, target)` pairs for comparing node edge sets
/// independently of insertion order.
pub fn canonical_edge_set(edges: &[Edge]) -> Vec<(u8, &str)> {
    let mut items: Vec<(u8, &str)> = edges
        .iter()
        .map(|e| {
            let code = match e.kind {
                EdgeKind::Calls => 0,
                EdgeKind::UsesType => 1,
                EdgeKind::Reads => 2,
                EdgeKind::Implements => 3,
                EdgeKind::UsesResource => 4,
                EdgeKind::OrderedAfter => 5,
                EdgeKind::EffectNet => 6,
                EdgeKind::EffectDb => 7,
                EdgeKind::EffectFs => 8,
                EdgeKind::EffectEnv => 9,
                EdgeKind::References => 10,
                EdgeKind::DerivedFrom => 11,
            };
            (code, e.to.as_str())
        })
        .collect();
    items.sort_unstable();
    items.dedup();
    items
}

/// Check whether non-body semantic metadata on `a` and `b` is compatible for a cosmetic-only
/// comparison. If this returns `false`, the difference is immediately semantic.
pub fn nodes_have_same_semantic_surface(a: &SemanticNode, b: &SemanticNode) -> bool {
    if a.is_confidential()
        || b.is_confidential()
        || a.kind.is_secret()
        || b.kind.is_secret()
        || a.secret_metadata.is_some()
        || b.secret_metadata.is_some()
    {
        return false;
    }
    a.language == b.language
        && a.file_path == b.file_path
        && a.order_rank == b.order_rank
        && (a.body != b.body || a.contract == b.contract)
        && a.kind == b.kind
        && a.name == b.name
        && a.module == b.module
        && a.exported == b.exported
        && a.is_default_export == b.is_default_export
        && a.directive == b.directive
        && a.blob_ref == b.blob_ref
        && a.assumptions == b.assumptions
        && a.external_imports == b.external_imports
        && a.contract.behavior_tags == b.contract.behavior_tags
        && canonical_edge_set(&a.edges) == canonical_edge_set(&b.edges)
}

/// Conservatively check whether `code` inspects source bytes or locations.
///
/// Consumers matching these markers must still be invalidated even when a dependency
/// undergoes a proven formatting-only edit.
pub fn text_depends_on_source_bytes_or_locations(
    code: &str,
    edited_symbol_names: &[&str],
) -> bool {
    const MARKERS: &[&str] = &[
        "include_str!",
        "include_bytes!",
        "include!",
        "read_to_string",
        "fs::read(",
        "readFileSync",
        "readFile(",
        "line!()",
        "column!()",
        "file!()",
        "module_path!()",
        "#[track_caller]",
        "Location::caller",
        "dbg!(",
        "Function.prototype.toString",
        "Error.captureStackTrace",
        "Error.prepareStackTrace",
        ".stack",
        "@ts-expect-error",
        "@ts-ignore",
        "sourceMappingURL",
    ];
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    MARKERS.iter().any(|m| compact.contains(m))
        || (!edited_symbol_names.is_empty() && compact.contains("toString"))
}

/// Conservatively check whether a [`SemanticNode`] depends on source bytes or locations
/// (via filesystem/derived edges or byte/location-reading source constructs).
pub fn node_depends_on_source_bytes_or_locations(
    node: &SemanticNode,
    edited_symbol_names: &[&str],
) -> bool {
    if node
        .edges
        .iter()
        .any(|e| matches!(e.kind, EdgeKind::EffectFs | EdgeKind::DerivedFrom))
    {
        return true;
    }
    if node
        .leading_trivia
        .as_deref()
        .is_some_and(|t| text_depends_on_source_bytes_or_locations(t, edited_symbol_names))
    {
        return true;
    }
    text_depends_on_source_bytes_or_locations(&node.body, edited_symbol_names)
}
