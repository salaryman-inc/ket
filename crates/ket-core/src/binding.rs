//! Versioned, minimal binding context for local agent patch verification.

use crate::merkle::MerkleValue;
use crate::types::{Contract, Edge, FrontierId, NodeId, NodeKind, SemanticNode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Current wire schema version for minimal binding contexts.
pub const BINDING_CONTEXT_VERSION: u32 = 1;

/// Compute a compact 128-bit hex digest of a full [`SemanticNode`] for cache validation.
pub fn binding_node_digest(node: &SemanticNode) -> String {
    let digest = node.merkle_digest();
    hex::encode(&digest[..16])
}

/// Compute a compact 128-bit hex digest of a [`BindingSymbolStub`] for cache validation.
pub fn binding_stub_digest(stub: &BindingSymbolStub) -> String {
    let payload = serde_json::to_vec(stub).unwrap_or_default();
    let digest = Sha256::digest(&payload);
    hex::encode(&digest[..16])
}

/// Contract-only symbol metadata needed to bind references without leaking bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingSymbolStub {
    pub id: NodeId,
    pub module: crate::SharedStr,
    pub kind: NodeKind,
    pub name: String,
    pub language: crate::SharedStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<crate::SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<crate::SharedStr>,
    #[serde(default)]
    pub contract: Contract,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<Edge>,
}

impl BindingSymbolStub {
    /// Extract minimal non-body symbol metadata from a graph node.
    pub fn from_node(node: &SemanticNode) -> Self {
        Self {
            id: node.id.clone(),
            module: node.module.clone(),
            kind: node.kind.clone(),
            name: node.name.clone(),
            language: node.language.clone(),
            file_path: node.file_path.clone(),
            directive: node.directive.clone(),
            contract: node.contract.clone(),
            edges: if node.kind.is_polyglot_resource() {
                node.edges.clone()
            } else {
                Vec::new()
            },
        }
    }

    /// Build a bodyless `SemanticNode` suitable for local symbol resolution and contract assumptions.
    pub fn to_semantic_node(&self) -> SemanticNode {
        SemanticNode {
            id: self.id.clone(),
            module: self.module.clone(),
            kind: self.kind.clone(),
            name: self.name.clone(),
            language: self.language.clone(),
            file_path: self.file_path.clone(),
            directive: self.directive.clone(),
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: self.contract.clone(),
            body: String::new(),
            edges: self.edges.clone(),
            external_imports: crate::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }
}

/// Client cache summary sent during patch preparation so the daemon can omit cached entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingContextCacheHint {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fingerprint: Option<String>,
    pub frontier: FrontierId,
    pub frontier_root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub full_node_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stub_node_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub full_node_digests: BTreeMap<NodeId, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stub_node_digests: BTreeMap<NodeId, String>,
}

/// Versioned, frontier-validated minimal binding context returned during `prepareOnly`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingContext {
    pub version: u32,
    pub frontier: FrontierId,
    pub frontier_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<SemanticNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stubs: Vec<BindingSymbolStub>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_target_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_stub_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub omitted_target_digests: BTreeMap<NodeId, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub omitted_stub_digests: BTreeMap<NodeId, String>,
}
