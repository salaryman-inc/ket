//! First-class typed `.env`, encrypted `NodeKind::Secret` schema metadata, and
//! code-module confidentiality envelopes (`BodyOnly` and `OpaqueScope`).

use crate::types::{
    ActorId, Assumption, BlobRef, Contract, Edge, NodeId, NodeKind, PatchId, SemanticNode,
    SourceLayout, SymbolSpanRef,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;

/// Module name reserved for first-class `NodeKind::Secret` nodes.
pub const SECRETS_MODULE: &str = "__secrets__";

/// Language identifier reserved for `NodeKind::Secret` nodes.
pub const SECRETS_LANGUAGE: &str = "secret";

/// Module name reserved for `ConfidentialityMode::OpaqueScope` ciphertext-only nodes.
pub const OPAQUE_SCOPE_MODULE: &str = "__opaque__";

/// Language identifier reserved for `ConfidentialityMode::OpaqueScope` ciphertext-only nodes.
pub const OPAQUE_SCOPE_LANGUAGE: &str = "opaque";

/// Canonical algorithm identifier for CNSA 2.0 ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM envelopes.
pub const SECRET_ENVELOPE_ALGORITHM: &str = "ML-KEM-1024+HKDF-SHA-512+AES-256-GCM";

/// Confidentiality protection mode for code and resource scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityMode {
    /// Standard cleartext semantic node.
    #[default]
    Public,
    /// Encrypts the implementation body under a scope DEK while keeping the public contract visible
    /// so unauthorized callers can type-check against compilable interface stubs.
    BodyOnly,
    /// Encrypts node names, file paths, contracts, edges, and bodies inside an opaque envelope so
    /// unauthorized peers only observe ciphertext digests while offline integrity checks still pass.
    OpaqueScope,
}

impl ConfidentialityMode {
    /// Canonical lowercase representation used in Merkle digests and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::BodyOnly => "body_only",
            Self::OpaqueScope => "opaque_scope",
        }
    }
}

/// Encrypted scope envelope metadata attached to a `BodyOnly` or `OpaqueScope` [`SemanticNode`].
///
/// Cryptographically bound into `SemanticNode::merkle_digest` (`SHA-512`) and `CausalPatch`
/// `ML-DSA-87` signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialityEnvelope {
    pub mode: ConfidentialityMode,
    pub scope_id: String,
    pub envelope: EncryptedEnvValue,
}

impl ConfidentialityEnvelope {
    /// Serialize this confidentiality envelope as a canonical JSON marker suitable for storing
    /// in `SemanticNode.body` and `GraphOp::MutateBody` without exposing plaintext.
    pub fn canonical_body_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("Serialize ConfidentialityEnvelope: {e}"))
    }

    /// Attempt to parse a canonical `ConfidentialityEnvelope` JSON marker from a node body string.
    pub fn try_parse_from_body(body: &str) -> Option<Self> {
        let trimmed = body.trim();
        if !trimmed.starts_with("{\"mode\":") {
            return None;
        }
        let parsed: Self = serde_json::from_str(trimmed).ok()?;
        if parsed.mode == ConfidentialityMode::Public {
            return None;
        }
        Some(parsed)
    }
}

/// Plaintext payload encrypted inside a `ConfidentialityMode::BodyOnly` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyOnlyPlaintext {
    pub body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_spans: Vec<SymbolSpanRef>,
    #[serde(default)]
    pub span_indexed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_trivia: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_layout: Option<SourceLayout>,
}

/// Plaintext payload encrypted inside a `ConfidentialityMode::OpaqueScope` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpaqueNodePlaintext {
    pub id: NodeId,
    pub module: crate::SharedStr,
    pub kind: NodeKind,
    pub name: String,
    pub language: crate::SharedStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<crate::SharedStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<crate::SharedStr>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "crate::SharedExternalImports::is_empty")]
    pub external_imports: crate::SharedExternalImports,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_spans: Vec<SymbolSpanRef>,
    #[serde(default)]
    pub span_indexed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<Assumption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_layout: Option<SourceLayout>,
}

impl OpaqueNodePlaintext {
    /// Capture all semantic fields of a cleartext [`SemanticNode`] for opaque encryption.
    pub fn from_node(node: &SemanticNode) -> Self {
        Self {
            id: node.id.clone(),
            module: node.module.clone(),
            kind: node.kind.clone(),
            name: node.name.clone(),
            language: node.language.clone(),
            file_path: node.file_path.clone(),
            directive: node.directive.clone(),
            order_rank: node.order_rank,
            leading_trivia: node.leading_trivia.clone(),
            previous_names: node.previous_names.clone(),
            exported: node.exported,
            is_default_export: node.is_default_export,
            contract: node.contract.clone(),
            body: node.body.clone(),
            edges: node.edges.clone(),
            external_imports: node.external_imports.clone(),
            symbol_spans: node.symbol_spans.clone(),
            span_indexed: node.span_indexed,
            assumptions: node.assumptions.clone(),
            blob_ref: node.blob_ref.as_deref().cloned(),
            source_layout: node.source_layout.as_deref().cloned(),
        }
    }

    /// Reconstruct a cleartext [`SemanticNode`] after authorized decryption in memory.
    pub fn into_semantic_node(self) -> SemanticNode {
        SemanticNode {
            id: self.id,
            module: self.module,
            kind: self.kind,
            name: self.name,
            language: self.language,
            file_path: self.file_path,
            directive: self.directive,
            order_rank: self.order_rank,
            leading_trivia: self.leading_trivia,
            previous_names: self.previous_names,
            exported: self.exported,
            is_default_export: self.is_default_export,
            contract: self.contract,
            body: self.body,
            edges: self.edges,
            external_imports: self.external_imports,
            symbol_spans: self.symbol_spans,
            span_indexed: self.span_indexed,
            assumptions: self.assumptions,
            blob_ref: self.blob_ref.map(Box::new),
            secret_metadata: None,
            confidentiality: None,
            source_layout: self.source_layout.map(Box::new),
        }
    }
}

/// Deterministic AAD `contract_hash` bound into `ConfidentialityMode::OpaqueScope` envelopes.
pub fn opaque_scope_aad_contract_hash(scope_id: &str) -> String {
    let mut h = Sha384::new();
    h.update(b"ket-opaque-scope-aad-v1:");
    h.update(scope_id.as_bytes());
    hex::encode(h.finalize())
}

/// Typed validator kind for an environment variable or secret contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretValueKind {
    String,
    Url,
    Int,
    Bool,
    #[default]
    Secret,
}

impl SecretValueKind {
    /// Canonical lowercase name of this validator kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Url => "url",
            Self::Int => "int",
            Self::Bool => "bool",
            Self::Secret => "secret",
        }
    }

    /// Parse a validator kind from CLI or `.env` schema annotation text.
    pub fn parse_kind(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "string" | "str" => Ok(Self::String),
            "url" | "uri" => Ok(Self::Url),
            "int" | "integer" | "i64" => Ok(Self::Int),
            "bool" | "boolean" => Ok(Self::Bool),
            "secret" => Ok(Self::Secret),
            other => Err(format!(
                "Unsupported secret value type '{other}' (expected string, url, int, bool, or secret)"
            )),
        }
    }

    /// Validate a candidate plaintext value against this validator kind.
    pub fn validate_value(self, value: &str) -> Result<(), String> {
        match self {
            Self::String => Ok(()),
            Self::Secret => {
                if value.is_empty() {
                    return Err("Secret value cannot be empty".into());
                }
                Ok(())
            }
            Self::Int => value
                .trim()
                .parse::<i64>()
                .map(|_| ())
                .map_err(|_| format!("Expected integer value, got '{value}'")),
            Self::Bool => match value.trim().to_ascii_lowercase().as_str() {
                "true" | "false" | "1" | "0" => Ok(()),
                _ => Err(format!(
                    "Expected boolean value (true/false/1/0), got '{value}'"
                )),
            },
            Self::Url => {
                let trimmed = value.trim();
                let Some((scheme, rest)) = trimmed.split_once("://") else {
                    return Err(format!("Expected URL with scheme://host, got '{value}'"));
                };
                if scheme.is_empty()
                    || !scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                    || rest.is_empty()
                    || rest.bytes().any(|b| b.is_ascii_whitespace())
                {
                    return Err(format!("Malformed URL value '{value}'"));
                }
                Ok(())
            }
        }
    }
}

/// Strict Additional Authenticated Data (AAD) fields bound into every secret ciphertext envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretEnvelopeAad {
    pub workspace_id: String,
    pub node_id: NodeId,
    pub scope_id: String,
    pub dek_epoch: u64,
    pub contract_hash: String,
    pub author: ActorId,
}

/// Per-environment `AES-256-GCM` ciphertext envelope + `SHA-512` digest + `ML-DSA-87` signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvValue {
    pub version: u32,
    pub algorithm: String,
    pub workspace_id: String,
    pub node_id: NodeId,
    pub patch_id: PatchId,
    pub scope_id: String,
    pub dek_epoch: u64,
    pub contract_hash: String,
    pub author: ActorId,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub envelope_sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

impl EncryptedEnvValue {
    /// Extract the strict AAD tuple declared by this ciphertext envelope.
    pub fn aad(&self) -> SecretEnvelopeAad {
        SecretEnvelopeAad {
            workspace_id: self.workspace_id.clone(),
            node_id: self.node_id.clone(),
            scope_id: self.scope_id.clone(),
            dek_epoch: self.dek_epoch,
            contract_hash: self.contract_hash.clone(),
            author: self.author.clone(),
        }
    }
}

/// Typed schema contract and per-environment encrypted values for a `NodeKind::Secret` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMetadata {
    pub key_name: String,
    #[serde(default)]
    pub value_kind: SecretValueKind,
    pub scope_id: String,
    #[serde(default)]
    pub required_envs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    #[serde(default)]
    pub client_exposed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub encrypted_values: BTreeMap<String, EncryptedEnvValue>,
}

/// Validate a named confidentiality scope (e.g., `secrets/dev`, `secrets/staging`, `secrets/prod`).
pub fn validate_scope_id(scope_id: &str) -> Result<(), String> {
    if scope_id.is_empty()
        || scope_id.starts_with('/')
        || scope_id.ends_with('/')
        || scope_id.contains("//")
        || scope_id.contains("..")
    {
        return Err(format!("Invalid confidentiality scope '{scope_id}'"));
    }
    if !scope_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "Confidentiality scope '{scope_id}' contains disallowed characters"
        ));
    }
    Ok(())
}

/// Validate a `.env` / secret variable key name (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn validate_env_key_name(key_name: &str) -> Result<(), String> {
    let bytes = key_name.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(format!("Invalid environment key name '{key_name}'"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(format!(
            "Environment key name '{key_name}' contains invalid characters"
        ));
    }
    Ok(())
}

/// Derive the canonical `NodeId` for a first-class `NodeKind::Secret` node.
pub fn secret_node_id(key_name: &str) -> NodeId {
    format!("secret_{key_name}")
}

/// Infer the default target track name from a scope path (e.g., `secrets/qa` -> `qa`).
pub fn infer_track_from_scope(scope_id: &str) -> String {
    let tail = scope_id.rsplit('/').next().unwrap_or(scope_id).trim();
    if tail.is_empty() {
        scope_id.trim().to_string()
    } else {
        tail.to_string()
    }
}

impl SecretMetadata {
    /// Validate public schema invariants, forbidding plaintext defaults or client exposure on secrets.
    pub fn validate_schema(&self) -> Result<(), String> {
        validate_env_key_name(&self.key_name)?;
        validate_scope_id(&self.scope_id)?;
        if self.value_kind == SecretValueKind::Secret {
            if self.default_value.is_some() {
                return Err(format!(
                    "Secret key '{}' with type 'secret' cannot define a plaintext default value",
                    self.key_name
                ));
            }
            if self.client_exposed {
                return Err(format!(
                    "Secret key '{}' with type 'secret' cannot be marked clientExposed",
                    self.key_name
                ));
            }
        }
        if let Some(ref def) = self.default_value {
            self.value_kind.validate_value(def).map_err(|e| {
                format!("Invalid default value for '{}': {e}", self.key_name)
            })?;
        }
        Ok(())
    }

    /// Build the canonical public [`Contract`] covered by `Assumption::Contract` and envelope AAD.
    ///
    /// Deliberately excludes per-environment ciphertexts so secret value rotation does not
    /// break consumer contract assumptions while schema edits do.
    pub fn public_contract(&self) -> Contract {
        let mut req_envs = self.required_envs.clone();
        req_envs.sort();
        req_envs.dedup();
        let ttl_part = self
            .rotation_ttl_secs
            .map_or_else(String::new, |s| format!(" ttl={s}s"));
        let default_part = self
            .default_value
            .as_deref()
            .map_or_else(String::new, |d| format!(" default={d}"));
        let signature = format!(
            "secret::{} kind={} scope={} required=[{}] client={}{ttl_part}{default_part}",
            self.key_name,
            self.value_kind.as_str(),
            self.scope_id,
            req_envs.join(","),
            self.client_exposed
        );
        let mut tags = vec![
            "secret_node".to_string(),
            format!("value_kind:{}", self.value_kind.as_str()),
            format!("scope:{}", self.scope_id),
        ];
        if self.client_exposed {
            tags.push("client_exposed".to_string());
        }
        for env in &req_envs {
            tags.push(format!("env_required:{env}"));
        }
        Contract {
            signature,
            behavior_tags: tags,
            signature_spans: vec![],
        }
    }

    /// Serialize canonical node body JSON (public schema + ciphertext envelopes, zero plaintext).
    pub fn canonical_body(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("Serialize SecretMetadata: {e}"))
    }

    /// Render a single schema-only `.env` / `.env.example` assignment line with `<REDACTED:scope>`
    /// placeholders for secrets and non-secret defaults when present.
    pub fn redacted_env_line(&self) -> String {
        if self.value_kind != SecretValueKind::Secret {
            if let Some(ref def) = self.default_value {
                return format!("{}={def}", self.key_name);
            }
        }
        format!("{}=<REDACTED:{}>", self.key_name, self.scope_id)
    }

    /// Render a schema-only documentation comment describing the public contract of this key.
    pub fn schema_comment_line(&self) -> String {
        let mut req_envs = self.required_envs.clone();
        req_envs.sort();
        req_envs.dedup();
        let mut parts = vec![
            format!("type={}", self.value_kind.as_str()),
            format!("scope={}", self.scope_id),
        ];
        if !req_envs.is_empty() {
            parts.push(format!("required={}", req_envs.join(",")));
        }
        if let Some(ttl) = self.rotation_ttl_secs {
            parts.push(format!("ttl={ttl}s"));
        }
        if self.client_exposed {
            parts.push("client=true".to_string());
        }
        format!("# {} ({})", self.key_name, parts.join(" "))
    }

    /// Render the safe schema-only representation shown to unauthorized or agent lenses.
    pub fn redacted_schema_view(&self) -> String {
        format!(
            "{}\n{}",
            self.schema_comment_line(),
            self.redacted_env_line()
        )
    }

    /// Return `true` when two metadata values share identical public schema fields.
    pub fn same_public_schema(&self, other: &Self) -> bool {
        self.key_name == other.key_name
            && self.value_kind == other.value_kind
            && self.scope_id == other.scope_id
            && self.required_envs == other.required_envs
            && self.rotation_ttl_secs == other.rotation_ttl_secs
            && self.default_value == other.default_value
            && self.client_exposed == other.client_exposed
            && self.description == other.description
    }

    /// Construct a first-class `NodeKind::Secret` [`SemanticNode`] from this metadata.
    pub fn to_semantic_node(&self, node_id: Option<NodeId>) -> Result<SemanticNode, String> {
        self.validate_schema()?;
        let id = node_id.unwrap_or_else(|| secret_node_id(&self.key_name));
        let contract = self.public_contract();
        let body = self.canonical_body()?;
        Ok(SemanticNode {
            id,
            module: crate::SharedStr::new(SECRETS_MODULE),
            kind: NodeKind::Secret,
            name: self.key_name.clone(),
            language: crate::SharedStr::new(SECRETS_LANGUAGE),
            file_path: None,
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract,
            body,
            edges: vec![],
            external_imports: crate::SharedExternalImports::empty(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: Some(Box::new(self.clone())),
            confidentiality: None,
            source_layout: None,
        })
    }
}

/// Ciphertext-free public schema summary for a `NodeKind::Secret` node stored inside
/// [`crate::types::SemanticNodeMeta`] so authorization and redacted schema rendering never
/// decode encrypted secret bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMetaSummary {
    pub key_name: String,
    #[serde(default)]
    pub value_kind: SecretValueKind,
    pub scope_id: String,
    #[serde(default)]
    pub required_envs: Vec<String>,
    #[serde(default)]
    pub configured_envs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    #[serde(default)]
    pub client_exposed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl SecretMetaSummary {
    /// Extract the ciphertext-free public schema summary from a full [`SecretMetadata`].
    pub fn from_secret_metadata(meta: &SecretMetadata) -> Self {
        Self {
            key_name: meta.key_name.clone(),
            value_kind: meta.value_kind,
            scope_id: meta.scope_id.clone(),
            required_envs: meta.required_envs.clone(),
            configured_envs: meta.encrypted_values.keys().cloned().collect(),
            rotation_ttl_secs: meta.rotation_ttl_secs,
            default_value: meta.default_value.clone(),
            client_exposed: meta.client_exposed,
            description: meta.description.clone(),
        }
    }

    /// Render a single schema-only `.env` / `.env.example` assignment line with `<REDACTED:scope>`
    /// placeholders for secrets and non-secret defaults when present.
    pub fn redacted_env_line(&self) -> String {
        if self.value_kind != SecretValueKind::Secret {
            if let Some(ref def) = self.default_value {
                return format!("{}={def}", self.key_name);
            }
        }
        format!("{}=<REDACTED:{}>", self.key_name, self.scope_id)
    }

    /// Render a schema-only documentation comment describing the public contract of this key.
    pub fn schema_comment_line(&self) -> String {
        let mut req_envs = self.required_envs.clone();
        req_envs.sort();
        req_envs.dedup();
        let mut parts = vec![
            format!("type={}", self.value_kind.as_str()),
            format!("scope={}", self.scope_id),
        ];
        if !req_envs.is_empty() {
            parts.push(format!("required={}", req_envs.join(",")));
        }
        if let Some(ttl) = self.rotation_ttl_secs {
            parts.push(format!("ttl={ttl}s"));
        }
        if self.client_exposed {
            parts.push("client=true".to_string());
        }
        format!("# {} ({})", self.key_name, parts.join(" "))
    }

    /// Render the safe schema-only representation shown to unauthorized or agent lenses.
    pub fn redacted_schema_view(&self) -> String {
        format!(
            "{}\n{}",
            self.schema_comment_line(),
            self.redacted_env_line()
        )
    }
}
