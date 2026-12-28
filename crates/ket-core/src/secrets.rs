//! First-class typed `.env` and encrypted `NodeKind::Secret` schema metadata.

use crate::types::{ActorId, Contract, NodeId, NodeKind, PatchId, SemanticNode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Module name reserved for first-class `NodeKind::Secret` nodes.
pub const SECRETS_MODULE: &str = "__secrets__";

/// Language identifier reserved for `NodeKind::Secret` nodes.
pub const SECRETS_LANGUAGE: &str = "secret";

/// Canonical algorithm identifier for CNSA 2.0 ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM envelopes.
pub const SECRET_ENVELOPE_ALGORITHM: &str = "ML-KEM-1024+HKDF-SHA-512+AES-256-GCM";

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

/// Infer the default target environment name from a scope path (e.g., `secrets/prod` -> `prod`).
pub fn infer_env_from_scope(scope_id: &str) -> String {
    let tail = scope_id.rsplit('/').next().unwrap_or(scope_id);
    match tail.to_ascii_lowercase().as_str() {
        "prod" | "production" => "prod".to_string(),
        "staging" | "stage" => "staging".to_string(),
        _ => "dev".to_string(),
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
            module: SECRETS_MODULE.to_string(),
            kind: NodeKind::Secret,
            name: self.key_name.clone(),
            language: SECRETS_LANGUAGE.to_string(),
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
            external_imports: vec![],
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: Some(self.clone()),
        })
    }
}
