//! Deterministic server-side plan digests and typed preview/error payloads for
//! destructive `ket-server` administrative operations.

use crate::storage::{RepoRetentionQuotaOverride, RetentionQuotaPolicy};
use crate::tenant::TenantError;
use ket_crypto::{
    CapabilityPolicy, OrgCapabilityPolicy, ReleaseTrustRootStatus, RepoCapabilityOverride,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Domain separation tag for server-side plan authorization digests.
pub const SERVER_PLAN_DOMAIN: &str = "ket-server-plan-v1";

/// Structured conflict error returned when a caller's reviewed `--plan` digest no longer matches
/// the live repository or policy state on `ket-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StalePlanError {
    pub operation: String,
    pub supplied_plan_id: String,
    pub current_plan_id: String,
    pub message: String,
}

impl fmt::Display for StalePlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Structured precondition error returned when an irreversible server operation requires an
/// explicit reviewed `--plan <planId>` authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmationRequiredError {
    pub operation: String,
    pub plan_id: String,
    pub message: String,
    pub details: Value,
}

impl fmt::Display for ConfirmationRequiredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Dry-run impact preview for `DELETE /v1/repos/{org}/{repo}/actors/{actor_id}?dryRun=true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerActorRevokePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub repo: String,
    pub actor_id: String,
    pub repo_version: u64,
    pub enrolled: bool,
    pub has_public_key: bool,
    pub has_policy: bool,
    pub active_token_count: usize,
    pub active_token_ids: Vec<String>,
}

/// Dry-run impact preview for revoking a scoped repository bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerTokenRevokePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub repo: String,
    pub token_id: String,
    pub actor_id: String,
    pub can_write: bool,
    pub can_manage_policy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub already_revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    pub repo_version: u64,
}

/// Structured result returned after revoking a scoped repository bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerTokenRevokeResult {
    pub ok: bool,
    pub revoked: bool,
    pub token_id: String,
    pub actor_id: String,
    pub plan_id: String,
}

/// Dry-run impact preview for `POST /v1/repos/{org}/{repo}/release-roots/{key_id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerReleaseRootRevokePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub repo: String,
    pub key_id: String,
    pub status: ReleaseTrustRootStatus,
    pub algorithm: String,
    pub already_revoked: bool,
    pub attestation_count: usize,
    pub repo_version: u64,
}

/// Dry-run impact preview for `POST /v1/ca/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCaRevokePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub cert_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_version: Option<u64>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub excise_history: bool,
    pub crl_issuer_id: String,
    pub crl_sequence: u64,
    pub already_revoked: bool,
    pub known_certificate: bool,
    pub affected_repo_count: usize,
    pub affected_repos: Vec<String>,
}

/// Dry-run impact preview for `PUT /v1/orgs/{org}/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerOrgPolicyUpdatePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub org_version: u64,
    pub current_policy: OrgCapabilityPolicy,
    pub proposed_policy: OrgCapabilityPolicy,
    pub current_policy_digest: String,
    pub proposed_policy_digest: String,
    pub unchanged: bool,
    pub affected_repo_count: usize,
    pub affected_repos: Vec<String>,
}

/// Dry-run impact preview for `PUT /v1/orgs/{org}/retention`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerOrgRetentionUpdatePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub org_version: u64,
    pub current_retention_policy: RetentionQuotaPolicy,
    pub proposed_retention_policy: RetentionQuotaPolicy,
    pub unchanged: bool,
    pub affected_repo_count: usize,
    pub affected_repos: Vec<String>,
}

/// Dry-run impact preview for `PUT /v1/repos/{org}/{repo}/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRepoPolicyUpdatePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub repo: String,
    pub org_version: u64,
    pub repo_version: u64,
    pub current_repo_override: RepoCapabilityOverride,
    pub proposed_repo_override: RepoCapabilityOverride,
    pub effective_policy: CapabilityPolicy,
    pub effective_require_approval: bool,
    pub unchanged: bool,
}

/// Dry-run impact preview for `PUT /v1/repos/{org}/{repo}/retention`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRepoRetentionUpdatePreview {
    pub ok: bool,
    pub dry_run: bool,
    pub plan_id: String,
    pub org: String,
    pub repo: String,
    pub org_version: u64,
    pub repo_version: u64,
    pub org_policy: RetentionQuotaPolicy,
    pub current_repo_override: RepoRetentionQuotaOverride,
    pub proposed_repo_override: RepoRetentionQuotaOverride,
    pub effective_policy: RetentionQuotaPolicy,
    pub unchanged: bool,
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), canonicalize_json(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Compute a deterministic SHA-256 hex digest of a serializable value's canonical JSON encoding.
pub fn sha256_canonical_json<T: Serialize>(value: &T) -> String {
    let encoded = serde_json::to_value(value)
        .map(|v| canonicalize_json(&v))
        .and_then(|v| serde_json::to_vec(&v))
        .unwrap_or_default();
    hex::encode(Sha256::digest(&encoded))
}

/// Compute a deterministic server-side cryptographic plan digest (`plan:<24-hex>`) bound to the
/// operation name and canonical JSON representation of live repository/policy state.
pub fn compute_server_plan_digest(operation: &str, canonical_state: &Value) -> String {
    let canonical = canonicalize_json(canonical_state);
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(SERVER_PLAN_DOMAIN.as_bytes());
    hasher.update(b"\0");
    hasher.update(operation.as_bytes());
    hasher.update(b"\0");
    hasher.update(&encoded);
    let full = hex::encode(hasher.finalize());
    format!("plan:{}", &full[..24])
}

/// Verify that a caller-supplied `planId` matches the live server-side plan digest, returning a
/// structured [`TenantError::StalePlan`] on mismatch.
pub fn verify_server_plan(
    operation: &str,
    supplied: &str,
    current: &str,
) -> Result<(), TenantError> {
    let trimmed = supplied.trim();
    if trimmed == current {
        return Ok(());
    }
    Err(TenantError::StalePlan(StalePlanError {
        operation: operation.to_owned(),
        supplied_plan_id: trimmed.to_owned(),
        current_plan_id: current.to_owned(),
        message: format!(
            "Stale {operation} plan '{trimmed}': server state changed and the current plan is '{current}'"
        ),
    }))
}

/// Redact bearer tokens, `ket_tok_*` tenant tokens, and high-confidence credential patterns
/// before returning server error diagnostics over HTTP.
pub fn redact_server_error_text(input: &str) -> String {
    let stage1 = ket_core::redact_secret_patterns(input);
    let stage2 = replace_secret_marker(&stage1, "Bearer ", false);
    let stage3 = replace_secret_marker(&stage2, "bearer ", false);
    replace_secret_marker(&stage3, "ket_tok_", true)
}

fn replace_secret_marker(input: &str, marker: &str, replace_marker: bool) -> String {
    if !input.contains(marker) {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find(marker) {
        let start = search_from + rel;
        let val_start = start + marker.len();
        let mut end = val_start;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b'"' | b'\'' | b',' | b')' | b']' | b'}')
        {
            end += 1;
        }
        if end > val_start && &input[val_start..end] != ket_core::REDACTED_SECRET_MARKER {
            let cut = if replace_marker { start } else { val_start };
            out.push_str(&input[cursor..cut]);
            out.push_str(ket_core::REDACTED_SECRET_MARKER);
            cursor = end;
            search_from = end;
        } else {
            search_from = val_start;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn server_plan_digest_is_deterministic_and_order_independent() {
        let a = compute_server_plan_digest("server-gc", &json!({ "b": 2, "a": 1 }));
        let b = compute_server_plan_digest("server-gc", &json!({ "a": 1, "b": 2 }));
        let c = compute_server_plan_digest("server-gc", &json!({ "a": 1, "b": 3 }));
        let d = compute_server_plan_digest("server-actor-revoke", &json!({ "a": 1, "b": 2 }));
        assert_eq!(a, b);
        assert!(a.starts_with("plan:"));
        assert_eq!(a.len(), "plan:".len() + 24);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn verify_server_plan_rejects_mismatch_with_structured_stale_plan_error() {
        let err = verify_server_plan("server gc", "plan:old", "plan:new").unwrap_err();
        match err {
            TenantError::StalePlan(sp) => {
                assert_eq!(sp.operation, "server gc");
                assert_eq!(sp.supplied_plan_id, "plan:old");
                assert_eq!(sp.current_plan_id, "plan:new");
                assert!(sp.message.contains("Stale server gc plan"));
            }
            other => panic!("expected StalePlan, got {other:?}"),
        }
    }

    #[test]
    fn redact_server_error_text_hides_ket_tokens_and_bearer_values() {
        let raw = "invalid Authorization: Bearer top-secret-admin-tok and ket_tok_0123456789abcdef0123456789abcdef";
        let redacted = redact_server_error_text(raw);
        assert!(!redacted.contains("top-secret-admin-tok"));
        assert!(!redacted.contains("ket_tok_0123456789abcdef"));
        assert!(redacted.contains(ket_core::REDACTED_SECRET_MARKER));
    }
}
