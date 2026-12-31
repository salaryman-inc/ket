//! Caller-bound and canonical store-bound request validation for multiplexed per-user IPC.

use super::auth::AuthenticatedSession;
use crate::{validate_operation_id, KetWorkspaceServer, WorkspaceError, WorkspaceResult};
use ket_core::FrontierId;
use ket_crypto::fast_sha256;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const WORKSPACE_ID_PREFIX: &str = "ket-ws-v1:";
const MAX_PRIVATE_KEY_SCAN_DEPTH: usize = 32;

const FORBIDDEN_SECRET_KEY_FIELDS: [&str; 8] = [
    "privatekeyb64",
    "private_key_b64",
    "privatekey",
    "private_key",
    "secretkey",
    "secret_key",
    "signerkey",
    "signer_key",
];

const FORBIDDEN_PEM_MARKERS: [&str; 5] = [
    "BEGIN PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
];

/// Validate canonical `ket-ws-v1:<hex>` workspace identifier syntax.
pub fn validate_workspace_id(workspace_id: &str) -> WorkspaceResult<()> {
    let Some(suffix) = workspace_id.strip_prefix(WORKSPACE_ID_PREFIX) else {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Invalid canonical workspaceId '{workspace_id}': expected '{WORKSPACE_ID_PREFIX}<hex>'"
        )));
    };
    if suffix.len() < 16 || suffix.len() > 128 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Invalid canonical workspaceId digest in '{workspace_id}'"
        )));
    }
    Ok(())
}

/// Validate a non-empty caller or actor identifier.
pub fn validate_caller_id(caller_id: &str) -> WorkspaceResult<()> {
    let trimmed = caller_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed != caller_id
        || trimmed.chars().any(char::is_control)
    {
        return Err(WorkspaceError::invalid_invocation(
            "callerId must be 1..=128 non-control characters without outer whitespace",
        ));
    }
    Ok(())
}

/// Canonical identity of a single local `.ket/` store multiplexed behind the per-user service.
///
/// Alias paths and symlinks to a workspace root canonicalize to the same [`CanonicalStoreIdentity`],
/// while symlinked `.ket` store directories are rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalStoreIdentity {
    /// Cryptographic genesis identity (`ket-ws-v1:<merkle-root>`).
    pub workspace_id: String,
    /// Canonicalized filesystem directory containing `.ket/`.
    pub canonical_store_root: PathBuf,
    /// Deterministic SHA-256 fingerprint over `(workspace_id, canonical_store_root)`.
    pub store_fingerprint: String,
}

impl CanonicalStoreIdentity {
    /// Resolve and validate the canonical store identity for `store_root` and `workspace_id`.
    pub fn resolve(store_root: &Path, workspace_id: &str) -> WorkspaceResult<Self> {
        validate_workspace_id(workspace_id)?;
        let canonical_store_root = fs::canonicalize(store_root).map_err(|e| {
            WorkspaceError::from_io_error(
                format!("Canonicalize store root {}", store_root.display()),
                &e,
            )
        })?;
        let ket_dir = canonical_store_root.join(".ket");
        let meta = fs::symlink_metadata(&ket_dir).map_err(|e| {
            WorkspaceError::from_io_error(format!("Inspect {}", ket_dir.display()), &e)
        })?;
        if meta.is_symlink() || !meta.is_dir() {
            return Err(WorkspaceError::integrity_error(format!(
                "Store metadata path {} must be a real directory, not a symlink",
                ket_dir.display()
            )));
        }
        let store_fingerprint = compute_store_fingerprint(workspace_id, &canonical_store_root);
        Ok(Self {
            workspace_id: workspace_id.to_owned(),
            canonical_store_root,
            store_fingerprint,
        })
    }

    /// Derive the canonical store identity directly from an opened [`KetWorkspaceServer`].
    pub fn from_workspace(ws: &KetWorkspaceServer) -> WorkspaceResult<Self> {
        let workspace_id = ws.workspace_id();
        Self::resolve(&ws.store_root, &workspace_id)
    }

    /// Verify that an incoming [`StoreRequestBinding`] canonically targets this store.
    pub fn verify_binding(&self, binding: &StoreRequestBinding) -> WorkspaceResult<()> {
        validate_workspace_id(&binding.workspace_id)?;
        if binding.workspace_id != self.workspace_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Store binding mismatch: request targets workspace '{}', routed store is '{}'",
                binding.workspace_id, self.workspace_id
            ))
            .with_details(json!({
                "kind": "workspace_binding_mismatch",
                "requestedWorkspaceId": binding.workspace_id,
                "actualWorkspaceId": self.workspace_id,
            })));
        }
        if let Some(ref raw_root) = binding.store_root {
            let resolved_root = fs::canonicalize(raw_root).map_err(|e| {
                WorkspaceError::permission_denied(format!(
                    "Unable to canonicalize requested storeRoot {}: {e}",
                    raw_root.display()
                ))
            })?;
            if resolved_root != self.canonical_store_root {
                return Err(WorkspaceError::permission_denied(format!(
                    "Store root mismatch: request targets {}, routed store is {}",
                    resolved_root.display(),
                    self.canonical_store_root.display()
                ))
                .with_details(json!({
                    "kind": "store_root_mismatch",
                    "requestedStoreRoot": resolved_root,
                    "actualStoreRoot": self.canonical_store_root,
                })));
            }
        }
        if let Some(ref fp) = binding.store_fingerprint {
            if fp != &self.store_fingerprint {
                return Err(WorkspaceError::permission_denied(
                    "Store fingerprint mismatch; refusing cross-store request",
                )
                .with_details(json!({
                    "kind": "store_fingerprint_mismatch",
                    "requestedFingerprint": fp,
                    "actualFingerprint": self.store_fingerprint,
                })));
            }
        }
        Ok(())
    }
}

fn compute_store_fingerprint(workspace_id: &str, canonical_store_root: &Path) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"ket-store-id-v1:");
    input.extend_from_slice(workspace_id.as_bytes());
    input.push(0);
    input.extend_from_slice(canonical_store_root.as_os_str().as_encoded_bytes());
    hex::encode(fast_sha256(&input))
}

/// Canonical store routing fields carried inside every multiplexed service request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreRequestBinding {
    /// Target cryptographic workspace ID (`ket-ws-v1:<hex>`).
    pub workspace_id: String,
    /// Optional caller-observed store root path (canonicalized on verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_root: Option<PathBuf>,
    /// Optional canonical store fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_fingerprint: Option<String>,
}

impl From<&CanonicalStoreIdentity> for StoreRequestBinding {
    fn from(store: &CanonicalStoreIdentity) -> Self {
        Self {
            workspace_id: store.workspace_id.clone(),
            store_root: Some(store.canonical_store_root.clone()),
            store_fingerprint: Some(store.store_fingerprint.clone()),
        }
    }
}

/// Caller identity metadata bound to an authenticated IPC session.
///
/// Both `client_id` and `caller_id` are pinned to the session established during mutual
/// handshake; authorization is never controlled by client-supplied flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerBinding {
    /// Actor or caller identity making the request (must match pinned session `caller_id`).
    pub caller_id: String,
    /// Session client identifier authenticated during the mutual handshake.
    pub client_id: String,
}

impl CallerBinding {
    /// Validate caller identity fields and ensure strict pinning against `session`.
    pub fn verify_against_session(&self, session: &AuthenticatedSession) -> WorkspaceResult<()> {
        validate_caller_id(&self.caller_id)?;
        validate_caller_id(&self.client_id)?;
        if self.client_id != session.client_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Caller clientId '{}' does not match authenticated session clientId '{}'",
                self.client_id, session.client_id
            ))
            .with_details(json!({
                "kind": "caller_session_mismatch",
                "claimedClientId": self.client_id,
                "authenticatedClientId": session.client_id,
            })));
        }
        if self.caller_id != session.caller_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Caller relabeling blocked: request callerId '{}' does not match session-pinned callerId '{}'",
                self.caller_id, session.caller_id
            ))
            .with_details(json!({
                "kind": "caller_relabeling_blocked",
                "claimedCallerId": self.caller_id,
                "sessionCallerId": session.caller_id,
            })));
        }
        Ok(())
    }
}

/// Generic multiplexed service request envelope binding protocol, fencing epoch,
/// durable request ID, canonical store identity, caller identity, and operation payload.
///
/// Mutation classification and authorization requirements are always derived server-side from
/// the resolved store, `operation`, and `payload` rather than client-declared flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundServiceRequest<T> {
    /// Negotiated IPC protocol version.
    pub protocol_version: u32,
    /// Active service fencing epoch.
    pub service_epoch: u64,
    /// Durable request / operation ID used for reconciliation and idempotence.
    pub request_id: String,
    /// Logical operation name classified server-side (unknown operations fail closed).
    pub operation: String,
    /// Canonical store target binding.
    pub store: StoreRequestBinding,
    /// Bound caller identity pinned to the authenticated session.
    pub caller: CallerBinding,
    /// Optional optimistic frontier precondition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_frontier: Option<FrontierId>,
    /// Operation-specific payload (must never contain private key material).
    pub payload: T,
}

/// Recursively inspect `value` and fail closed if any private key field or PEM marker appears.
pub fn reject_private_key_material(value: &Value) -> WorkspaceResult<()> {
    scan_json_for_private_keys(value, 0)
}

fn scan_json_for_private_keys(value: &Value, depth: usize) -> WorkspaceResult<()> {
    if depth > MAX_PRIVATE_KEY_SCAN_DEPTH {
        return Err(WorkspaceError::invalid_invocation(
            "IPC payload nesting depth exceeds safety bound",
        ));
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEY_FIELDS.contains(&lower.as_str()) && !v.is_null() {
                    return Err(WorkspaceError::invalid_invocation(format!(
                        "Forbidden private key field '{k}' in IPC payload; private keys must remain client-side"
                    ))
                    .with_next_step(
                        "Strip private key material (e.g. `ActorKeyPair::public_only()`) and keep signing on the client.",
                    )
                    .with_details(json!({
                        "kind": "private_key_exposure_blocked",
                        "field": k,
                    })));
                }
                scan_json_for_private_keys(v, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_json_for_private_keys(item, depth + 1)?;
            }
        }
        Value::String(s) => {
            for marker in FORBIDDEN_PEM_MARKERS {
                if s.contains(marker) {
                    return Err(WorkspaceError::invalid_invocation(
                        "Forbidden PEM private key block in IPC payload; private keys must remain client-side",
                    )
                    .with_details(json!({
                        "kind": "private_key_exposure_blocked",
                        "marker": marker,
                    })));
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

/// Validate all protocol, epoch, caller, canonical store, operation ID, and key-isolation
/// invariants on a [`BoundServiceRequest`].
pub fn validate_bound_request<T: Serialize>(
    request: &BoundServiceRequest<T>,
    session: &AuthenticatedSession,
    active_service_epoch: u64,
    target_store: &CanonicalStoreIdentity,
) -> WorkspaceResult<()> {
    if request.protocol_version != session.contract.protocol_version {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Request protocolVersion v{} does not match negotiated session v{}",
            request.protocol_version, session.contract.protocol_version
        ))
        .with_details(json!({
            "kind": "protocol_version_mismatch",
            "requestVersion": request.protocol_version,
            "negotiatedVersion": session.contract.protocol_version,
        })));
    }
    if request.service_epoch != active_service_epoch || request.service_epoch != session.service_epoch
    {
        return Err(WorkspaceError::stale_state(format!(
            "Request fencing epoch {} does not match active service epoch {active_service_epoch}",
            request.service_epoch
        ))
        .with_next_step("Reconnect to the active service and reconcile any uncertain mutation via its durable requestId.")
        .with_details(json!({
            "kind": "stale_fencing_epoch",
            "requestEpoch": request.service_epoch,
            "activeEpoch": active_service_epoch,
            "sessionEpoch": session.service_epoch,
        })));
    }
    validate_operation_id(&request.request_id)
        .map_err(WorkspaceError::invalid_invocation)?;
    let op = request.operation.trim();
    if op.is_empty()
        || op.len() > 128
        || op != request.operation
        || op.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '&'))
    {
        return Err(WorkspaceError::invalid_invocation(
            "Request operation must be 1..=128 printable characters without whitespace or URI delimiters",
        ));
    }
    request.caller.verify_against_session(session)?;
    target_store.verify_binding(&request.store)?;

    let payload_value = serde_json::to_value(&request.payload).map_err(|e| {
        WorkspaceError::invalid_invocation(format!("Serialize request payload for inspection: {e}"))
    })?;
    reject_private_key_material(&payload_value)?;
    Ok(())
}
