//! Independent per-agent credential, proof-of-possession, capability, and revocation checks
//! backed directly by existing Ket workspace authority.
//!
//! OS user account access to the per-user loopback service NEVER grants an agent authority over
//! any workspace. Every agent request is authenticated with its own short-lived ML-DSA-87
//! certificate, per-request proof-of-possession signature bound to the canonical workspace and
//! request payload, and live revocation/scope verification against the target workspace.

use super::auth::{random_hex, NonceReplayWindow};
use super::routing::{validate_caller_id, validate_workspace_id, CanonicalStoreIdentity};
use crate::server::LifecycleClock;
use crate::workspace::{policy_fingerprint, EffectivePolicy};
use crate::{KetWorkspaceServer, WorkspaceError, WorkspaceResult};
use ket_crypto::{
    allows_pattern, cert_digest_sha256, sign_cert_pop_request, verify_cert_pop_request,
    ActorKeyPair, CertDecision, ShortLivedCert,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Client-presented per-agent certificate and proof-of-possession material.
///
/// Private signing keys remain strictly on the client; only the public [`ShortLivedCert`]
/// and the ML-DSA-87 proof-of-possession signature cross the IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCredentialPresentation {
    /// Claimed agent actor ID (must match `cert.actor_id` and request `caller_id`).
    pub actor_id: String,
    /// Short-lived ML-DSA-87 certificate issued by a trusted authority in the target workspace.
    pub cert: ShortLivedCert,
    /// Unix timestamp in seconds covered by the proof-of-possession signature.
    pub pop_timestamp: u64,
    /// Fresh single-use nonce covered by the proof-of-possession signature.
    pub pop_nonce: String,
    /// Base64-encoded ML-DSA-87 proof-of-possession signature over the bound request.
    pub pop_signature_b64: String,
}

impl AgentCredentialPresentation {
    /// Construct a canonical proof-of-possession path binding `(workspace_id, operation, request_id)`
    /// so an agent proof generated for one workspace or operation can never be replayed on another.
    pub fn canonical_pop_path(workspace_id: &str, operation: &str, request_id: &str) -> String {
        format!("/v1/stores/{workspace_id}/ops/{operation}?requestId={request_id}")
    }

    /// Sign a client-side proof-of-possession presentation using `subject_key`.
    ///
    /// The private key is used strictly in-process on the caller and never placed into the returned struct.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_request(
        subject_key: &ActorKeyPair,
        cert: ShortLivedCert,
        method: &str,
        workspace_id: &str,
        operation: &str,
        request_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Self> {
        validate_caller_id(&cert.actor_id)?;
        validate_workspace_id(workspace_id)?;
        if subject_key.actor_id != cert.actor_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent signing key actor '{}' does not match certificate actor '{}'",
                subject_key.actor_id, cert.actor_id
            )));
        }
        let pop_timestamp = clock.now_unix_secs();
        let pop_nonce = random_hex(16)?;
        let path_and_query = Self::canonical_pop_path(workspace_id, operation, request_id);
        let pop_signature_b64 = sign_cert_pop_request(
            subject_key,
            &cert,
            method,
            &path_and_query,
            body,
            pop_timestamp,
            &pop_nonce,
        )
        .map_err(WorkspaceError::permission_denied)?;

        Ok(Self {
            actor_id: cert.actor_id.clone(),
            cert,
            pop_timestamp,
            pop_nonce,
            pop_signature_b64,
        })
    }
}

/// Specific scoped workspace operation requested by an independently authenticated agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentOperation {
    /// Read a graph node or module.
    ReadModule {
        /// Target module path or pattern.
        module: String,
    },
    /// Mutate a node inside a module.
    MutateNode {
        /// Target node identifier.
        #[serde(rename = "nodeId")]
        node_id: String,
        /// Target module path.
        module: String,
    },
    /// Land edits from a local lens.
    LandLens,
    /// Synchronize with a remote server.
    SyncRemote,
    /// Approve a landing or proposal on a target track.
    ApproveTrack {
        /// Target track name.
        track: String,
    },
    /// Subscribe to workspace event updates optionally filtered to a module.
    SubscribeEvents {
        /// Optional module scope required for the subscription.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<String>,
    },
    /// Query or reconcile an existing durable mutation receipt owned by this agent.
    ReconcileReceipt {
        /// Actor ID that created the receipt (must equal the authenticated agent).
        #[serde(rename = "receiptActorId")]
        receipt_actor_id: String,
    },
    /// Manage workspace access control policies.
    ManagePolicy,
}

/// Authorization request binding the claimed caller, canonical target workspace, and operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAccessRequest {
    /// Caller identity declared in the IPC envelope.
    pub claimed_actor_id: String,
    /// Canonical target workspace ID.
    pub workspace_id: String,
    /// Optional human/logical repository name checked against `CertScope::allowed_repos`.
    pub repo_name: Option<String>,
    /// Operation name used in the canonical `PoP` path binding.
    pub operation_name: String,
    /// Durable request ID used in the canonical `PoP` path binding.
    pub request_id: String,
    /// Scoped capability check to enforce against the resolved Ket authority.
    pub operation: AgentOperation,
}

/// Verified, live-checked agent authority returned after full Ket certificate and scope validation.
#[derive(Debug, Clone)]
pub struct VerifiedAgentAuthority {
    /// Verified agent actor ID.
    pub actor_id: String,
    /// Verified short-lived certificate ID.
    pub cert_id: String,
    /// SHA-256 digest of the verified certificate.
    pub cert_digest_sha256: String,
    /// Canonical workspace ID against which authority was verified.
    pub workspace_id: String,
    /// Certificate expiration timestamp (Unix seconds).
    pub not_after: u64,
    /// Deterministic fingerprint of the agent's effective policy for cursor scope binding.
    pub effective_policy_fingerprint: String,
    /// Effective capability policy resolved by [`KetWorkspaceServer`].
    pub effective_policy: EffectivePolicy,
}

/// Live verifier enforcing independent per-agent authentication, workspace binding,
/// anti-confusion checks, proof-of-possession, revocation, and scoped capabilities.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgentAuthorizer;

impl AgentAuthorizer {
    /// Verify `presentation` and authorize `access` live against `workspace` and `store`.
    ///
    /// Always checks live revocation, CRLs, expiration against `clock`, active-cert pinning,
    /// ML-DSA-87 proof-of-possession, anti-replay nonces, workspace scope, and operation capabilities.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_request(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        presentation: &AgentCredentialPresentation,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        nonce_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedAgentAuthority> {
        validate_caller_id(&presentation.actor_id)?;
        validate_caller_id(&access.claimed_actor_id)?;
        validate_workspace_id(&access.workspace_id)?;

        if presentation.actor_id != presentation.cert.actor_id
            || presentation.actor_id != access.claimed_actor_id
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent identity confusion detected: envelope actor '{}', presentation actor '{}', cert actor '{}'",
                access.claimed_actor_id, presentation.actor_id, presentation.cert.actor_id
            ))
            .with_details(json!({
                "kind": "identity_confusion",
                "envelopeActorId": access.claimed_actor_id,
                "presentationActorId": presentation.actor_id,
                "certActorId": presentation.cert.actor_id,
            })));
        }

        let live_workspace_id = workspace.workspace_id();
        if access.workspace_id != store.workspace_id || store.workspace_id != live_workspace_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Unauthorized workspace access: request targets '{}', store is '{}', workspace is '{live_workspace_id}'",
                access.workspace_id, store.workspace_id
            ))
            .with_details(json!({
                "kind": "unauthorized_workspace_access",
                "requestedWorkspaceId": access.workspace_id,
                "storeWorkspaceId": store.workspace_id,
                "liveWorkspaceId": live_workspace_id,
            })));
        }

        let now = clock.now_unix_secs();
        if now < presentation.cert.not_before {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent certificate '{}' is not yet valid (now={now}, notBefore={})",
                presentation.cert.cert_id, presentation.cert.not_before
            ))
            .with_details(json!({
                "kind": "cert_not_yet_valid",
                "certId": presentation.cert.cert_id,
                "now": now,
                "notBefore": presentation.cert.not_before,
            })));
        }
        if now >= presentation.cert.not_after {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent certificate '{}' has expired (now={now}, notAfter={})",
                presentation.cert.cert_id, presentation.cert.not_after
            ))
            .with_next_step("Issue a fresh short-lived agent certificate and reconnect.")
            .with_details(json!({
                "kind": "cert_expired",
                "certId": presentation.cert.cert_id,
                "now": now,
                "notAfter": presentation.cert.not_after,
            })));
        }

        if workspace
            .access
            .revoked_actors
            .contains_key(&presentation.actor_id)
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent actor '{}' is revoked in workspace '{live_workspace_id}'",
                presentation.actor_id
            ))
            .with_details(json!({
                "kind": "actor_revoked",
                "actorId": presentation.actor_id,
                "workspaceId": live_workspace_id,
            })));
        }
        if workspace
            .revoked_cert_ids
            .iter()
            .any(|id| id == &presentation.cert.cert_id)
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent certificate '{}' is revoked in workspace '{live_workspace_id}'",
                presentation.cert.cert_id
            ))
            .with_details(json!({
                "kind": "cert_revoked",
                "certId": presentation.cert.cert_id,
                "workspaceId": live_workspace_id,
            })));
        }

        let args = json!({ "cert": presentation.cert });
        let (_subject_key, effective_policy, _cache_hit) = workspace
            .resolve_actor_authority_from_args(&presentation.actor_id, &args)
            .map_err(|(reason, cert_decision)| {
                map_authority_denial(&presentation.actor_id, &live_workspace_id, &reason, cert_decision.as_ref())
            })?;

        if let Some(scope) = presentation.cert.scope.as_ref() {
            if !scope.allowed_repos.is_empty() {
                let workspace_allowed = allows_pattern(&scope.allowed_repos, &live_workspace_id);
                let repo_allowed = access
                    .repo_name
                    .as_deref()
                    .is_some_and(|repo| allows_pattern(&scope.allowed_repos, repo));
                if !workspace_allowed && !repo_allowed {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Agent certificate '{}' is not authorized for workspace '{live_workspace_id}'",
                        presentation.cert.cert_id
                    ))
                    .with_details(json!({
                        "kind": "unauthorized_workspace_access",
                        "certId": presentation.cert.cert_id,
                        "workspaceId": live_workspace_id,
                        "allowedRepos": scope.allowed_repos,
                    })));
                }
            }
        }

        let pop_path = AgentCredentialPresentation::canonical_pop_path(
            &live_workspace_id,
            &access.operation_name,
            &access.request_id,
        );
        if !verify_cert_pop_request(
            &presentation.cert,
            method,
            &pop_path,
            body,
            presentation.pop_timestamp,
            &presentation.pop_nonce,
            &presentation.pop_signature_b64,
        ) {
            return Err(WorkspaceError::permission_denied(format!(
                "Invalid ML-DSA-87 proof-of-possession signature for agent '{}' (cert '{}')",
                presentation.actor_id, presentation.cert.cert_id
            ))
            .with_details(json!({
                "kind": "invalid_agent_pop",
                "actorId": presentation.actor_id,
                "certId": presentation.cert.cert_id,
            })));
        }

        let replay_scope = format!("agent-pop:{live_workspace_id}:{}", presentation.cert.cert_id);
        nonce_window.check_and_record(
            &replay_scope,
            &presentation.pop_nonce,
            presentation.pop_timestamp,
            clock,
        )?;

        enforce_operation_capability(
            &presentation.actor_id,
            &effective_policy,
            &access.operation,
        )?;

        let cert_digest_sha256 = cert_digest_sha256(&presentation.cert);
        let effective_policy_fingerprint = policy_fingerprint(Some(&effective_policy.policy));
        Ok(VerifiedAgentAuthority {
            actor_id: presentation.actor_id.clone(),
            cert_id: presentation.cert.cert_id.clone(),
            cert_digest_sha256,
            workspace_id: live_workspace_id,
            not_after: presentation.cert.not_after,
            effective_policy_fingerprint,
            effective_policy,
        })
    }
}

fn map_authority_denial(
    actor_id: &str,
    workspace_id: &str,
    reason: &str,
    cert_decision: Option<&CertDecision>,
) -> WorkspaceError {
    if let Some(decision) = cert_decision {
        if let Some(err) = WorkspaceError::from_cert_decision(
            decision,
            format!(
                "Agent '{actor_id}' credential denied in workspace '{workspace_id}': {reason} ({})",
                decision.as_oracle_str()
            ),
        ) {
            return err;
        }
    }
    WorkspaceError::permission_denied(format!(
        "Agent '{actor_id}' authority denied in workspace '{workspace_id}': {reason}"
    ))
    .with_details(json!({
        "kind": "authority_denied",
        "actorId": actor_id,
        "workspaceId": workspace_id,
        "reason": reason,
    }))
}

fn enforce_operation_capability(
    actor_id: &str,
    effective: &EffectivePolicy,
    operation: &AgentOperation,
) -> WorkspaceResult<()> {
    let policy = &effective.policy;
    let cert_scope = effective.cert.as_ref().and_then(|c| c.scope.as_ref());

    match operation {
        AgentOperation::ReadModule { module } => {
            if !allows_pattern(&policy.allowed_read_modules, module)
                || cert_scope.is_some_and(|s| !allows_pattern(&s.allowed_read_modules, module))
            {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks read access to module '{module}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "read_module",
                    "module": module,
                })));
            }
        }
        AgentOperation::MutateNode { node_id, module } => {
            if !allows_pattern(&policy.allowed_nodes, node_id)
                || cert_scope.is_some_and(|s| !allows_pattern(&s.allowed_modules, module))
            {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks write capability for node '{node_id}' in module '{module}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "mutate_node",
                    "nodeId": node_id,
                    "module": module,
                })));
            }
        }
        AgentOperation::LandLens => {
            if !policy.can_land_lens {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks canLandLens capability"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "land_lens",
                })));
            }
        }
        AgentOperation::SyncRemote => {
            if !policy.can_sync_remote {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks canSyncRemote capability"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "sync_remote",
                })));
            }
        }
        AgentOperation::ApproveTrack { track } => {
            if !allows_pattern(&policy.can_approve_tracks, track) {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks approval capability for track '{track}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "approve_track",
                    "track": track,
                })));
            }
        }
        AgentOperation::SubscribeEvents { module } => {
            if let Some(target_module) = module {
                if !allows_pattern(&policy.allowed_read_modules, target_module)
                    || cert_scope
                        .is_some_and(|s| !allows_pattern(&s.allowed_read_modules, target_module))
                {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Agent '{actor_id}' lacks subscription read access for module '{target_module}'"
                    ))
                    .with_details(json!({
                        "kind": "capability_denied",
                        "operation": "subscribe_events",
                        "module": target_module,
                    })));
                }
            }
        }
        AgentOperation::ReconcileReceipt { receipt_actor_id } => {
            if receipt_actor_id != actor_id {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' cannot reconcile receipt owned by '{receipt_actor_id}'"
                ))
                .with_details(json!({
                    "kind": "identity_confusion",
                    "actorId": actor_id,
                    "receiptActorId": receipt_actor_id,
                })));
            }
        }
        AgentOperation::ManagePolicy => {
            if !policy.can_manage_policy {
                return Err(WorkspaceError::permission_denied(format!(
                    "Agent '{actor_id}' lacks canManagePolicy capability"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "manage_policy",
                })));
            }
        }
    }
    Ok(())
}
