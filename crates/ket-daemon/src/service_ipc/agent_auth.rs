//! Independent caller and agent credential, proof-of-possession, capability, and revocation
//! verification backed directly by existing Ket workspace authority.
//!
//! OS user account access to the per-user loopback service NEVER grants authority over any
//! workspace. Every workspace request—including dispatch, receipt reconciliation, and
//! subscription resume—must present a cryptographic [`CallerCredential`]:
//! - Agents authenticate via [`CallerCredential::Agent`] (`ShortLivedCert` + ML-DSA-87 `PoP`),
//! - Enrolled human principals authenticate separately via [`CallerCredential::Human`]
//!   (registered human ML-DSA-87 actor key `PoP`, rejected if revoked or cert-pinned).
//!
//! All operation requirements and mutation classifications are derived server-side via
//! [`ServerOperationPolicy`] rather than trusted from client flags.

use super::auth::{random_hex, NonceReplayWindow};
use super::cursor::SubscriptionFilter;
use super::routing::{
    validate_caller_id, validate_workspace_id, BoundServiceRequest, CanonicalStoreIdentity,
};
use crate::server::LifecycleClock;
use crate::workspace::{policy_fingerprint, EffectivePolicy};
use crate::{KetWorkspaceServer, WorkspaceError, WorkspaceResult};
use ket_core::FrontierId;
use ket_crypto::{
    allows_pattern, canonical_domain_payload, cert_digest_sha256, fast_sha384,
    sign_cert_pop_request, verify_cert_pop_request, ActorKeyPair, CapabilityPolicy, CertDecision,
    ShortLivedCert,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const HUMAN_POP_DOMAIN: &[u8] = b"ket-ipc-human-pop-v1:";
const RECONCILE_PROOF_BODY_DOMAIN: &[u8] = b"ket-ipc-reconcile-proof-v1:";
const RESUME_PROOF_BODY_DOMAIN: &[u8] = b"ket-ipc-resume-proof-v1:";

/// Fixed service IPC endpoint route bound cryptographically into every caller `PoP` signature.
///
/// Prevents a valid proof minted for one route (for example `dispatch`) from being replayed on
/// `reconcile_receipt` or `resume_subscription`, and vice versa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerProofRoute {
    /// `POST /v1/request` multiplexed store operation dispatch.
    Dispatch {
        /// Logical operation name classified server-side.
        operation: String,
        /// Optional optimistic frontier precondition bound into the dispatch proof path.
        expected_frontier: Option<FrontierId>,
    },
    /// `POST /v1/receipts/reconcile` uncertain mutation receipt reconciliation.
    ReconcileReceipt,
    /// `POST /v1/subscriptions/resume` bound subscription cursor resumption.
    ResumeSubscription,
}

impl CallerProofRoute {
    /// Build the unique canonical `PoP` path binding `(workspace_id, store_fingerprint, route, request_id)`.
    pub fn canonical_pop_path(
        &self,
        workspace_id: &str,
        store_fingerprint: &str,
        request_id: &str,
    ) -> String {
        match self {
            Self::Dispatch {
                operation,
                expected_frontier,
            } => {
                let mut path = format!(
                    "/v1/stores/{workspace_id}/{store_fingerprint}/ops/{operation}?requestId={request_id}"
                );
                if let Some(frontier) = expected_frontier {
                    path.push_str("&expectedFrontierHex=");
                    path.push_str(&hex::encode(frontier.as_bytes()));
                }
                path
            }
            Self::ReconcileReceipt => format!(
                "/v1/stores/{workspace_id}/{store_fingerprint}/receipts/reconcile?requestId={request_id}"
            ),
            Self::ResumeSubscription => format!(
                "/v1/stores/{workspace_id}/{store_fingerprint}/subscriptions/resume?requestId={request_id}"
            ),
        }
    }
}

/// Compute the domain-separated canonical proof body covering every semantic parameter of a
/// `POST /v1/receipts/reconcile` request.
pub fn canonical_reconcile_proof_body(
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    payload_digest_sha512: &str,
    expected_patch_digest_sha512: Option<&str>,
) -> WorkspaceResult<Vec<u8>> {
    let body = json!({
        "route": "reconcile_receipt",
        "workspaceId": store.workspace_id,
        "storeFingerprint": store.store_fingerprint,
        "requestId": request.request_id,
        "operation": request.operation,
        "callerId": request.caller.caller_id,
        "expectedFrontier": request.expected_frontier,
        "payloadDigestSha512": payload_digest_sha512,
        "expectedPatchDigestSha512": expected_patch_digest_sha512,
        "payload": request.payload,
    });
    canonical_domain_payload(RECONCILE_PROOF_BODY_DOMAIN, &body)
        .map_err(WorkspaceError::integrity_error)
}

/// Compute the domain-separated canonical proof body covering every semantic parameter of a
/// `POST /v1/subscriptions/resume` request.
pub fn canonical_resume_proof_body(
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
) -> WorkspaceResult<Vec<u8>> {
    canonical_resume_proof_body_with_options(
        store,
        request,
        cursor_token,
        module_filter,
        None,
        None,
        None,
    )
}

/// Compute the domain-separated canonical proof body covering every semantic parameter of a
/// `POST /v1/subscriptions/resume` request including scoped filters and backpressure bounds.
///
/// Produces byte-identical output to [`canonical_resume_proof_body`] when `filter`, `max_events`,
/// and `max_bytes` are all `None`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_resume_proof_body_with_options(
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
) -> WorkspaceResult<Vec<u8>> {
    canonical_resume_proof_body_with_wait(
        store,
        request,
        cursor_token,
        module_filter,
        filter,
        max_events,
        max_bytes,
        None,
    )
}

/// Compute the canonical proof body for `POST /v1/subscriptions/resume` with blocking wait options.
///
/// Covers every semantic parameter including scoped filters, backpressure bounds, and optional
/// bounded blocking wait timeout (`waitTimeoutMs`). Produces byte-identical output to
/// [`canonical_resume_proof_body_with_options`] when `wait_timeout_ms` is `None`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_resume_proof_body_with_wait(
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    wait_timeout_ms: Option<u64>,
) -> WorkspaceResult<Vec<u8>> {
    let mut body = json!({
        "route": "resume_subscription",
        "workspaceId": store.workspace_id,
        "storeFingerprint": store.store_fingerprint,
        "requestId": request.request_id,
        "operation": request.operation,
        "callerId": request.caller.caller_id,
        "expectedFrontier": request.expected_frontier,
        "cursorToken": cursor_token,
        "moduleFilter": module_filter,
        "payload": request.payload,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(f) = filter {
            obj.insert("filter".to_owned(), serde_json::to_value(f).unwrap_or(Value::Null));
        }
        if let Some(limit) = max_events {
            obj.insert("maxEvents".to_owned(), json!(limit));
        }
        if let Some(bytes) = max_bytes {
            obj.insert("maxBytes".to_owned(), json!(bytes));
        }
        if let Some(wait_ms) = wait_timeout_ms {
            obj.insert("waitTimeoutMs".to_owned(), json!(wait_ms));
        }
    }
    canonical_domain_payload(RESUME_PROOF_BODY_DOMAIN, &body)
        .map_err(WorkspaceError::integrity_error)
}

/// Server-derived classification and authorization requirements for a single IPC operation.
///
/// Computed strictly on the service from the resolved store, operation name, and actual payload
/// (never supplied by the client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOperationPolicy {
    /// Whether this operation mutates workspace or service state and must be fenced on drain.
    pub mutates_state: bool,
    /// Required Ket capability checked against the verified caller authority.
    pub required_operation: AgentOperation,
    /// Optional server-known logical repository name matched against `CertScope::allowed_repos`.
    pub canonical_repo_name: Option<String>,
}

/// Cryptographic caller credential proving actor authority independently from OS account access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallerCredential {
    /// Independent scoped agent presenting its short-lived ML-DSA-87 certificate and `PoP`.
    Agent(Box<AgentCredentialPresentation>),
    /// Enrolled human principal presenting an ML-DSA-87 `PoP` signed by its registered key.
    Human(HumanProofOfPossession),
}

impl CallerCredential {
    /// Return the actor identifier claimed by this credential.
    pub fn actor_id(&self) -> &str {
        match self {
            Self::Agent(pres) => &pres.actor_id,
            Self::Human(proof) => &proof.actor_id,
        }
    }
}

/// Per-request ML-DSA-87 proof-of-possession presented by an enrolled human principal.
///
/// Private signing keys stay strictly on the client; only the public actor ID and signature
/// cross the IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanProofOfPossession {
    /// Registered human actor identifier.
    pub actor_id: String,
    /// Unix timestamp in seconds covered by the signature.
    pub pop_timestamp: u64,
    /// Fresh single-use nonce covered by the signature.
    pub pop_nonce: String,
    /// Base64-encoded ML-DSA-87 signature over the canonical request binding.
    pub pop_signature_b64: String,
}

impl HumanProofOfPossession {
    /// Construct a domain-separated canonical signing payload binding the human proof to the
    /// exact store, fixed IPC route, request ID, and body digest.
    #[allow(clippy::too_many_arguments)]
    pub fn canonical_payload_for_route(
        method: &str,
        workspace_id: &str,
        store_fingerprint: &str,
        route: &CallerProofRoute,
        request_id: &str,
        body: &[u8],
        actor_id: &str,
        timestamp: u64,
        nonce: &str,
    ) -> WorkspaceResult<Vec<u8>> {
        let body_sha384 = hex::encode(fast_sha384(body));
        let path = route.canonical_pop_path(workspace_id, store_fingerprint, request_id);
        let obj = json!({
            "method": method.to_ascii_uppercase(),
            "path": path,
            "bodySha384": body_sha384,
            "actorId": actor_id,
            "timestamp": timestamp,
            "nonce": nonce,
        });
        canonical_domain_payload(HUMAN_POP_DOMAIN, &obj).map_err(WorkspaceError::integrity_error)
    }

    /// Construct a domain-separated canonical signing payload for a dispatch operation without an
    /// `expected_frontier` precondition.
    #[allow(clippy::too_many_arguments)]
    pub fn canonical_payload(
        method: &str,
        workspace_id: &str,
        store_fingerprint: &str,
        operation: &str,
        request_id: &str,
        body: &[u8],
        actor_id: &str,
        timestamp: u64,
        nonce: &str,
    ) -> WorkspaceResult<Vec<u8>> {
        let route = CallerProofRoute::Dispatch {
            operation: operation.to_owned(),
            expected_frontier: None,
        };
        Self::canonical_payload_for_route(
            method,
            workspace_id,
            store_fingerprint,
            &route,
            request_id,
            body,
            actor_id,
            timestamp,
            nonce,
        )
    }

    /// Sign a client-side human proof-of-possession bound to `route` using `human_key`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_route(
        human_key: &ActorKeyPair,
        method: &str,
        store: &CanonicalStoreIdentity,
        route: &CallerProofRoute,
        request_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Self> {
        validate_caller_id(&human_key.actor_id)?;
        validate_workspace_id(&store.workspace_id)?;
        let pop_timestamp = clock.now_unix_secs();
        let pop_nonce = random_hex(16)?;
        let payload = Self::canonical_payload_for_route(
            method,
            &store.workspace_id,
            &store.store_fingerprint,
            route,
            request_id,
            body,
            &human_key.actor_id,
            pop_timestamp,
            &pop_nonce,
        )?;
        let pop_signature_b64 = human_key
            .sign_bytes(&payload)
            .map_err(WorkspaceError::permission_denied)?;
        Ok(Self {
            actor_id: human_key.actor_id.clone(),
            pop_timestamp,
            pop_nonce,
            pop_signature_b64,
        })
    }

    /// Sign a client-side human proof-of-possession for a dispatch operation using `human_key`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_request(
        human_key: &ActorKeyPair,
        method: &str,
        store: &CanonicalStoreIdentity,
        operation: &str,
        request_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Self> {
        let route = CallerProofRoute::Dispatch {
            operation: operation.to_owned(),
            expected_frontier: None,
        };
        Self::sign_for_route(human_key, method, store, &route, request_id, body, clock)
    }
}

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
    /// Construct a canonical dispatch proof-of-possession path binding
    /// `(workspace_id, store_fingerprint, operation, request_id)` so a proof generated for one
    /// canonical store clone or operation can never be replayed on another.
    pub fn canonical_pop_path(
        workspace_id: &str,
        store_fingerprint: &str,
        operation: &str,
        request_id: &str,
    ) -> String {
        CallerProofRoute::Dispatch {
            operation: operation.to_owned(),
            expected_frontier: None,
        }
        .canonical_pop_path(workspace_id, store_fingerprint, request_id)
    }

    /// Sign a client-side proof-of-possession presentation bound to `route` using `subject_key`.
    ///
    /// The private key is used strictly in-process on the caller and never placed into the returned struct.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_route(
        subject_key: &ActorKeyPair,
        cert: ShortLivedCert,
        method: &str,
        store: &CanonicalStoreIdentity,
        route: &CallerProofRoute,
        request_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Self> {
        validate_caller_id(&cert.actor_id)?;
        validate_workspace_id(&store.workspace_id)?;
        if subject_key.actor_id != cert.actor_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent signing key actor '{}' does not match certificate actor '{}'",
                subject_key.actor_id, cert.actor_id
            )));
        }
        let pop_timestamp = clock.now_unix_secs();
        let pop_nonce = random_hex(16)?;
        let path_and_query =
            route.canonical_pop_path(&store.workspace_id, &store.store_fingerprint, request_id);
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

    /// Sign a client-side proof-of-possession presentation for a dispatch operation using `subject_key`.
    ///
    /// The private key is used strictly in-process on the caller and never placed into the returned struct.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_request(
        subject_key: &ActorKeyPair,
        cert: ShortLivedCert,
        method: &str,
        store: &CanonicalStoreIdentity,
        operation: &str,
        request_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Self> {
        let route = CallerProofRoute::Dispatch {
            operation: operation.to_owned(),
            expected_frontier: None,
        };
        Self::sign_for_route(
            subject_key,
            cert,
            method,
            store,
            &route,
            request_id,
            body,
            clock,
        )
    }
}

/// Sign a canonical human [`CallerCredential`] for `POST /v1/request` binding `operation`,
/// `expected_frontier`, `request_id`, store identity, and `payload`.
pub fn sign_dispatch_human_credential(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = serde_json::to_vec(&request.payload)
        .map_err(|e| WorkspaceError::invalid_invocation(format!("Encode dispatch payload: {e}")))?;
    let route = CallerProofRoute::Dispatch {
        operation: request.operation.clone(),
        expected_frontier: request.expected_frontier.clone(),
    };
    HumanProofOfPossession::sign_for_route(
        human_key,
        "POST",
        store,
        &route,
        &request.request_id,
        &body,
        clock,
    )
    .map(CallerCredential::Human)
}

/// Sign a canonical agent [`CallerCredential`] for `POST /v1/request` binding `operation`,
/// `expected_frontier`, `request_id`, store identity, and `payload`.
pub fn sign_dispatch_agent_credential(
    subject_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = serde_json::to_vec(&request.payload)
        .map_err(|e| WorkspaceError::invalid_invocation(format!("Encode dispatch payload: {e}")))?;
    let route = CallerProofRoute::Dispatch {
        operation: request.operation.clone(),
        expected_frontier: request.expected_frontier.clone(),
    };
    AgentCredentialPresentation::sign_for_route(
        subject_key,
        cert,
        "POST",
        store,
        &route,
        &request.request_id,
        &body,
        clock,
    )
    .map(|pres| CallerCredential::Agent(Box::new(pres)))
}

/// Sign a canonical human [`CallerCredential`] for `POST /v1/receipts/reconcile` binding the
/// reconcile route and every semantic parameter including digests and `operation`.
pub fn sign_reconcile_human_credential(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    payload_digest_sha512: &str,
    expected_patch_digest_sha512: Option<&str>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = canonical_reconcile_proof_body(
        store,
        request,
        payload_digest_sha512,
        expected_patch_digest_sha512,
    )?;
    HumanProofOfPossession::sign_for_route(
        human_key,
        "POST",
        store,
        &CallerProofRoute::ReconcileReceipt,
        &request.request_id,
        &body,
        clock,
    )
    .map(CallerCredential::Human)
}

/// Sign a canonical agent [`CallerCredential`] for `POST /v1/receipts/reconcile` binding the
/// reconcile route and every semantic parameter including digests and `operation`.
pub fn sign_reconcile_agent_credential(
    subject_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    payload_digest_sha512: &str,
    expected_patch_digest_sha512: Option<&str>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = canonical_reconcile_proof_body(
        store,
        request,
        payload_digest_sha512,
        expected_patch_digest_sha512,
    )?;
    AgentCredentialPresentation::sign_for_route(
        subject_key,
        cert,
        "POST",
        store,
        &CallerProofRoute::ReconcileReceipt,
        &request.request_id,
        &body,
        clock,
    )
    .map(|pres| CallerCredential::Agent(Box::new(pres)))
}

/// Sign a canonical human [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route and every semantic parameter including `cursor_token` and `module_filter`.
pub fn sign_resume_human_credential(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    sign_resume_human_credential_with_options(
        human_key,
        store,
        request,
        cursor_token,
        module_filter,
        None,
        None,
        None,
        clock,
    )
}

/// Sign a canonical human [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route, cursor, scoped filter, and backpressure limits.
#[allow(clippy::too_many_arguments)]
pub fn sign_resume_human_credential_with_options(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    sign_resume_human_credential_with_wait(
        human_key,
        store,
        request,
        cursor_token,
        module_filter,
        filter,
        max_events,
        max_bytes,
        None,
        clock,
    )
}

/// Sign a canonical human [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route, cursor, scoped filter, backpressure limits, and bounded blocking wait timeout.
#[allow(clippy::too_many_arguments)]
pub fn sign_resume_human_credential_with_wait(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    wait_timeout_ms: Option<u64>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = canonical_resume_proof_body_with_wait(
        store,
        request,
        cursor_token,
        module_filter,
        filter,
        max_events,
        max_bytes,
        wait_timeout_ms,
    )?;
    HumanProofOfPossession::sign_for_route(
        human_key,
        "POST",
        store,
        &CallerProofRoute::ResumeSubscription,
        &request.request_id,
        &body,
        clock,
    )
    .map(CallerCredential::Human)
}

/// Sign a canonical agent [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route and every semantic parameter including `cursor_token` and `module_filter`.
pub fn sign_resume_agent_credential(
    subject_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    sign_resume_agent_credential_with_options(
        subject_key,
        cert,
        store,
        request,
        cursor_token,
        module_filter,
        None,
        None,
        None,
        clock,
    )
}

/// Sign a canonical agent [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route, cursor, scoped filter, and backpressure limits.
#[allow(clippy::too_many_arguments)]
pub fn sign_resume_agent_credential_with_options(
    subject_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    sign_resume_agent_credential_with_wait(
        subject_key,
        cert,
        store,
        request,
        cursor_token,
        module_filter,
        filter,
        max_events,
        max_bytes,
        None,
        clock,
    )
}

/// Sign a canonical agent [`CallerCredential`] for `POST /v1/subscriptions/resume` binding the
/// resume route, cursor, scoped filter, backpressure limits, and bounded blocking wait timeout.
#[allow(clippy::too_many_arguments)]
pub fn sign_resume_agent_credential_with_wait(
    subject_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    request: &BoundServiceRequest<Value>,
    cursor_token: &str,
    module_filter: Option<&str>,
    filter: Option<&SubscriptionFilter>,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    wait_timeout_ms: Option<u64>,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<CallerCredential> {
    let body = canonical_resume_proof_body_with_wait(
        store,
        request,
        cursor_token,
        module_filter,
        filter,
        max_events,
        max_bytes,
        wait_timeout_ms,
    )?;
    AgentCredentialPresentation::sign_for_route(
        subject_key,
        cert,
        "POST",
        store,
        &CallerProofRoute::ResumeSubscription,
        &request.request_id,
        &body,
        clock,
    )
    .map(|pres| CallerCredential::Agent(Box::new(pres)))
}

/// Specific scoped workspace operation enforced server-side against Ket authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentOperation {
    /// Read workspace metadata or status summary.
    ReadStatus,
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
    /// Query or reconcile an existing durable mutation receipt owned by this actor.
    ReconcileReceipt {
        /// Actor ID that created the receipt (must equal the authenticated actor).
        #[serde(rename = "receiptActorId")]
        receipt_actor_id: String,
    },
    /// Manage workspace access control policies.
    ManagePolicy,
}

/// Authorization request binding the claimed caller, canonical target store, fixed IPC route,
/// and server-derived operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAccessRequest {
    /// Caller identity declared in the IPC envelope and pinned to the session.
    pub claimed_actor_id: String,
    /// Canonical target workspace ID.
    pub workspace_id: String,
    /// Optional server-derived logical repository name checked against `CertScope::allowed_repos`.
    pub repo_name: Option<String>,
    /// Fixed IPC route bound into the canonical `PoP` path to prevent cross-endpoint replay.
    pub route: CallerProofRoute,
    /// Durable request ID used in the canonical `PoP` path binding.
    pub request_id: String,
    /// Server-derived scoped capability check enforced against live Ket authority.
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
    /// Verified short-lived certificate retained for post-queue live revalidation.
    pub verified_cert: ShortLivedCert,
    /// Canonical workspace ID against which authority was verified.
    pub workspace_id: String,
    /// Certificate expiration timestamp (Unix seconds).
    pub not_after: u64,
    /// Deterministic fingerprint of the agent's effective policy for cursor scope binding.
    pub effective_policy_fingerprint: String,
    /// Effective capability policy resolved by [`KetWorkspaceServer`].
    pub effective_policy: EffectivePolicy,
}

/// Verified, live-checked human authority authenticated via registered ML-DSA-87 key `PoP`.
#[derive(Debug, Clone)]
pub struct VerifiedHumanAuthority {
    /// Verified registered human actor ID.
    pub actor_id: String,
    /// Registered ML-DSA-87 public key that verified the caller's proof-of-possession.
    pub public_key_b64: String,
    /// Canonical workspace ID against which authority was verified.
    pub workspace_id: String,
    /// Deterministic fingerprint of the human's effective capability policy.
    pub effective_policy_fingerprint: String,
    /// Effective capability policy resolved by [`KetWorkspaceServer`].
    pub policy: CapabilityPolicy,
}

/// Result of verifying a [`CallerCredential`] against live Ket workspace authority.
#[derive(Debug, Clone)]
pub enum VerifiedCallerAuthority {
    /// Independently authenticated scoped agent.
    Agent(Box<VerifiedAgentAuthority>),
    /// Separately authenticated enrolled human principal.
    Human(Box<VerifiedHumanAuthority>),
}

impl VerifiedCallerAuthority {
    /// Return the authenticated actor ID.
    pub fn actor_id(&self) -> &str {
        match self {
            Self::Agent(agent) => &agent.actor_id,
            Self::Human(human) => &human.actor_id,
        }
    }

    /// Return the effective policy fingerprint for subscription cursor scope binding.
    pub fn effective_policy_fingerprint(&self) -> &str {
        match self {
            Self::Agent(agent) => &agent.effective_policy_fingerprint,
            Self::Human(human) => &human.effective_policy_fingerprint,
        }
    }

    /// Return a deterministic credential binding digest covering certificate identity/scope
    /// (including narrowing/rotation) for agents or registered public key for humans.
    pub fn credential_digest(&self) -> String {
        match self {
            Self::Agent(agent) => format!("agent-cert-sha256:{}", agent.cert_digest_sha256),
            Self::Human(human) => {
                format!(
                    "human-key-sha384:{}",
                    hex::encode(fast_sha384(human.public_key_b64.as_bytes()))
                )
            }
        }
    }

    /// Return `Some` if the caller authenticated as an independent scoped agent.
    pub fn as_agent(&self) -> Option<&VerifiedAgentAuthority> {
        match self {
            Self::Agent(agent) => Some(agent),
            Self::Human(_) => None,
        }
    }

    /// Return `Some` if the caller authenticated as an enrolled human principal.
    pub fn as_human(&self) -> Option<&VerifiedHumanAuthority> {
        match self {
            Self::Human(human) => Some(human),
            Self::Agent(_) => None,
        }
    }
}

/// Live verifier enforcing separate human and independent per-agent authorization.
///
/// Checks workspace binding, anti-confusion invariants, proof-of-possession, revocation,
/// and server-derived scoped capabilities against live Ket authority.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgentAuthorizer;

impl AgentAuthorizer {
    /// Verify either a human or agent [`CallerCredential`] live against `workspace` and `store`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_caller(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        credential: &CallerCredential,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        nonce_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        match credential {
            CallerCredential::Agent(presentation) => Self::verify_request(
                workspace,
                store,
                presentation,
                access,
                method,
                body,
                clock,
                nonce_window,
            )
            .map(|auth| VerifiedCallerAuthority::Agent(Box::new(auth))),
            CallerCredential::Human(proof) => Self::verify_human(
                workspace,
                store,
                proof,
                access,
                method,
                body,
                clock,
                nonce_window,
            )
            .map(|auth| VerifiedCallerAuthority::Human(Box::new(auth))),
        }
    }

    /// Verify an enrolled human principal's ML-DSA-87 `PoP` separately from agent certificates.
    ///
    /// Rejects non-human/agent accounts, revoked actors, cert-pinned accounts, invalid
    /// signatures, replayed nonces, and out-of-policy operations fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_human(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        proof: &HumanProofOfPossession,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        nonce_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedHumanAuthority> {
        validate_caller_id(&proof.actor_id)?;
        validate_caller_id(&access.claimed_actor_id)?;
        validate_workspace_id(&access.workspace_id)?;

        if proof.actor_id != access.claimed_actor_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Caller identity confusion: envelope actor '{}', human proof actor '{}'",
                access.claimed_actor_id, proof.actor_id
            ))
            .with_details(json!({
                "kind": "identity_confusion",
                "envelopeActorId": access.claimed_actor_id,
                "proofActorId": proof.actor_id,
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

        if workspace.access.revoked_actors.contains_key(&proof.actor_id) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{}' is revoked in workspace '{live_workspace_id}'",
                proof.actor_id
            ))
            .with_details(json!({
                "kind": "actor_revoked",
                "actorId": proof.actor_id,
                "workspaceId": live_workspace_id,
            })));
        }

        if !workspace.human_actors.contains(&proof.actor_id) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{}' is not an enrolled human principal; agents must present a short-lived certificate",
                proof.actor_id
            ))
            .with_details(json!({
                "kind": "agent_requires_certificate",
                "actorId": proof.actor_id,
                "workspaceId": live_workspace_id,
            })));
        }

        if workspace.access.active_certs.contains_key(&proof.actor_id) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{}' has a pinned active certificate and must present CallerCredential::Agent",
                proof.actor_id
            ))
            .with_details(json!({
                "kind": "certificate_required",
                "actorId": proof.actor_id,
            })));
        }

        let (registered_key, effective_policy, _) = workspace
            .resolve_actor_authority_from_args(&proof.actor_id, &json!({}))
            .map_err(|(reason, cert_decision)| {
                map_authority_denial(
                    &proof.actor_id,
                    &live_workspace_id,
                    &reason,
                    cert_decision.as_ref(),
                )
            })?;

        let canonical_payload = HumanProofOfPossession::canonical_payload_for_route(
            method,
            &store.workspace_id,
            &store.store_fingerprint,
            &access.route,
            &access.request_id,
            body,
            &proof.actor_id,
            proof.pop_timestamp,
            &proof.pop_nonce,
        )?;
        if !registered_key.verify_bytes(&canonical_payload, &proof.pop_signature_b64) {
            return Err(WorkspaceError::permission_denied(format!(
                "Invalid ML-DSA-87 proof-of-possession signature for human actor '{}'",
                proof.actor_id
            ))
            .with_details(json!({
                "kind": "invalid_human_pop",
                "actorId": proof.actor_id,
            })));
        }

        let replay_scope = format!(
            "human-pop:{live_workspace_id}:{}:{}",
            store.store_fingerprint, proof.actor_id
        );
        nonce_window.check_and_record(
            &replay_scope,
            &proof.pop_nonce,
            proof.pop_timestamp,
            clock,
        )?;

        enforce_operation_capability(&proof.actor_id, &effective_policy, &access.operation)?;

        let effective_policy_fingerprint = policy_fingerprint(Some(&effective_policy.policy));
        Ok(VerifiedHumanAuthority {
            actor_id: proof.actor_id.clone(),
            public_key_b64: registered_key.public_key_b64,
            workspace_id: live_workspace_id,
            effective_policy_fingerprint,
            policy: effective_policy.policy,
        })
    }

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
                map_authority_denial(
                    &presentation.actor_id,
                    &live_workspace_id,
                    &reason,
                    cert_decision.as_ref(),
                )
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

        let pop_path = access.route.canonical_pop_path(
            &store.workspace_id,
            &store.store_fingerprint,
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

        let replay_scope = format!(
            "agent-pop:{live_workspace_id}:{}:{}",
            store.store_fingerprint, presentation.cert.cert_id
        );
        nonce_window.check_and_record(
            &replay_scope,
            &presentation.pop_nonce,
            presentation.pop_timestamp,
            clock,
        )?;

        enforce_operation_capability(&presentation.actor_id, &effective_policy, &access.operation)?;

        let cert_digest_sha256 = cert_digest_sha256(&presentation.cert);
        let effective_policy_fingerprint = agent_policy_fingerprint(&effective_policy);
        Ok(VerifiedAgentAuthority {
            actor_id: presentation.actor_id.clone(),
            cert_id: presentation.cert.cert_id.clone(),
            cert_digest_sha256,
            verified_cert: presentation.cert.clone(),
            workspace_id: live_workspace_id,
            not_after: presentation.cert.not_after,
            effective_policy_fingerprint,
            effective_policy,
        })
    }

    /// Revalidate a previously verified caller's live authority against `workspace` and return a
    /// freshly updated [`VerifiedCallerAuthority`] reflecting any live policy changes.
    ///
    /// Fails closed on revocation, expiration, CA trust removal, role changes (human <-> agent
    /// or cert pinning), public key rotation, workspace/repo scope removal, or capability denial
    /// for `operation_policy`. Unlike [`Self::revalidate_verified_caller`], a pure capability
    /// policy change where the caller remains authorized returns the refreshed authority so
    /// blocking subscriptions can re-check filters and emit `CursorResetReason::ScopeChanged`
    /// without leaking newly forbidden data.
    pub fn revalidate_and_refresh_verified_caller(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        verified: &VerifiedCallerAuthority,
        operation_policy: &ServerOperationPolicy,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        Self::revalidate_verified_caller_inner(
            workspace,
            store,
            verified,
            operation_policy,
            clock,
            false,
        )
    }

    /// Revalidate a previously verified caller's live authority against `workspace` before
    /// executing queued work or reusing a scoped worker.
    ///
    /// Fails closed on revocation, expiration, CA trust removal, role changes (human <-> agent
    /// or cert pinning), public key or certificate rotation, effective policy narrowing/changes,
    /// or capability denial for `operation_policy`.
    pub fn revalidate_verified_caller(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        verified: &VerifiedCallerAuthority,
        operation_policy: &ServerOperationPolicy,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<()> {
        let _ = Self::revalidate_verified_caller_inner(
            workspace,
            store,
            verified,
            operation_policy,
            clock,
            true,
        )?;
        Ok(())
    }

    fn revalidate_verified_caller_inner(
        workspace: &KetWorkspaceServer,
        store: &CanonicalStoreIdentity,
        verified: &VerifiedCallerAuthority,
        operation_policy: &ServerOperationPolicy,
        clock: &dyn LifecycleClock,
        fail_on_policy_change: bool,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        let live_workspace_id = workspace.workspace_id();
        if store.workspace_id != live_workspace_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Workspace identity changed during execution: expected '{}', observed '{live_workspace_id}'",
                store.workspace_id
            ))
            .with_details(json!({
                "kind": "unauthorized_workspace_access",
                "expectedWorkspaceId": store.workspace_id,
                "liveWorkspaceId": live_workspace_id,
            })));
        }

        let actor_id = verified.actor_id();
        if workspace.access.revoked_actors.contains_key(actor_id) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' was revoked before execution"
            ))
            .with_details(json!({
                "kind": "authority_revoked_while_queued",
                "actorId": actor_id,
                "workspaceId": live_workspace_id,
            })));
        }

        match verified {
            VerifiedCallerAuthority::Human(human) => {
                if !workspace.human_actors.contains(&human.actor_id) {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Human actor '{}' is no longer enrolled as a human principal",
                        human.actor_id
                    ))
                    .with_details(json!({
                        "kind": "role_changed_while_queued",
                        "actorId": human.actor_id,
                    })));
                }
                if workspace.access.active_certs.contains_key(&human.actor_id) {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Actor '{}' became cert-pinned while queued and must re-authenticate as an agent",
                        human.actor_id
                    ))
                    .with_details(json!({
                        "kind": "role_changed_while_queued",
                        "actorId": human.actor_id,
                    })));
                }
                let (live_key, live_effective, _) = workspace
                    .resolve_actor_authority_from_args(&human.actor_id, &json!({}))
                    .map_err(|(reason, cert_decision)| {
                        map_authority_denial(
                            &human.actor_id,
                            &live_workspace_id,
                            &reason,
                            cert_decision.as_ref(),
                        )
                    })?;
                if live_key.public_key_b64 != human.public_key_b64 {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Registered public key for human actor '{}' changed while queued",
                        human.actor_id
                    ))
                    .with_details(json!({
                        "kind": "key_rotated_while_queued",
                        "actorId": human.actor_id,
                    })));
                }
                let live_fp = policy_fingerprint(Some(&live_effective.policy));
                if fail_on_policy_change && live_fp != human.effective_policy_fingerprint {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Effective capability policy for human actor '{}' changed while queued",
                        human.actor_id
                    ))
                    .with_details(json!({
                        "kind": "policy_changed_while_queued",
                        "actorId": human.actor_id,
                    })));
                }
                enforce_operation_capability(
                    &human.actor_id,
                    &live_effective,
                    &operation_policy.required_operation,
                )?;
                Ok(VerifiedCallerAuthority::Human(Box::new(
                    VerifiedHumanAuthority {
                        actor_id: human.actor_id.clone(),
                        public_key_b64: live_key.public_key_b64,
                        workspace_id: live_workspace_id,
                        effective_policy_fingerprint: live_fp,
                        policy: live_effective.policy,
                    },
                )))
            }
            VerifiedCallerAuthority::Agent(agent) => {
                let now = clock.now_unix_secs();
                if now < agent.verified_cert.not_before || now >= agent.verified_cert.not_after {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Agent certificate '{}' is no longer within its validity window (now={now})",
                        agent.cert_id
                    ))
                    .with_details(json!({
                        "kind": "authority_revoked_while_queued",
                        "actorId": agent.actor_id,
                        "certId": agent.cert_id,
                        "now": now,
                        "notAfter": agent.verified_cert.not_after,
                    })));
                }
                if workspace
                    .revoked_cert_ids
                    .iter()
                    .any(|id| id == &agent.cert_id)
                {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Agent certificate '{}' for '{}' was revoked before execution",
                        agent.cert_id, agent.actor_id
                    ))
                    .with_details(json!({
                        "kind": "authority_revoked_while_queued",
                        "actorId": agent.actor_id,
                        "certId": agent.cert_id,
                    })));
                }
                let args = json!({ "cert": agent.verified_cert });
                let (live_subject_key, live_effective, _) = workspace
                    .resolve_actor_authority_from_args(&agent.actor_id, &args)
                    .map_err(|(reason, cert_decision)| {
                        map_authority_denial(
                            &agent.actor_id,
                            &live_workspace_id,
                            &reason,
                            cert_decision.as_ref(),
                        )
                    })?;
                if live_subject_key.public_key_b64 != agent.verified_cert.subject_public_key_b64 {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Registered public key for agent '{}' changed while queued",
                        agent.actor_id
                    ))
                    .with_details(json!({
                        "kind": "key_rotated_while_queued",
                        "actorId": agent.actor_id,
                        "certId": agent.cert_id,
                    })));
                }
                if let Some(scope) = agent.verified_cert.scope.as_ref() {
                    if !scope.allowed_repos.is_empty() {
                        let workspace_allowed =
                            allows_pattern(&scope.allowed_repos, &live_workspace_id);
                        let repo_allowed = operation_policy
                            .canonical_repo_name
                            .as_deref()
                            .is_some_and(|repo| allows_pattern(&scope.allowed_repos, repo));
                        if !workspace_allowed && !repo_allowed {
                            return Err(WorkspaceError::permission_denied(format!(
                                "Agent certificate '{}' is no longer authorized for workspace '{live_workspace_id}'",
                                agent.cert_id
                            ))
                            .with_details(json!({
                                "kind": "unauthorized_workspace_access",
                                "actorId": agent.actor_id,
                                "certId": agent.cert_id,
                            })));
                        }
                    }
                }
                let live_fp = agent_policy_fingerprint(&live_effective);
                if fail_on_policy_change && live_fp != agent.effective_policy_fingerprint {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Effective capability policy for agent '{}' changed while queued",
                        agent.actor_id
                    ))
                    .with_details(json!({
                        "kind": "policy_changed_while_queued",
                        "actorId": agent.actor_id,
                        "certId": agent.cert_id,
                    })));
                }
                enforce_operation_capability(
                    &agent.actor_id,
                    &live_effective,
                    &operation_policy.required_operation,
                )?;
                Ok(VerifiedCallerAuthority::Agent(Box::new(
                    VerifiedAgentAuthority {
                        actor_id: agent.actor_id.clone(),
                        cert_id: agent.cert_id.clone(),
                        cert_digest_sha256: agent.cert_digest_sha256.clone(),
                        verified_cert: agent.verified_cert.clone(),
                        workspace_id: live_workspace_id,
                        not_after: agent.not_after,
                        effective_policy_fingerprint: live_fp,
                        effective_policy: live_effective,
                    },
                )))
            }
        }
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
                "Actor '{actor_id}' credential denied in workspace '{workspace_id}': {reason} ({})",
                decision.as_oracle_str()
            ),
        ) {
            return err;
        }
    }
    WorkspaceError::permission_denied(format!(
        "Actor '{actor_id}' authority denied in workspace '{workspace_id}': {reason}"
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
        AgentOperation::ReadStatus => {}
        AgentOperation::ReadModule { module } => {
            if !allows_pattern(&policy.allowed_read_modules, module)
                || cert_scope.is_some_and(|s| !allows_pattern(&s.allowed_read_modules, module))
            {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks read access to module '{module}'"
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
                    "Actor '{actor_id}' lacks write capability for node '{node_id}' in module '{module}'"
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
                    "Actor '{actor_id}' lacks canLandLens capability"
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
                    "Actor '{actor_id}' lacks canSyncRemote capability"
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
                    "Actor '{actor_id}' lacks approval capability for track '{track}'"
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
                        "Actor '{actor_id}' lacks subscription read access for module '{target_module}'"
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
                    "Actor '{actor_id}' cannot reconcile receipt owned by '{receipt_actor_id}'"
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
                    "Actor '{actor_id}' lacks canManagePolicy capability"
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

fn agent_policy_fingerprint(effective_policy: &EffectivePolicy) -> String {
    let base_policy_fp = policy_fingerprint(Some(&effective_policy.policy));
    if let Some(scope) = effective_policy.cert.as_ref().and_then(|c| c.scope.as_ref()) {
        let scope_json = json!({
            "base": base_policy_fp,
            "allowedModules": scope.allowed_modules,
            "allowedReadModules": scope.allowed_read_modules,
            "allowedTracks": scope.allowed_tracks,
            "allowedRepos": scope.allowed_repos,
            "canApproveProposals": scope.can_approve_proposals,
            "canApproveTracks": scope.can_approve_tracks,
        });
        let encoded = serde_json::to_vec(&scope_json).unwrap_or_default();
        hex::encode(ket_crypto::fast_sha256(&encoded))[..16].to_owned()
    } else {
        base_policy_fp
    }
}
