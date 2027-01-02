//! Reusable authenticated per-user service IPC primitives for Ket `#410`.
//!
//! Designed for a single per-user loopback endpoint multiplexing multiple canonical stores
//! without modifying Ket's default standalone execution or legacy per-repository daemon
//! entrypoints in this stage.
//!
//! # Architecture
//!
//! - [`protocol`]: Typed inclusive version ranges, capability negotiation, and explicit mismatch
//!   diagnostics.
//! - [`auth`]: Mutual authentication using established primitives (`ring::hmac` HMAC-SHA256,
//!   `ring::hkdf` HKDF-SHA256, `ket_crypto::ActorKeyPair` ML-DSA-87, `rand_core::OsRng`),
//!   session caller pinning, lock-verified endpoint descriptors, and bounded anti-replay windows.
//! - [`routing`]: Canonical store identity, caller/store request envelope binding, and strict
//!   private-key boundary guards preserving client-side signing.
//! - [`agent_auth`]: Server-side [`ServerOperationPolicy`], separate human ML-DSA-87 `PoP`
//!   authentication, and independent per-agent short-lived certificate, `PoP`, workspace scope,
//!   and live revocation checks backed directly by [`crate::KetWorkspaceServer`].
//! - [`receipts`]: Durable idempotence and uncertain-outcome reconciliation receipts integrated
//!   with `#405`'s commit journal (`inspect_submission`, `SubmissionState`, `ket.operationId`),
//!   blocking concurrent duplicate `InFlight` execution and requiring journal reconciliation
//!   after crashes.
//! - [`cursor`]: Store-, epoch-, actor-, and scope-bound subscription cursors with graceful
//!   `#409` upgrade rollover reset planning.
//! - [`fencing`]: Exclusive backend ownership selection (zero silent fallback when enabled),
//!   monotonic handoff fencing, competing-owner detection, and bounded readiness waits.
//! - [`transport`]: Reusable loopback Axum server and `ureq` client primitives implementing the
//!   complete protocol with full store-binding resolution, server-side policy enforcement,
//!   mandatory caller credentials on dispatch/reconcile/resume, and bounded in-flight mutation
//!   drain fencing for `#408` integration.

pub mod agent_auth;
pub mod auth;
pub mod cursor;
pub mod fencing;
pub mod protocol;
pub mod receipts;
pub mod routing;
pub mod transport;

pub use agent_auth::{
    canonical_reconcile_proof_body, canonical_resume_proof_body,
    canonical_resume_proof_body_with_options, canonical_resume_proof_body_with_wait,
    sign_dispatch_agent_credential, sign_dispatch_human_credential,
    sign_reconcile_agent_credential, sign_reconcile_human_credential,
    sign_resume_agent_credential, sign_resume_agent_credential_with_options,
    sign_resume_agent_credential_with_wait, sign_resume_human_credential,
    sign_resume_human_credential_with_options, sign_resume_human_credential_with_wait,
    AgentAccessRequest, AgentAuthorizer, AgentCredentialPresentation, AgentOperation,
    CallerCredential, CallerProofRoute, HumanProofOfPossession, ServerOperationPolicy,
    VerifiedAgentAuthority, VerifiedCallerAuthority, VerifiedHumanAuthority,
};
pub use auth::{
    accept_handshake, build_handshake_request, discover_service_descriptor,
    is_allowed_loopback_host, is_allowed_loopback_origin, random_hex, validate_hex_token,
    validate_loopback_origin, verify_handshake_response, AuthenticatedSession, DescriptorDiscovery,
    HandshakeRequest, HandshakeResponse, NonceReplayWindow, RequestMacInput, ResponseMacInput,
    ServiceDescriptorRegistration, ServiceEndpointDescriptor, ServiceIdentity, SessionAuthKey,
    DEFAULT_NONCE_WINDOW_CAPACITY, DEFAULT_REPLAY_WINDOW_SECS, HEADER_IPC_CALLER_ID,
    HEADER_IPC_CLIENT_MAC, HEADER_IPC_NONCE, HEADER_IPC_PROTOCOL, HEADER_IPC_SERVER_MAC,
    HEADER_IPC_SERVICE_EPOCH, HEADER_IPC_SESSION, HEADER_IPC_TIMESTAMP, HEADER_IPC_WORKSPACE_ID,
    SERVICE_DESCRIPTOR_FILE, SERVICE_DESCRIPTOR_LOCK_FILE, SERVICE_DESCRIPTOR_SCHEMA_VERSION,
};
pub use cursor::{
    compute_subscription_scope_digest, compute_subscription_scope_digest_for_filter,
    encode_sealed_cursor_token, plan_bound_cursor_resume, BoundSubscriptionCursor,
    CursorResetReason, CursorResumeContext, CursorResumeDecision, DecodedCursorToken,
    SealedCursorHeader, SealedCursorPayload, SemanticEventCategory, SubscriptionFilter,
    MAX_SUBSCRIPTION_FILTER_ITEMS, MAX_SUBSCRIPTION_FILTER_PATTERN_LEN,
    SEALED_CURSOR_SCHEMA_VERSION, SUBSCRIPTION_CURSOR_SCHEMA_VERSION,
};
pub use fencing::{
    wait_until_ready, BackendSelection, BoundedWaitPolicy, DrainReason, OwnershipCoordinator,
    OwnershipDiagnostics, OwnershipFenceRecord, OwnershipPhase, ProbeOutcome, ServiceModePolicy,
    ServiceOwnerLease, DEFAULT_HANDOFF_DRAIN_TIMEOUT_MS, DEFAULT_READINESS_TIMEOUT_MS,
    DEFAULT_RESTART_TIMEOUT_MS, DEFAULT_WAIT_MAX_ATTEMPTS, DEFAULT_WAIT_POLL_INTERVAL_MS,
    OWNERSHIP_FENCE_SCHEMA_VERSION,
};
pub use protocol::{
    negotiate_contract, NegotiatedContract, NegotiationMismatch, NegotiationOffer,
    ProtocolVersionRange, ServiceCapability, SERVICE_IPC_MAX_VERSION, SERVICE_IPC_MIN_VERSION,
    SERVICE_IPC_PROTOCOL_V1,
};
pub use receipts::{
    compute_payload_digest_sha512, BeginMutationDecision, DurableReceiptStore, MutationReceipt,
    MutationReceiptStatus, ReceiptLookupKey, ReconciliationOutcome, DEFAULT_MAX_RETAINED_RECEIPTS,
    DEFAULT_RECEIPT_LOCK_TIMEOUT_MS, DEFAULT_RECEIPT_TTL_SECS, RECEIPT_SCHEMA_VERSION,
};
pub use routing::{
    reject_private_key_material, validate_bound_request, validate_caller_id, validate_workspace_id,
    BoundServiceRequest, CallerBinding, CanonicalStoreIdentity, StoreRequestBinding,
};
pub use transport::{
    connect_or_select_backend, AuthenticatedDispatchEnvelope, AuthenticatedRequestContext,
    DrainOutcome, ReconcileReceiptRequest, ResumeSubscriptionRequest, ResumeSubscriptionResponse,
    SelectedBackendClient, ServiceHealthResponse, ServiceIpcClient, ServiceIpcHandler,
    ServiceIpcServer, DEFAULT_RESUME_WAIT_TIMEOUT_MS, MAX_RESUME_WAIT_TIMEOUT_MS,
};
