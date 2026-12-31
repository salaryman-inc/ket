# Authenticated Per-User Service IPC & Ownership Contract (`#410` Foundation for `#408` / `#409`)

This document specifies the reusable authenticated local IPC, ownership fencing, independent agent authorization, durable reconciliation receipt, and bound subscription cursor primitives implemented in `ket_daemon::service_ipc` (`crates/ket-daemon/src/service_ipc.rs` and submodules).

This foundation is intentionally decoupled from `#407` (`ket-workspace-host` multi-repository registry) and `#408` (replacing legacy per-repository daemons with the optional per-user service). Default standalone CLI execution and existing `KetHttpDaemon` / `DaemonClient` entrypoints remain unchanged until `#408` and `#409` wire them in.

## 1. Single Per-User Loopback Endpoint Architecture

One optional per-user service binds a numeric loopback HTTP listener (`http://127.0.0.1:<port>` or `http://[::1]:<port>`) and multiplexes all accessible local repositories by canonical store identity (`CanonicalStoreIdentity`).

| Concern | Primitive (`ket_daemon::service_ipc`) | Responsibility |
| --- | --- | --- |
| Version & capability negotiation | `ProtocolVersionRange`, `ServiceCapability`, `NegotiationOffer`, `NegotiatedContract`, `negotiate_contract` | Inclusive version range intersection (`min..=max`), required vs optional capability negotiation, explicit actionable `E_SERVICE_UNAVAILABLE` mismatches. |
| Mutual authentication | `ServiceIdentity`, `ServiceEndpointDescriptor`, `ServiceDescriptorRegistration`, `discover_service_descriptor`, `build_handshake_request`, `accept_handshake`, `verify_handshake_response`, `SessionAuthKey`, `NonceReplayWindow` | User-private `0600` `service.json` + OS advisory `service.lock`, HMAC-SHA256 (`ring::hmac`) + ML-DSA-87 (`ket_crypto::ActorKeyPair`) mutual handshake, HKDF-SHA256 (`ring::hkdf`) per-session MAC key, per-request & per-response MAC verification, anti-replay nonces, loopback `Host`/`Origin` enforcement. |
| Store & caller binding | `CanonicalStoreIdentity`, `StoreRequestBinding`, `CallerBinding`, `BoundServiceRequest`, `validate_bound_request`, `reject_private_key_material` | Canonicalizes symlinked workspace roots, refuses symlinked `.ket` dirs, verifies `(workspace_id, canonical_store_root, store_fingerprint)` and `caller.client_id == session.client_id`, blocks private keys / PEM markers at the IPC boundary. |
| Independent agent authority | `AgentCredentialPresentation`, `AgentAccessRequest`, `AgentOperation`, `AgentAuthorizer`, `VerifiedAgentAuthority` | Enforces per-agent ML-DSA-87 `ShortLivedCert` + per-request proof-of-possession (`ket_crypto::verify_cert_pop_request`) bound to `(workspace_id, operation, request_id)` and live `KetWorkspaceServer` authority/revocation/CRL checks. OS account access alone never authorizes an agent. |
| Durable receipts & `#405` reconciliation | `DurableReceiptStore`, `MutationReceipt`, `MutationReceiptStatus`, `ReceiptLookupKey`, `ReconciliationOutcome` | Atomic `0600` receipt persistence keyed by SHA-256 of `(workspace_id, actor_id, request_id)` integrated with `#405` `KetWorkspaceServer::inspect_submission` (`SubmissionState`, `ket.operationId`). |
| Bound subscription cursors | `BoundSubscriptionCursor`, `CursorResetReason`, `CursorResumeContext`, `CursorResumeDecision`, `plan_bound_cursor_resume` | Binds cursors to `(workspace_id, service_epoch, stream_epoch, actor_id, scope_digest_sha256, seq, frontier)` with HMAC-SHA256 integrity and explicit `#409` upgrade rollover reset plans. |
| Exclusive ownership & fencing | `ServiceModePolicy`, `OwnershipCoordinator`, `OwnershipFenceRecord`, `OwnershipPhase`, `ServiceOwnerLease`, `BoundedWaitPolicy`, `wait_until_ready` | Enforces standalone when disabled and sole service ownership when enabled (zero silent fallback), `owner.lock` competing-owner detection, monotonic fencing epochs across enable/disable/restart/upgrade, and bounded readiness waits. |
| Reusable loopback transport | `ServiceIpcHandler`, `ServiceIpcServer`, `ServiceIpcClient`, `connect_or_select_backend` | Complete Axum server + `ureq` client implementing `/v1/handshake`, `/v1/health`, `/v1/request`, `/v1/receipts/reconcile`, and `/v1/subscriptions/resume`. |

## 2. Cryptographic & Key-Isolation Invariants

1. **Established libraries only:**
   - `ring::hmac::HMAC_SHA256` for client/server handshake proofs, per-request/per-response MACs, and cursor integrity tags.
   - `ring::hkdf::HKDF_SHA256` for deriving per-session MAC keys from the 32-byte user-private endpoint secret and fresh client/server nonces.
   - `ket_crypto::ActorKeyPair` (FIPS 204 ML-DSA-87 via `fips204`) for per-instance service identity signatures and per-agent proof-of-possession signatures.
   - `rand_core::OsRng` for secrets, nonces, and identifiers.
2. **Private keys never cross IPC:**
   - `ServiceEndpointDescriptor` rejects any `service_public_key.private_key_b64.is_some()` fail-closed (`E_INTEGRITY_ERROR`).
   - `reject_private_key_material` recursively rejects private key JSON fields (`privateKeyB64`, `private_key`, `secretKey`, `signerKey`, etc.) and PEM private key markers in both requests and responses (`E_INVALID_INVOCATION`).
   - Client-side signing (`sign_patch`, `AgentCredentialPresentation::sign_for_request`, remote sync signing callbacks) remains strictly inside the caller process.

## 3. Global Lock Hierarchy Compatibility (`#405` `commit.rs`)

All new locks strictly obey the four-level lock order defined in `crates/ket-workspace/src/workspace/commit.rs`:

| Level | Existing Locks | `#410` Service IPC Locks | Invariant |
| --- | --- | --- | --- |
| **1** | `<lens>/.ket-lens/lock` | — | Never acquired while holding Level 2–4. |
| **2** | `.ket/daemon.start.lock`, `.ket/daemon.land.lock` | `<service_state_dir>/ownership.lock`, `<service_state_dir>/owner.lock`, `<service_state_dir>/service.lock` | Serializes per-user ownership handoffs and enforces one live service owner. Never acquired while holding Level 3–4. |
| **3** | `.ket/lock` (`WorkspaceLock`) | Accessed via `KetWorkspaceServer::inspect_submission` / `lock_current` | Always acquired and released BEFORE acquiring Level 4 receipt locks. |
| **4** | `.ket/webhook_outbox.lock`, `.ket/lenses.lock`, `.ket/probes.lock` | `<receipt_dir>/receipts.lock` | Leaf lock only. Never acquires Level 1–3 locks while held. |

All lock files are opened with `O_CREAT | O_RDWR` (never unlinked) and inspected with `symlink_metadata` fail-closed.

## 4. Integration Contract for `#408` (Per-User Service) and `#409` (Lifecycle / Upgrades)

When `#408` implements the optional per-user service on top of `#407`'s multi-repository registry (`ket-workspace-host`):

1. **Implement `ServiceIpcHandler`:**
   - `resolve_store(workspace_id)`: look up or lazily register the canonical store in `#407`'s registry without scanning the filesystem, returning `CanonicalStoreIdentity::resolve(&store_root, workspace_id)`.
   - `verify_agent(...)`: borrow the store's `KetWorkspaceServer` (reloading authority if disk revision changed) and delegate directly to `AgentAuthorizer::verify_request(...)`. Never cache agent authorization decisions across revocations or restarts without re-checking live workspace authority.
   - `handle_request(ctx, req)`: dispatch read/write operations to the routed store using `ctx.store` and `ctx.verified_agent`. For mutating operations, record `DurableReceiptStore::begin_in_flight` using `req.request_id` (matching `ket.operationId`), execute the mutation, and call `DurableReceiptStore::record_terminal`.
   - `reconcile_receipt(ctx, req)`: delegate to `DurableReceiptStore::reconcile_with_workspace` so `#405`'s `inspect_submission` replays any pending `.ket/transaction.json` and reconciles `log.jsonl`, `log.klog`, `active_superpositions`, `pending_patches`, and `quarantined_patches` before any caller retries.
   - `resume_subscription(ctx, req, cursor_mac_key)`: decode `BoundSubscriptionCursor::decode_token(&req.cursor_token)`, compute `compute_subscription_scope_digest` from live effective policy, and call `plan_bound_cursor_resume` against the store's `EventReplayBuffer`.
2. **Start and fence the service:**
   - Construct `ServiceIpcServer::start(per_user_state_dir, 0, service_offer, clock, handler)`.
   - On `ket service enable`: call `OwnershipCoordinator::begin_enable_handoff`, launch `ket-daemon`, and verify readiness via `connect_or_select_backend(..., ServiceModePolicy::Enabled, ...)` before reporting success.
   - On `ket service stop`: call `ServiceIpcServer::stop_intentionally()` so `ownership.json` transitions to `IntentionallyStopped` while `ServiceModePolicy::Enabled` remains active (distinguishing intentional stop from crash without silent standalone fallback).
   - On `ket service disable` / `uninstall`: call `begin_drain(DrainReason::Disable, ...)`, drain in-flight mutations, then call `disable_and_release()` to restore `OwnershipPhase::Standalone`.
   - On `#409` upgrade / `ket service restart`: call `begin_drain(DrainReason::Upgrade { target_software_version }, ...)`, drain in-flight mutations, stop old instance, start upgraded instance (automatically advancing `service_epoch`), and have clients reconnect via `connect_or_select_backend`, reconcile uncertain mutations via `/v1/receipts/reconcile`, and resume cursors via `/v1/subscriptions/resume` (handling `CursorResetReason::EpochRolledOver`).
3. **Wire CLI / MCP backend selection:**
   - Read the user's configured `ServiceModePolicy` (defaulting to `ServiceModePolicy::Disabled` so standalone installations never launch or contact a service).
   - Call `connect_or_select_backend(&coordinator, mode, ...)`.
   - Never catch a `ServiceModePolicy::Enabled` error and silently fall back to embedded execution; surface the typed `WorkspaceError` (`E_SERVICE_UNAVAILABLE`, `E_PERMISSION_DENIED`, `E_CONFLICT`, `E_STALE_STATE`) with its actionable `next_steps`.
