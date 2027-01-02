# Optional per-user service and authenticated local IPC

This document specifies the reusable authenticated local IPC, ownership fencing, server-side operation policy, independent human/agent authorization, durable reconciliation receipt, and bound subscription cursor primitives implemented in `ket_daemon::service_ipc` (`crates/ket-daemon/src/service_ipc.rs` and submodules).

Ket runs standalone by default. Enabling the service changes local execution for the current OS user across repositories. The service uses the [workspace host](workspace-host.md) to register clones and discover stores on first access. It does not scan drives. Idle repositories can unload while the process continues running.

## Operating the service

Installing Ket (`ket`, `ket-daemon`, and bundled evidence workers `ket-lang-hcl`, `ket-lang-container`, `ket-lang-kubernetes`; source language workers remain separately published signed plugins per [Standalone language workers](language-plugins.md)) leaves the CLI strictly in standalone mode with no registered service or background process. To opt in to the native per-user OS service (`systemd --user`, macOS `launchd` LaunchAgent, or Windows user-context Scheduled Task), run `ket service install` (or `ket service install --disabled` to provision without enabling startup). See [Per-User Service Installation & Lifecycle Guide](per-user-service.md) for platform details, login/logout/reboot semantics, upgrades, rollback, and `ket doctor` diagnostics.

- `ket service enable` enables automatic sign-in startup on a registered service, starts `ket-daemon`, and verifies authenticated readiness.
- `ket service stop` drains work and stops `ket-daemon`. It **keeps service mode enabled**. Workspace requests fail closed while stopped. Use `ket service start` to resume.
- `ket service restart` verifies protocol/storage compatibility, drains in-flight mutations, and starts a new ownership epoch (supporting `--rollback` if an upgrade fails startup). Reconcile uncertain mutations with their original request IDs before retrying.
- `ket service disable` drains work, releases ownership, disables automatic sign-in startup (keeping registration), and restores standalone execution.
- `ket service uninstall` drains, stops, disables startup, unregisters the native OS service, and restores standalone execution while preserving repositories, lenses, user configuration, and credentials.
- `ket service status`, `ket service workspaces` (alias `stores`), `ket service sync <enroll|disable|status|list|trigger|offline>`, `ket service warmup <enable|disable|status|list|trigger|notify|pause|resume>`, and `ket service logs` (with secrets redacted) inspect health, residency, explicitly enrolled KetKeep background synchronization (`#416`), opt-in speculative verification and cache warming (`#414`), and diagnostics even when the daemon is unavailable.
- For an isolated state directory, set `KET_SERVICE_STATE_DIR` to the same absolute path for the service and its clients. Otherwise Ket uses `$KET_HOME/service` or the user's `.ket/service` directory.

**Current coverage.** Enabled mode routes workspace reads, readiness preflight (`ket readiness` / `workspace.readiness` / MCP `ket_readiness`, `#417`), lens filesystem capability diagnostics (`ket doctor --filesystem`, `#354`), checking (`ket check` including `--local`), local and remote mutations, lens operations (`open`, `lens spawn/list/close/check-edit`, `watch`), proposal review and track workflows (`goal`, `track`, `proposal`, `integrate`, `resolve`, `revert`, `security`, `excise`), and full MCP tool, resource, and notification sessions (`ket serve`, `ket agent-proxy`) through the authenticated per-user service without creating an embedded workspace engine in clients. Administrative/maintenance commands that still open the workspace directly (`gc`, `fsck`, plain `doctor`, `access`, `witness`, `migration`, `release`, `provenance`, `secret`, `plugin`, `private-lens`, `git-export`, `bridge`, `lease`, `superposition-policy`) fail closed when service mode is enabled; disable the service first if your workflow needs them. See [per-user service management](per-user-service.md) for login supervision and upgrades. Remaining administrative routes are tracked in [#516](https://github.com/salaryman-inc/ket/issues/516).

## 1. Single Per-User Loopback Endpoint Architecture

One optional per-user service binds a numeric loopback HTTP listener (`http://127.0.0.1:<port>` or `http://[::1]:<port>`) and multiplexes all accessible local repositories by canonical store identity (`CanonicalStoreIdentity`).

| Concern | Primitive (`ket_daemon::service_ipc`) | Responsibility |
| --- | --- | --- |
| Version & capability negotiation | `ProtocolVersionRange`, `ServiceCapability`, `NegotiationOffer`, `NegotiatedContract`, `negotiate_contract` | Inclusive version range intersection (`min..=max`), required vs optional capability negotiation, explicit actionable `E_SERVICE_UNAVAILABLE` mismatches. |
| Mutual authentication & session caller pinning | `ServiceIdentity`, `ServiceEndpointDescriptor`, `ServiceDescriptorRegistration`, `discover_service_descriptor`, `build_handshake_request`, `accept_handshake`, `verify_handshake_response`, `SessionAuthKey`, `NonceReplayWindow` | User-private `0600` `service.json` + OS advisory `service.lock`, HMAC-SHA256 (`ring::hmac`) + ML-DSA-87 (`ket_crypto::ActorKeyPair`) mutual handshake pinning `(client_id, caller_id)`, HKDF-SHA256 (`ring::hkdf`) per-session MAC key, per-request & per-response MAC verification, anti-replay nonces, loopback `Host`/`Origin` enforcement. |
| Full store binding & caller pinning | `CanonicalStoreIdentity`, `StoreRequestBinding`, `CallerBinding`, `BoundServiceRequest`, `validate_bound_request`, `reject_private_key_material` | Resolves full authenticated `StoreRequestBinding` (`workspace_id`, `store_root`, `store_fingerprint`) across dispatch, reconcile, and resume so `#408` can lazily register stores on first access and distinguish distinct clones sharing a genesis `workspace_id`. Blocks caller relabeling (`header == envelope == session == credential`) and strips/rejects private keys at the IPC boundary. |
| Server-side operation policy & separate human/agent authority | `ServerOperationPolicy`, `CallerProofRoute`, `CallerCredential` (`Human` / `Agent`), `HumanProofOfPossession`, `AgentCredentialPresentation`, `canonical_reconcile_proof_body`, `canonical_resume_proof_body`, `sign_{dispatch,reconcile,resume}_{human,agent}_credential`, `AgentAccessRequest`, `AgentOperation`, `AgentAuthorizer`, `VerifiedCallerAuthority` | Derives `mutates_state`, `required_operation`, and `canonical_repo_name` strictly server-side from resolved store + operation + payload (denying unknown operations fail-closed). Authenticates enrolled humans separately from independent scoped agent certificates (`ShortLivedCert` + ML-DSA-87 `PoP`) bound to the fixed IPC endpoint route and all outer semantic parameters on dispatch, receipt reconciliation, and subscription resume. |
| Durable receipts & `#405` reconciliation | `DurableReceiptStore`, `BeginMutationDecision`, `MutationReceipt`, `MutationReceiptStatus`, `ReceiptLookupKey`, `ReconciliationOutcome` | Atomic `0600` receipt persistence keyed by SHA-256 of `(workspace_id, actor_id, request_id)` integrated with `#405` `KetWorkspaceServer::inspect_submission`. Rejects repeated concurrent same-epoch `InFlight` (`E_CONFLICT`) and requires commit-journal reconciliation before re-admitting crashed prior-epoch `InFlight` (`begin_or_reconcile_with_workspace`). |
| Bound subscription cursors | `BoundSubscriptionCursor`, `CursorResetReason`, `CursorResumeContext`, `CursorResumeDecision`, `plan_bound_cursor_resume` | Binds cursors to `(workspace_id, service_epoch, stream_epoch, actor_id, scope_digest_sha256, seq, frontier)` with HMAC-SHA256 integrity and explicit `#409` upgrade rollover reset plans. |
| Exclusive ownership & bounded drain fencing | `ServiceModePolicy`, `OwnershipCoordinator`, `OwnershipFenceRecord`, `OwnershipPhase`, `DrainReason`, `DrainOutcome`, `ServiceOwnerLease`, `BoundedWaitPolicy`, `wait_until_ready` | Enforces standalone when disabled and sole service ownership when enabled (zero silent fallback), `owner.lock` competing-owner detection, monotonic fencing epochs, atomic admission gating, and bounded waits for in-flight mutations on drain/stop/disable. |
| Reusable loopback transport | `ServiceIpcHandler`, `ServiceIpcServer`, `ServiceIpcClient`, `connect_or_select_backend` | Complete Axum server + `ureq` client implementing `/v1/handshake`, `/v1/health`, `/v1/request`, `/v1/receipts/reconcile`, and `/v1/subscriptions/resume`. |

## 2. Security & Policy Invariants

1. **Zero trust in client security flags:**
   - Wire envelopes (`BoundServiceRequest`, `CallerBinding`, `AuthenticatedDispatchEnvelope`) contain NO `mutates_state`, `requires_agent_credential`, `agent_operation`, or `repo_name` fields.
   - `ServiceIpcHandler::classify_operation(store, request)` MUST inspect the resolved store, operation name, and actual JSON payload to return `ServerOperationPolicy`. Its default implementation fails closed with `E_INVALID_INVOCATION` so unknown operations are always denied.
2. **Mandatory independent caller authentication & anti-relabeling:**
   - Every session pins `(client_id, caller_id)` inside the mutually authenticated handshake transcript. Mid-session attempts to change `caller_id` in headers, envelopes, or credentials fail closed (`E_PERMISSION_DENIED`, `kind: "caller_relabeling_blocked"`).
   - Every workspace request—`POST /v1/request`, `POST /v1/receipts/reconcile`, and `POST /v1/subscriptions/resume`—carries a mandatory `CallerCredential` cryptographically bound to both the fixed [`CallerProofRoute`] (`/ops/{operation}`, `/receipts/reconcile`, `/subscriptions/resume`) and all semantic request parameters:
     - **Dispatch (`POST /v1/request`):** bound via `sign_dispatch_human_credential` / `sign_dispatch_agent_credential` (or compatible `sign_for_request` when `expected_frontier` is `None`) covering `store`, `operation`, `expected_frontier`, `request_id`, and `payload`.
     - **Reconcile (`POST /v1/receipts/reconcile`):** bound via `sign_reconcile_human_credential` / `sign_reconcile_agent_credential` and `canonical_reconcile_proof_body` covering the fixed `reconcile_receipt` route, `store`, `request_id`, `operation`, `caller_id`, `expected_frontier`, `payload_digest_sha512`, `expected_patch_digest_sha512`, and `payload`.
     - **Resume (`POST /v1/subscriptions/resume`):** bound via `sign_resume_human_credential` / `sign_resume_agent_credential` and `canonical_resume_proof_body` covering the fixed `resume_subscription` route, `store`, `request_id`, `operation`, `caller_id`, `expected_frontier`, `cursor_token`, `module_filter`, and `payload`.
     - Cross-route proof reuse (dispatch ↔ reconcile ↔ resume) and tampering with any outer field fail closed (`E_PERMISSION_DENIED`) even under a freshly computed session MAC.
     - `CallerCredential::Human(HumanProofOfPossession)` is accepted ONLY for non-revoked actors listed in `workspace.human_actors` without a pinned active certificate, verified against their registered ML-DSA-87 public key and a `store_fingerprint`-bound replay-protected `PoP` signature.
     - `CallerCredential::Agent(Box<AgentCredentialPresentation>)` is verified live against `KetWorkspaceServer` (`ShortLivedCert`, CA trust, attenuation, expiry, revocation, CRLs, `allowed_repos`, and `store_fingerprint`-bound ML-DSA-87 `PoP`).
   - Agents cannot spoof human authority (`kind: "agent_requires_certificate"`), and OS loopback access alone never authorizes any workspace operation, receipt reconciliation, or cursor resume.
3. **Established libraries & strict private-key isolation:**
   - Uses only `ring::hmac::HMAC_SHA256`, `ring::hkdf::HKDF_SHA256`, `ket_crypto::ActorKeyPair` (FIPS 204 ML-DSA-87 via `fips204`), and `rand_core::OsRng`.
   - `ServiceEndpointDescriptor` rejects any `private_key_b64.is_some()` (`E_INTEGRITY_ERROR`), and `reject_private_key_material` blocks private key fields and PEM markers across IPC requests and responses (`E_INVALID_INVOCATION`).
4. **Duplicate `InFlight` & post-crash journal reconciliation:**
   - `DurableReceiptStore::begin_in_flight` rejects duplicate same-epoch `InFlight` with `E_CONFLICT` (`kind: "duplicate_in_flight"`) and rejects un-reconciled prior-epoch `InFlight` with `E_STALE_STATE` (`kind: "reconciliation_required"`).
   - `DurableReceiptStore::begin_or_reconcile_with_workspace` MUST be used for mutating execution: it inspects `#405`'s commit journal (`workspace.inspect_submission`) FIRST under Level 3 `.ket/lock`, then atomically returns `AlreadyCompleted`, `AlreadyInFlight`, or `Admitted` under Level 4 `receipts.lock`.
5. **Bounded drain fencing for in-flight mutations:**
   - `ServiceIpcServer` tracks admitted mutations under an atomic `DrainGate` (`Mutex` + `Condvar`) using RAII guards.
   - `begin_drain`, `stop_intentionally`, and `disable_and_release` flip `draining = true` atomically, fence new mutations immediately (`E_SERVICE_UNAVAILABLE`, `kind: "service_draining"`), and wait up to `policy.handoff_drain_timeout()` for all in-flight mutations to complete (failing closed with `kind: "drain_timeout"` if bounded wait expires).

## 3. Global Lock Hierarchy Compatibility (`#405` `commit.rs`)

All new locks strictly obey the four-level lock order defined in `crates/ket-workspace/src/workspace/commit.rs`:

| Level | Existing Locks | `#410` Service IPC Locks | Invariant |
| --- | --- | --- | --- |
| **1** | `<lens>/.ket-lens/lock` | — | Never acquired while holding Level 2–4. |
| **2** | `.ket/daemon.start.lock`, `.ket/daemon.land.lock` | `<service_state_dir>/ownership.lock`, `<service_state_dir>/owner.lock`, `<service_state_dir>/service.lock` | Serializes per-user ownership handoffs and enforces one live service owner. Never acquired while holding Level 3–4. |
| **3** | `.ket/lock` (`WorkspaceLock`) | Accessed via `KetWorkspaceServer::inspect_submission` / `lock_current` | Always acquired and released BEFORE acquiring Level 4 receipt locks. |
| **4** | `.ket/webhook_outbox.lock`, `.ket/lenses.lock`, `.ket/probes.lock` | `<receipt_dir>/receipts.lock`, `.ket/service-events.lock` | Leaf lock only. Never acquires Level 1–3 locks while held. |

All lock files are opened with `O_CREAT | O_RDWR` (never unlinked) and inspected with `symlink_metadata` fail-closed.

## 4. Integration Contract for `#408` (Per-User Service) and `#409` (Lifecycle / Upgrades)

The runtime in `ket_daemon::user_service` implements this contract using `ket-workspace-host`. The upgrade and uninstall requirements apply to future OS service integration.

1. **Implement `ServiceIpcHandler`:**
   - `resolve_store(binding: &StoreRequestBinding)`: use `binding.store_root`, `binding.workspace_id`, and optional `binding.store_fingerprint` to look up or lazily register the canonical store in `#407`'s registry on first access without scanning the filesystem. Distinguishes separate clones sharing one genesis `workspace_id` by canonical path / `store_fingerprint`.
   - `classify_operation(store, request)`: map only known Ket operations to `ServerOperationPolicy { mutates_state, required_operation, canonical_repo_name }` derived from the actual request payload and store metadata. Reject unknown operations fail-closed.
   - `verify_caller(store, credential, access, ...)`: borrow the canonical store's live `KetWorkspaceServer` (reloading authority if disk revision changed) and delegate directly to `AgentAuthorizer::verify_caller(...)`.
   - `handle_request(ctx, req)`: when `ctx.operation_policy.mutates_state` is `true`, gate execution with `DurableReceiptStore::begin_or_reconcile_with_workspace` using `req.request_id` (matching `ket.operationId`), return existing results on `AlreadyCompleted`, reject concurrent duplicates on `AlreadyInFlight`, and persist `record_terminal` on completion.
   - `reconcile_receipt(ctx, req)`: delegate to `DurableReceiptStore::reconcile_with_workspace` for the authenticated `ctx.verified_caller.actor_id()` and resolved `ctx.store`.
   - `resume_subscription(ctx, req, cursor_mac_key)`: parse `DecodedCursorToken::parse(&req.cursor_token)` (`ket-cur-v1.` for unrestricted readers, fixed-length AES-256-GCM sealed `ket-cur-v2.` for restricted readers), validate `SubscriptionFilter` against live workspace authority, compute `compute_subscription_scope_digest_for_filter` from `ctx.verified_caller.effective_policy_fingerprint()`, and deliver bounded, redacted committed semantic events (`symbol.changed`, `dependency.changed`, `finality.*`/`verification.*`, `proposal.*`, `lens.drift`, etc.) with `maxEvents`/`maxBytes` backpressure (`hasMore`, `truncated`, and explicit `EventExceedsByteBudget` / `OfflineGap` resets) from the store's durable `.ket/service-events.json` journal. Restricted subscribers receive caller-local virtual sequences, caller-scoped opaque `eventId`s, `"scoped"` frontiers, and zero global count or hidden `goalId` exposure across `subscribe`, `resume`, and `reset`.
2. **Start, drain, and fence the service:**
   - Construct `ServiceIpcServer::start(per_user_state_dir, 0, service_offer, clock, handler)`.
   - On `ket service enable`: call `OwnershipCoordinator::begin_enable_handoff`, launch the background service, and verify readiness via `connect_or_select_backend(..., ServiceModePolicy::Enabled, ...)` before reporting success.
   - On `ket service stop`: call `ServiceIpcServer::stop_intentionally(wait_policy)` (drains in-flight mutations with bounded wait and records `IntentionallyStopped` while `ServiceModePolicy::Enabled` remains active).
   - On `ket service disable` / `uninstall`: call `ServiceIpcServer::disable_and_release(wait_policy)` (fences mutations, waits up to `handoff_drain_timeout`, stops listener, and restores `OwnershipPhase::Standalone`).
   - On `#409` upgrade / `ket service restart`: call `begin_drain(DrainReason::Upgrade { target_software_version }, wait_policy)` to fence and drain in-flight mutations within the bound before switching binaries; clients reconnect via `connect_or_select_backend`, reconcile via `/v1/receipts/reconcile`, and resume cursors via `/v1/subscriptions/resume` (`CursorResetReason::EpochRolledOver`).
3. **Wire CLI / MCP backend selection:**
   - Read the user's configured `ServiceModePolicy` (defaulting to `ServiceModePolicy::Disabled`).
   - Call `connect_or_select_backend(&coordinator, mode, client_id, caller_id, ...)` with the caller's identity pinned to the session.
   - Never catch a `ServiceModePolicy::Enabled` error and silently fall back to embedded execution.

### Speculative warmup permissions

`warmup.status` requires `ReadStatus`. Enabling, disabling, triggering and notifying changes require `ManagePolicy` because scheduled work runs under the enrolled actor's authority.
