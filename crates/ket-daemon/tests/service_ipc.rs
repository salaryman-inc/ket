//! Comprehensive security, negative, and crash-recovery integration tests for `#410`
//! authenticated per-user service IPC primitives.

use ket_core::{EventReplayBuffer, VerificationResult, VerificationTimings};
use ket_crypto::{ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::{LifecycleClock, ManualClock};
use ket_daemon::service_ipc::{
    accept_handshake, build_handshake_request, compute_payload_digest_sha512,
    compute_subscription_scope_digest, connect_or_select_backend, discover_service_descriptor,
    negotiate_contract, plan_bound_cursor_resume, reject_private_key_material,
    verify_handshake_response, wait_until_ready, AgentAccessRequest, AgentAuthorizer,
    AgentCredentialPresentation, AgentOperation, AuthenticatedDispatchEnvelope,
    AuthenticatedRequestContext, BackendSelection, BoundServiceRequest, BoundSubscriptionCursor,
    BoundedWaitPolicy, CallerBinding, CanonicalStoreIdentity, CursorResetReason,
    CursorResumeContext, CursorResumeDecision, DescriptorDiscovery, DrainReason,
    DurableReceiptStore, HandshakeRequest, HandshakeResponse, MutationReceiptStatus,
    NegotiationOffer, NonceReplayWindow, OwnershipCoordinator, OwnershipPhase, ProbeOutcome,
    ProtocolVersionRange, ReceiptLookupKey, ReconcileReceiptRequest, ReconciliationOutcome,
    ResumeSubscriptionRequest, ResumeSubscriptionResponse, SelectedBackendClient,
    ServiceCapability, ServiceIdentity, ServiceIpcClient, ServiceIpcHandler, ServiceIpcServer,
    ServiceModePolicy, StoreRequestBinding, VerifiedAgentAuthority, HEADER_IPC_SERVER_MAC,
};
use ket_daemon::{
    init_ket_workspace_in, land_human_lens_with_options, open_human_lens, KetWorkspaceServer,
    LensLandOptions, McpProfile, WorkspaceError, WorkspaceErrorCode, WorkspaceResult,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

struct TestWorkspaceFixture {
    source_dir: PathBuf,
    store_root: PathBuf,
    key_home: PathBuf,
    admin: ActorKeyPair,
    store: CanonicalStoreIdentity,
    ws: KetWorkspaceServer,
}

fn open_fresh_workspace(
    source_dir: &Path,
    store_root: &Path,
    key_home: &Path,
) -> KetWorkspaceServer {
    let mut ws = KetWorkspaceServer::new(
        source_dir,
        Some(store_root.to_path_buf()),
        McpProfile::Agent,
    )
    .expect("reopen ket workspace")
    .with_key_home(key_home);
    attach_fast_verifier(&mut ws);
    ws
}

fn init_test_workspace(dir: &Path, filename: &str, source_body: &str) -> TestWorkspaceFixture {
    let source_dir = dir.join("src");
    let store_root = dir.join("store");
    let key_home = dir.join("ket-home");
    fs::create_dir_all(&source_dir).expect("create source dir");
    fs::create_dir_all(&store_root).expect("create store dir");
    fs::create_dir_all(&key_home).expect("create key home");
    fs::write(source_dir.join(filename), source_body).expect("write fixture source");

    let (_cfg, _key_path, admin) =
        init_ket_workspace_in(&store_root, "human-admin", Some(&key_home))
            .expect("init ket workspace");
    let mut ws = KetWorkspaceServer::new(
        &source_dir,
        Some(store_root.clone()),
        McpProfile::Agent,
    )
    .expect("open ket workspace")
    .with_key_home(&key_home);
    attach_fast_verifier(&mut ws);

    let store = CanonicalStoreIdentity::from_workspace(&ws).expect("canonical store");
    TestWorkspaceFixture {
        source_dir,
        store_root,
        key_home,
        admin,
        store,
        ws,
    }
}

fn issue_scoped_agent_cert(
    ws: &mut KetWorkspaceServer,
    issuer: &ActorKeyPair,
    agent_id: &str,
    scope: CertScope,
    ttl_secs: u64,
) -> (ActorKeyPair, ShortLivedCert) {
    let agent_kp = ActorKeyPair::generate(agent_id).expect("generate agent key");
    let base_policy = CapabilityPolicy {
        allowed_nodes: vec!["*".to_owned()],
        allowed_read_modules: vec!["*".to_owned()],
        can_land_lens: true,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent(agent_id, &agent_kp.public_key_b64, base_policy);

    let cert = ws
        .issue_cert_by(
            issuer,
            None,
            &agent_kp.public_only(),
            ttl_secs,
            vec!["*".to_owned()],
            scope,
        )
        .expect("issue scoped cert");
    (agent_kp, cert)
}

struct MultiStoreHarness {
    stores: Mutex<HashMap<String, StoreSlot>>,
}

struct StoreSlot {
    store: CanonicalStoreIdentity,
    workspace: KetWorkspaceServer,
    receipts: DurableReceiptStore,
    stream_epoch: String,
    replay: EventReplayBuffer<Value>,
}

impl MultiStoreHarness {
    fn new() -> Self {
        Self {
            stores: Mutex::new(HashMap::new()),
        }
    }

    fn insert_store(
        &self,
        store: CanonicalStoreIdentity,
        workspace: KetWorkspaceServer,
        receipt_dir: &Path,
        stream_epoch: &str,
    ) {
        let mut guard = self.stores.lock().expect("lock stores");
        guard.insert(
            store.workspace_id.clone(),
            StoreSlot {
                store,
                workspace,
                receipts: DurableReceiptStore::new(receipt_dir),
                stream_epoch: stream_epoch.to_owned(),
                replay: EventReplayBuffer::new(8),
            },
        );
    }

    fn push_event(&self, workspace_id: &str, payload: &Value) -> u64 {
        let mut guard = self.stores.lock().expect("lock stores");
        let slot = guard.get_mut(workspace_id).expect("store exists");
        let (seq, _) = slot.replay.push_with(|s| json!({ "seq": s, "data": payload }));
        seq
    }

    fn with_workspace_mut<R>(
        &self,
        workspace_id: &str,
        f: impl FnOnce(&mut KetWorkspaceServer) -> R,
    ) -> R {
        let mut guard = self.stores.lock().expect("lock stores");
        let slot = guard.get_mut(workspace_id).expect("store exists");
        f(&mut slot.workspace)
    }

    fn store_receipts(&self, workspace_id: &str) -> DurableReceiptStore {
        let guard = self.stores.lock().expect("lock stores");
        guard.get(workspace_id).expect("store exists").receipts.clone()
    }
}

impl ServiceIpcHandler for MultiStoreHarness {
    fn resolve_store(&self, workspace_id: &str) -> WorkspaceResult<CanonicalStoreIdentity> {
        let guard = self.stores.lock().expect("lock stores");
        guard
            .get(workspace_id)
            .map(|slot| slot.store.clone())
            .ok_or_else(|| {
                WorkspaceError::missing_dependency(format!("Unknown workspace '{workspace_id}'"))
            })
    }

    fn verify_agent(
        &self,
        store: &CanonicalStoreIdentity,
        presentation: &AgentCredentialPresentation,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        replay_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedAgentAuthority> {
        let guard = self.stores.lock().expect("lock stores");
        let slot = guard.get(&store.workspace_id).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!("Unknown workspace '{}'", store.workspace_id))
        })?;
        AgentAuthorizer::verify_request(
            &slot.workspace,
            store,
            presentation,
            access,
            method,
            body,
            clock,
            replay_window,
        )
    }

    fn handle_request(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<Value> {
        Ok(json!({
            "ok": true,
            "workspaceId": ctx.store.workspace_id,
            "operation": request.operation,
            "requestId": request.request_id,
            "callerId": request.caller.caller_id,
            "agentActorId": ctx.verified_agent.as_ref().map(|a| a.actor_id.clone()),
            "serviceEpoch": ctx.service_epoch,
        }))
    }

    fn reconcile_receipt(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &ReconcileReceiptRequest,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        let mut guard = self.stores.lock().expect("lock stores");
        let slot = guard.get_mut(&ctx.store.workspace_id).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Unknown workspace '{}'",
                ctx.store.workspace_id
            ))
        })?;
        let key = ReceiptLookupKey {
            request_id: request.request.request_id.clone(),
            workspace_id: ctx.store.workspace_id.clone(),
            actor_id: request.request.caller.caller_id.clone(),
            operation: request.request.operation.clone(),
            payload_digest_sha512: request.payload_digest_sha512.clone(),
            expected_patch_digest_sha512: request.expected_patch_digest_sha512.clone(),
        };
        let clock = ManualClock::new(now_unix());
        slot.receipts.reconcile_with_workspace(
            &mut slot.workspace,
            &key,
            &ctx.service_id,
            ctx.service_epoch,
            &clock,
        )
    }

    fn resume_subscription(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &ResumeSubscriptionRequest,
        cursor_mac_key: &[u8; 32],
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        let guard = self.stores.lock().expect("lock stores");
        let slot = guard.get(&ctx.store.workspace_id).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Unknown workspace '{}'",
                ctx.store.workspace_id
            ))
        })?;
        let cursor = BoundSubscriptionCursor::decode_token(&request.cursor_token)?;
        let policy_fp = ctx.verified_agent.as_ref().map_or_else(
            || "caller-default".to_owned(),
            |a| a.effective_policy_fingerprint.clone(),
        );
        let scope_digest = compute_subscription_scope_digest(
            &ctx.store.workspace_id,
            &request.request.caller.caller_id,
            &policy_fp,
            request.module_filter.as_deref(),
        );
        let resume_ctx = CursorResumeContext {
            mac_key: cursor_mac_key,
            workspace_id: &ctx.store.workspace_id,
            service_epoch: ctx.service_epoch,
            stream_epoch: &slot.stream_epoch,
            authenticated_actor_id: &request.request.caller.caller_id,
            current_scope_digest_sha256: &scope_digest,
            current_frontier: slot.workspace.repo.frontier_id(),
        };
        match plan_bound_cursor_resume(&cursor, &resume_ctx, &slot.replay)? {
            CursorResumeDecision::Replay {
                events,
                next_cursor,
            } => Ok(ResumeSubscriptionResponse::Replay {
                events,
                next_cursor_token: next_cursor.encode_token()?,
                next_cursor,
            }),
            CursorResumeDecision::ResetRequired {
                reason,
                current_frontier,
                earliest_available_seq,
                latest_seq,
                fresh_cursor,
            } => Ok(ResumeSubscriptionResponse::ResetRequired {
                reason,
                current_frontier,
                earliest_available_seq,
                latest_seq,
                fresh_cursor_token: fresh_cursor.encode_token()?,
                fresh_cursor,
            }),
        }
    }
}

#[test]
fn version_range_and_capability_negotiation_handles_matches_and_explicit_mismatches() {
    let client = NegotiationOffer {
        protocol_range: ProtocolVersionRange::new(1, 3).expect("valid range"),
        required_capabilities: BTreeSet::from([
            ServiceCapability::StoreMultiplexing,
            ServiceCapability::MutualAuth,
        ]),
        optional_capabilities: BTreeSet::from([
            ServiceCapability::UpgradeDrain,
            ServiceCapability::Custom("future_opt".to_owned()),
        ]),
        software_version: "0.2.0".to_owned(),
    };
    let service = NegotiationOffer {
        protocol_range: ProtocolVersionRange::new(2, 4).expect("valid range"),
        required_capabilities: BTreeSet::from([ServiceCapability::MutualAuth]),
        optional_capabilities: BTreeSet::from([
            ServiceCapability::StoreMultiplexing,
            ServiceCapability::UpgradeDrain,
        ]),
        software_version: "0.3.0".to_owned(),
    };

    let negotiated = negotiate_contract(&client, &service).expect("overlap should negotiate");
    assert_eq!(negotiated.protocol_version, 3);
    assert!(negotiated.supports(&ServiceCapability::StoreMultiplexing));
    assert!(negotiated.supports(&ServiceCapability::UpgradeDrain));
    assert!(!negotiated.supports(&ServiceCapability::Custom("future_opt".to_owned())));

    let old_client = NegotiationOffer {
        protocol_range: ProtocolVersionRange::new(1, 1).expect("valid range"),
        ..NegotiationOffer::default_v1()
    };
    let newer_service = NegotiationOffer {
        protocol_range: ProtocolVersionRange::new(2, 3).expect("valid range"),
        ..NegotiationOffer::default_v1()
    };
    let mismatch = negotiate_contract(&old_client, &newer_service).expect_err("disjoint ranges");
    assert_eq!(mismatch.code, WorkspaceErrorCode::ServiceUnavailable);
    assert!(!mismatch.next_steps.is_empty());
    assert_eq!(
        mismatch
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("incompatible_version_range")
    );

    let mut demanding_client = NegotiationOffer::default_v1();
    demanding_client
        .required_capabilities
        .insert(ServiceCapability::Custom("required_v2_feature".to_owned()));
    let cap_err = negotiate_contract(&demanding_client, &NegotiationOffer::default_v1())
        .expect_err("missing required capability");
    assert_eq!(cap_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        cap_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("missing_required_capabilities")
    );

    assert_eq!(
        ProtocolVersionRange::new(0, 1).unwrap_err().code,
        WorkspaceErrorCode::InvalidInvocation
    );
    assert_eq!(
        ProtocolVersionRange::new(3, 1).unwrap_err().code,
        WorkspaceErrorCode::InvalidInvocation
    );
}

#[test]
fn single_loopback_endpoint_multiplexes_stores_and_rejects_cross_store_or_key_leaks() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let primary = init_test_workspace(
        &tmp.path().join("repo-primary"),
        "alpha.txt",
        "primary workspace genesis document\n",
    );
    let secondary = init_test_workspace(
        &tmp.path().join("repo-secondary"),
        "beta.txt",
        "secondary workspace genesis document\n",
    );
    assert_ne!(primary.store.workspace_id, secondary.store.workspace_id);

    let store_primary = primary.store.clone();
    let store_secondary = secondary.store.clone();
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store_primary.clone(),
        primary.ws,
        &tmp.path().join("receipts-primary"),
        "epoch-primary-1",
    );
    harness.insert_store(
        store_secondary.clone(),
        secondary.ws,
        &tmp.path().join("receipts-secondary"),
        "epoch-secondary-1",
    );

    let clock = Arc::new(ManualClock::new(now_unix()));
    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        harness,
    )
    .expect("start loopback service");

    let client = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-caller-1",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("mutual handshake");

    let health = client.health(clock.as_ref()).expect("authenticated health");
    assert_eq!(health.service_id, server.descriptor().service_id);
    assert!(!health.draining);

    let req_primary = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client.session().contract.protocol_version,
            service_epoch: client.session().service_epoch,
            request_id: "op_store_primary_1".to_owned(),
            operation: "workspace.status".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "cli-caller-1".to_owned(),
                client_id: "cli-caller-1".to_owned(),
                requires_agent_credential: false,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: json!({ "detail": "summary" }),
        },
        agent_credential: None,
        agent_operation: None,
        repo_name: None,
    };
    let resp_primary = client
        .dispatch(&req_primary, clock.as_ref())
        .expect("route primary store");
    assert_eq!(resp_primary["workspaceId"], store_primary.workspace_id);

    let req_secondary = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_store_secondary_1".to_owned(),
            store: StoreRequestBinding::from(&store_secondary),
            ..req_primary.request.clone()
        },
        ..req_primary.clone()
    };
    let resp_secondary = client
        .dispatch(&req_secondary, clock.as_ref())
        .expect("route secondary store");
    assert_eq!(resp_secondary["workspaceId"], store_secondary.workspace_id);

    let cross_store_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_cross_store".to_owned(),
            store: StoreRequestBinding {
                workspace_id: store_primary.workspace_id,
                store_root: Some(store_secondary.canonical_store_root),
                store_fingerprint: Some(store_primary.store_fingerprint),
            },
            ..req_primary.request.clone()
        },
        ..req_primary.clone()
    };
    let cross_err = client
        .dispatch(&cross_store_req, clock.as_ref())
        .expect_err("cross-store root mismatch must fail closed");
    assert_eq!(cross_err.code, WorkspaceErrorCode::PermissionDenied);

    let bad_caller_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_bad_caller".to_owned(),
            caller: CallerBinding {
                caller_id: "cli-caller-1".to_owned(),
                client_id: "different-client".to_owned(),
                requires_agent_credential: false,
            },
            ..req_primary.request.clone()
        },
        ..req_primary
    };
    let caller_err = client
        .dispatch(&bad_caller_req, clock.as_ref())
        .expect_err("mismatched clientId must fail closed");
    assert_eq!(caller_err.code, WorkspaceErrorCode::PermissionDenied);

    let leaked_key_payload = json!({
        "signer": {
            "actorId": "alice",
            "privateKeyB64": "SECRET_MATERIAL"
        }
    });
    assert_eq!(
        reject_private_key_material(&leaked_key_payload)
            .unwrap_err()
            .code,
        WorkspaceErrorCode::InvalidInvocation
    );
    let leaked_pem =
        json!({ "key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----" });
    assert_eq!(
        reject_private_key_material(&leaked_pem).unwrap_err().code,
        WorkspaceErrorCode::InvalidInvocation
    );

    let mut bad_desc = server.descriptor().clone();
    bad_desc.service_public_key.private_key_b64 = Some("NEVER_ALLOWED".to_owned());
    assert_eq!(
        bad_desc.validate().unwrap_err().code,
        WorkspaceErrorCode::IntegrityError
    );
}

#[test]
fn rejects_spoofed_endpoints_denied_clients_and_replayed_handshakes() {
    let clock = ManualClock::new(now_unix());

    let rogue_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind rogue listener");
    let rogue_addr = format!("http://{}", rogue_listener.local_addr().expect("local addr"));
    let real_identity = ServiceIdentity::generate(
        rogue_addr.clone(),
        1,
        &NegotiationOffer::default_v1(),
        clock.now_unix_secs(),
    )
    .expect("generate real identity");
    let descriptor = real_identity.descriptor().clone();
    let rogue_identity = ServiceIdentity::generate(
        rogue_addr,
        1,
        &NegotiationOffer::default_v1(),
        clock.now_unix_secs(),
    )
    .expect("generate rogue identity");

    let rogue_handle = thread::spawn(move || {
        let (mut stream, _) = rogue_listener.accept().expect("accept client");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = stream.read(&mut buf).expect("read http");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let headers_str = String::from_utf8_lossy(&raw[..pos]);
                    for line in headers_str.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if raw.len() >= end + content_len {
                    break;
                }
            }
        }
        let body_start = header_end.unwrap_or(raw.len());
        let body = &raw[body_start..raw.len().min(body_start + content_len)];
        let handshake_req: HandshakeRequest = serde_json::from_slice(body).expect("parse req");
        let forged = HandshakeResponse {
            service_id: handshake_req.service_id,
            service_epoch: handshake_req.service_epoch,
            session_id: "sess_forged".to_owned(),
            client_id: handshake_req.client_id,
            client_nonce: handshake_req.client_nonce,
            server_nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            timestamp_unix: handshake_req.timestamp_unix,
            contract: negotiate_contract(&handshake_req.offer, &NegotiationOffer::default_v1())
                .expect("contract"),
            server_proof_hex: "00".repeat(32),
            server_signature_b64: rogue_identity
                .sign_service_bytes(b"forged")
                .expect("forged sig"),
        };
        let payload = serde_json::to_vec(&forged).expect("encode forged");
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(http.as_bytes()).expect("write header");
        stream.write_all(&payload).expect("write body");
    });

    let spoof_err = ServiceIpcClient::connect(
        &descriptor,
        "honest-client",
        NegotiationOffer::default_v1(),
        &clock,
        Some(Duration::from_secs(5)),
    )
    .expect_err("spoofed loopback listener must be rejected");
    assert_eq!(spoof_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        spoof_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("spoofed_service_hmac")
    );
    rogue_handle.join().expect("join rogue thread");

    let replay_window = NonceReplayWindow::default_window();
    let valid_req = build_handshake_request(
        &descriptor,
        "client-1",
        NegotiationOffer::default_v1(),
        &clock,
    )
    .expect("build handshake");

    let mut wrong_secret_req = valid_req.clone();
    wrong_secret_req.client_proof_hex = "ff".repeat(32);
    let denied_err = accept_handshake(
        &real_identity,
        &NegotiationOffer::default_v1(),
        &wrong_secret_req,
        &clock,
        &replay_window,
    )
    .expect_err("wrong secret must be denied");
    assert_eq!(denied_err.code, WorkspaceErrorCode::PermissionDenied);

    let (resp, _session) = accept_handshake(
        &real_identity,
        &NegotiationOffer::default_v1(),
        &valid_req,
        &clock,
        &replay_window,
    )
    .expect("first handshake succeeds");
    let _client_session =
        verify_handshake_response(&descriptor, &valid_req, &resp, &clock).expect("verify resp");

    let replay_err = accept_handshake(
        &real_identity,
        &NegotiationOffer::default_v1(),
        &valid_req,
        &clock,
        &replay_window,
    )
    .expect_err("replayed handshake nonce must fail closed");
    assert_eq!(replay_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        replay_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("replayed_nonce")
    );

    let mut tampered_sig_resp = resp;
    tampered_sig_resp.server_signature_b64 = "AAAA".to_owned();
    let sig_err = verify_handshake_response(&descriptor, &valid_req, &tampered_sig_resp, &clock)
        .expect_err("corrupted ML-DSA-87 server signature must fail");
    assert_eq!(sig_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        sig_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("spoofed_service_signature")
    );

    let _ = HEADER_IPC_SERVER_MAC;
}

#[test]
fn independent_agent_credentials_enforce_scope_expiry_workspace_binding_confusion_and_revocation_across_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let mut primary = init_test_workspace(
        &tmp.path().join("repo-primary"),
        "alpha.txt",
        "primary workspace genesis document\n",
    );
    let secondary = init_test_workspace(
        &tmp.path().join("repo-secondary"),
        "beta.txt",
        "secondary workspace genesis document\n",
    );

    let store_primary = primary.store.clone();
    let store_secondary = secondary.store.clone();
    let scope_alpha = CertScope {
        allowed_modules: vec!["src/app/*".to_owned()],
        allowed_read_modules: vec!["src/app/*".to_owned()],
        allowed_repos: vec![store_primary.workspace_id.clone()],
        can_land_lens: true,
        can_sync_remote: false,
        ..CertScope::default()
    };
    let (alpha_kp, alpha_cert) =
        issue_scoped_agent_cert(&mut primary.ws, &primary.admin, "agent-alpha", scope_alpha, 300);
    let (beta_kp, _beta_cert) = issue_scoped_agent_cert(
        &mut primary.ws,
        &primary.admin,
        "agent-beta",
        CertScope {
            allowed_repos: vec![store_primary.workspace_id.clone()],
            ..CertScope::default()
        },
        300,
    );

    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store_primary.clone(),
        primary.ws,
        &tmp.path().join("receipts-primary"),
        "epoch-primary-1",
    );
    harness.insert_store(
        store_secondary.clone(),
        secondary.ws,
        &tmp.path().join("receipts-secondary"),
        "epoch-secondary-1",
    );

    let clock = Arc::new(ManualClock::new(now_unix()));
    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start server");

    let client = ServiceIpcClient::connect(
        server.descriptor(),
        "agent-host-proc",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect");

    let payload = json!({ "module": "src/app/mod.rs" });
    let payload_bytes = serde_json::to_vec(&payload).expect("encode payload");

    let no_cred_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client.session().contract.protocol_version,
            service_epoch: client.session().service_epoch,
            request_id: "op_agent_no_cred".to_owned(),
            operation: "graph.read".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-alpha".to_owned(),
                client_id: "agent-host-proc".to_owned(),
                requires_agent_credential: true,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: payload.clone(),
        },
        agent_credential: None,
        agent_operation: Some(AgentOperation::ReadModule {
            module: "src/app/mod.rs".to_owned(),
        }),
        repo_name: None,
    };
    let os_only_err = client
        .dispatch(&no_cred_req, clock.as_ref())
        .expect_err("OS account session alone must not authorize an agent");
    assert_eq!(os_only_err.code, WorkspaceErrorCode::PermissionDenied);

    let valid_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_agent_ok_1",
        &payload_bytes,
        clock.as_ref(),
    )
    .expect("sign agent PoP");
    let ok_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_ok_1".to_owned(),
            ..no_cred_req.request.clone()
        },
        agent_credential: Some(valid_pres),
        ..no_cred_req.clone()
    };
    let ok_resp = client
        .dispatch(&ok_req, clock.as_ref())
        .expect("authorized agent read");
    assert_eq!(ok_resp["agentActorId"], "agent-alpha");

    let replay_pop_err = client
        .dispatch(&ok_req, clock.as_ref())
        .expect_err("replayed agent PoP nonce must be rejected");
    assert_eq!(replay_pop_err.code, WorkspaceErrorCode::PermissionDenied);

    let out_of_scope_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_agent_oos",
        &payload_bytes,
        clock.as_ref(),
    )
    .expect("sign PoP");
    let out_of_scope_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_oos".to_owned(),
            ..no_cred_req.request.clone()
        },
        agent_credential: Some(out_of_scope_pres),
        agent_operation: Some(AgentOperation::ReadModule {
            module: "src/secrets/vault.rs".to_owned(),
        }),
        repo_name: None,
    };
    let oos_err = client
        .dispatch(&out_of_scope_req, clock.as_ref())
        .expect_err("out-of-scope module read must be denied");
    assert_eq!(oos_err.code, WorkspaceErrorCode::PermissionDenied);

    let wrong_ws_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert.clone(),
        "POST",
        &store_secondary.workspace_id,
        "graph.read",
        "op_agent_ws_secondary",
        &payload_bytes,
        clock.as_ref(),
    )
    .expect("sign PoP for secondary workspace");
    let wrong_ws_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_ws_secondary".to_owned(),
            store: StoreRequestBinding::from(&store_secondary),
            ..no_cred_req.request.clone()
        },
        agent_credential: Some(wrong_ws_pres),
        ..no_cred_req.clone()
    };
    let wrong_ws_err = client
        .dispatch(&wrong_ws_req, clock.as_ref())
        .expect_err("unauthorized workspace access must be denied");
    assert_eq!(wrong_ws_err.code, WorkspaceErrorCode::PermissionDenied);

    let confusion_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_agent_confusion",
        &payload_bytes,
        clock.as_ref(),
    )
    .expect("sign PoP");
    let confusion_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_confusion".to_owned(),
            caller: CallerBinding {
                caller_id: "agent-beta".to_owned(),
                client_id: "agent-host-proc".to_owned(),
                requires_agent_credential: true,
            },
            ..no_cred_req.request.clone()
        },
        agent_credential: Some(confusion_pres),
        ..no_cred_req.clone()
    };
    let confusion_err = client
        .dispatch(&confusion_req, clock.as_ref())
        .expect_err("identity confusion must be denied");
    assert_eq!(confusion_err.code, WorkspaceErrorCode::PermissionDenied);

    assert!(AgentCredentialPresentation::sign_for_request(
        &beta_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_wrong_key",
        &payload_bytes,
        clock.as_ref(),
    )
    .is_err());

    clock.advance(Duration::from_secs(400));
    let expired_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_agent_expired",
        &payload_bytes,
        clock.as_ref(),
    )
    .expect("sign expired PoP");
    let expired_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_expired".to_owned(),
            ..no_cred_req.request.clone()
        },
        agent_credential: Some(expired_pres),
        ..no_cred_req
    };
    let expired_err = client
        .dispatch(&expired_req, clock.as_ref())
        .expect_err("expired credential must be denied");
    assert_eq!(expired_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        expired_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("cert_expired")
    );

    let fresh_clock = Arc::new(ManualClock::new(now_unix()));
    harness.with_workspace_mut(&store_primary.workspace_id, |ws| {
        ws.revoke_actor("agent-alpha").expect("durably revoke agent");
    });
    drop(server);

    let reloaded_ws = KetWorkspaceServer::new(
        &primary.source_dir,
        Some(primary.store_root.clone()),
        McpProfile::Agent,
    )
    .expect("reload primary ws after restart")
    .with_key_home(&primary.key_home);
    let restarted_harness = Arc::new(MultiStoreHarness::new());
    restarted_harness.insert_store(
        store_primary.clone(),
        reloaded_ws,
        &tmp.path().join("receipts-primary"),
        "epoch-primary-2",
    );
    let restarted_server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&fresh_clock) as Arc<dyn LifecycleClock>,
        restarted_harness,
    )
    .expect("restart server");
    let reconnected = ServiceIpcClient::connect(
        restarted_server.descriptor(),
        "agent-host-proc-2",
        NegotiationOffer::default_v1(),
        fresh_clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("reconnect after restart");

    let revoked_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert,
        "POST",
        &store_primary.workspace_id,
        "graph.read",
        "op_after_restart_revoked",
        &payload_bytes,
        fresh_clock.as_ref(),
    )
    .expect("sign PoP");
    let revoked_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: reconnected.session().contract.protocol_version,
            service_epoch: reconnected.session().service_epoch,
            request_id: "op_after_restart_revoked".to_owned(),
            operation: "graph.read".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-alpha".to_owned(),
                client_id: "agent-host-proc-2".to_owned(),
                requires_agent_credential: true,
            },
            expected_frontier: None,
            mutates_state: false,
            payload,
        },
        agent_credential: Some(revoked_pres),
        agent_operation: Some(AgentOperation::ReadModule {
            module: "src/app/mod.rs".to_owned(),
        }),
        repo_name: None,
    };
    let revoked_err = reconnected
        .dispatch(&revoked_req, fresh_clock.as_ref())
        .expect_err("revocation must persist across reconnect and restart");
    assert_eq!(revoked_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        revoked_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("actor_revoked")
    );
}

#[test]
fn durable_receipts_reconcile_crashes_before_and_after_405_commit_journal() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let receipt_dir = tmp.path().join("receipts");
    let lens_dir = tmp.path().join("lens");
    fs::create_dir_all(&lens_dir).expect("create lens dir");

    let fixture = init_test_workspace(
        &tmp.path().join("ws"),
        "notes.txt",
        "initial notes\n",
    );
    let store = fixture.store.clone();
    let admin = fixture.admin.clone();

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(store.clone(), fixture.ws, &receipt_dir, "epoch-1");

    let receipts = harness.store_receipts(&store.workspace_id);
    let digest_before = compute_payload_digest_sha512("lens.land", &json!({ "file": "a.ts" }))
        .expect("payload digest");
    let key_before = ReceiptLookupKey {
        request_id: "op_crash_before_commit".to_owned(),
        workspace_id: store.workspace_id.clone(),
        actor_id: admin.actor_id.clone(),
        operation: "lens.land".to_owned(),
        payload_digest_sha512: digest_before.clone(),
        expected_patch_digest_sha512: None,
    };
    receipts
        .begin_in_flight(&key_before, "svc_old", 1, clock.as_ref())
        .expect("record in-flight before crash");

    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start recovered service");
    let client = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-reconcile",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect");

    let reconcile_before = ReconcileReceiptRequest {
        request: BoundServiceRequest {
            protocol_version: client.session().contract.protocol_version,
            service_epoch: client.session().service_epoch,
            request_id: key_before.request_id,
            operation: "lens.land".to_owned(),
            store: StoreRequestBinding::from(&store),
            caller: CallerBinding {
                caller_id: admin.actor_id.clone(),
                client_id: "cli-reconcile".to_owned(),
                requires_agent_credential: false,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: json!({}),
        },
        payload_digest_sha512: digest_before,
        expected_patch_digest_sha512: None,
        agent_credential: None,
    };
    let outcome_before = client
        .reconcile_receipt(&reconcile_before, clock.as_ref())
        .expect("reconcile crash before commit");
    assert!(matches!(
        outcome_before,
        ReconciliationOutcome::SafeToRetry { .. }
    ));

    let digest_after = compute_payload_digest_sha512("lens.land", &json!({ "file": "calc.ts" }))
        .expect("payload digest");
    let key_after = ReceiptLookupKey {
        request_id: "op_crash_after_commit".to_owned(),
        workspace_id: store.workspace_id.clone(),
        actor_id: admin.actor_id.clone(),
        operation: "lens.land".to_owned(),
        payload_digest_sha512: digest_after.clone(),
        expected_patch_digest_sha512: None,
    };
    receipts
        .begin_in_flight(&key_after, "svc_old", 1, clock.as_ref())
        .expect("record in-flight before commit");

    harness.with_workspace_mut(&store.workspace_id, |ws| {
        let frontier = ws.repo.frontier_id();
        open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &frontier).expect("open lens");
        let notes_path = lens_dir.join("notes.txt");
        let mut src = fs::read_to_string(&notes_path).expect("read notes.txt");
        src.push_str("reconciled line\n");
        fs::write(&notes_path, src).expect("update notes.txt");
        let opts = LensLandOptions {
            signer: Some(admin.clone()),
            operation_id: Some(key_after.request_id.clone()),
            ..LensLandOptions::default()
        };
        let report = land_human_lens_with_options(
            &lens_dir,
            ws,
            &admin.actor_id,
            "add mul with durable operationId",
            None,
            &opts,
        )
        .expect("land into #405 commit journal");
        assert!(!report.landed_patches.is_empty());
    });

    let reconcile_after = ReconcileReceiptRequest {
        request: BoundServiceRequest {
            request_id: key_after.request_id,
            ..reconcile_before.request
        },
        payload_digest_sha512: digest_after,
        expected_patch_digest_sha512: None,
        agent_credential: None,
    };
    let outcome_after = client
        .reconcile_receipt(&reconcile_after, clock.as_ref())
        .expect("reconcile crash after commit");
    match outcome_after {
        ReconciliationOutcome::AlreadyCompleted {
            receipt,
            from_commit_journal,
        } => {
            assert!(from_commit_journal);
            assert!(matches!(
                receipt.status,
                MutationReceiptStatus::Committed { .. }
            ));
        }
        other => panic!("expected AlreadyCompleted from commit journal, got {other:?}"),
    }

    let conflicting_digest =
        compute_payload_digest_sha512("lens.land", &json!({ "file": "different.ts" }))
            .expect("conflicting digest");
    let conflict_req = ReconcileReceiptRequest {
        payload_digest_sha512: conflicting_digest,
        ..reconcile_after
    };
    let conflict_outcome = client
        .reconcile_receipt(&conflict_req, clock.as_ref())
        .expect("reconcile conflicting payload");
    assert!(matches!(
        conflict_outcome,
        ReconciliationOutcome::Conflict { .. }
    ));
}

#[test]
fn bound_subscription_cursors_resume_reject_confusion_and_roll_over_on_409_upgrade() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let primary = init_test_workspace(
        &tmp.path().join("repo-primary"),
        "alpha.txt",
        "primary workspace genesis document\n",
    );
    let secondary = init_test_workspace(
        &tmp.path().join("repo-secondary"),
        "beta.txt",
        "secondary workspace genesis document\n",
    );
    let store_primary = primary.store.clone();
    let store_secondary = secondary.store.clone();
    let frontier_primary = primary.ws.repo.frontier_id();

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness_v1 = Arc::new(MultiStoreHarness::new());
    harness_v1.insert_store(
        store_primary.clone(),
        primary.ws,
        &tmp.path().join("receipts-primary"),
        "stream-v1",
    );
    harness_v1.insert_store(
        store_secondary.clone(),
        secondary.ws,
        &tmp.path().join("receipts-secondary"),
        "stream-secondary-v1",
    );
    let _ = harness_v1.push_event(&store_primary.workspace_id, &json!("e1"));
    let seq2 = harness_v1.push_event(&store_primary.workspace_id, &json!("e2"));
    let _ = harness_v1.push_event(&store_primary.workspace_id, &json!("e3"));
    let _ = harness_v1.push_event(&store_primary.workspace_id, &json!("e4"));

    let server_v1 = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness_v1) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start v1 service");
    let client_v1 = ServiceIpcClient::connect(
        server_v1.descriptor(),
        "sub-client",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect v1");

    let scope_digest = compute_subscription_scope_digest(
        &store_primary.workspace_id,
        "sub-client",
        "caller-default",
        None,
    );
    let cursor_seq2 = BoundSubscriptionCursor::issue(
        server_v1.cursor_mac_key(),
        &store_primary.workspace_id,
        server_v1.descriptor().service_epoch,
        "stream-v1",
        "sub-client",
        &scope_digest,
        seq2,
        frontier_primary,
    )
    .expect("issue bound cursor");
    let cursor_token = cursor_seq2.encode_token().expect("encode cursor");

    let resume_req = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            protocol_version: client_v1.session().contract.protocol_version,
            service_epoch: client_v1.session().service_epoch,
            request_id: "op_sub_resume_1".to_owned(),
            operation: "events.resume".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "sub-client".to_owned(),
                client_id: "sub-client".to_owned(),
                requires_agent_credential: false,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: json!({}),
        },
        cursor_token: cursor_token.clone(),
        module_filter: None,
        agent_credential: None,
    };
    let resumed = client_v1
        .resume_subscription(&resume_req, clock.as_ref())
        .expect("resume from seq 2");
    match resumed {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor,
            ..
        } => {
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["data"], "e3");
            assert_eq!(events[1]["data"], "e4");
            assert_eq!(next_cursor.seq, 4);
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay, got {other:?}")
        }
    }

    let wrong_ws_resume = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            request_id: "op_sub_wrong_ws".to_owned(),
            store: StoreRequestBinding::from(&store_secondary),
            ..resume_req.request.clone()
        },
        cursor_token: cursor_token.clone(),
        ..resume_req.clone()
    };
    assert_eq!(
        client_v1
            .resume_subscription(&wrong_ws_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let mut tampered = cursor_seq2;
    tampered.seq = 1;
    let tampered_req = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            request_id: "op_sub_tampered".to_owned(),
            ..resume_req.request.clone()
        },
        cursor_token: tampered.encode_token().expect("encode tampered"),
        ..resume_req.clone()
    };
    assert_eq!(
        client_v1
            .resume_subscription(&tampered_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::IntegrityError
    );

    server_v1
        .begin_drain(
            DrainReason::Upgrade {
                target_software_version: "0.3.0".to_owned(),
            },
            BoundedWaitPolicy::default(),
        )
        .expect("enter #409 upgrade drain");
    assert!(client_v1.health(clock.as_ref()).expect("health").draining);

    let fenced_mut = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_fenced_during_upgrade".to_owned(),
            mutates_state: true,
            ..resume_req.request.clone()
        },
        agent_credential: None,
        agent_operation: None,
        repo_name: None,
    };
    let drain_err = client_v1
        .dispatch(&fenced_mut, clock.as_ref())
        .expect_err("mutations must be fenced while draining for #409 upgrade");
    assert_eq!(drain_err.code, WorkspaceErrorCode::ServiceUnavailable);

    drop(server_v1);

    let reloaded_primary = open_fresh_workspace(
        &primary.source_dir,
        &primary.store_root,
        &primary.key_home,
    );
    let harness_v2 = Arc::new(MultiStoreHarness::new());
    harness_v2.insert_store(
        store_primary,
        reloaded_primary,
        &tmp.path().join("receipts-primary"),
        "stream-v2",
    );
    let mut offer_v2 = NegotiationOffer::default_v1();
    offer_v2.software_version = "0.3.0".to_owned();
    let _server_v2 = ServiceIpcServer::start(
        &state_dir,
        0,
        offer_v2,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        harness_v2,
    )
    .expect("start upgraded v0.3.0 service");

    let coordinator = OwnershipCoordinator::new(&state_dir);
    let SelectedBackendClient::Service(client_v2) = connect_or_select_backend(
        &coordinator,
        ServiceModePolicy::Enabled,
        "sub-client",
        &NegotiationOffer::default_v1(),
        clock.as_ref(),
        BoundedWaitPolicy::default(),
        false,
    )
    .expect("reconnect after #409 upgrade") else {
        panic!("expected Service backend");
    };
    assert_eq!(
        client_v2.session().contract.service_software_version,
        "0.3.0"
    );

    let upgrade_resume = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            protocol_version: client_v2.session().contract.protocol_version,
            service_epoch: client_v2.session().service_epoch,
            request_id: "op_sub_after_upgrade".to_owned(),
            ..resume_req.request
        },
        cursor_token,
        module_filter: None,
        agent_credential: None,
    };
    let rollover = client_v2
        .resume_subscription(&upgrade_resume, clock.as_ref())
        .expect("resume across #409 upgrade");
    match rollover {
        ResumeSubscriptionResponse::ResetRequired {
            reason:
                CursorResetReason::EpochRolledOver {
                    previous_service_epoch,
                    current_service_epoch,
                    ..
                },
            fresh_cursor,
            ..
        } => {
            assert!(current_service_epoch > previous_service_epoch);
            assert_eq!(fresh_cursor.service_epoch, current_service_epoch);
            assert_eq!(fresh_cursor.stream_epoch, "stream-v2");
        }
        other => panic!("expected ResetRequired(EpochRolledOver), got {other:?}"),
    }
}

#[test]
fn ownership_fencing_blocks_competing_owners_silent_fallback_and_bounds_waits() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let clock = Arc::new(ManualClock::new(now_unix()));
    let coordinator = OwnershipCoordinator::new(&state_dir);

    assert!(matches!(
        coordinator
            .select_backend(ServiceModePolicy::Disabled, clock.as_ref())
            .expect("disabled selects embedded"),
        BackendSelection::Embedded
    ));

    let no_svc_err = coordinator
        .select_backend(ServiceModePolicy::Enabled, clock.as_ref())
        .expect_err("enabled with no service must never fall back to embedded");
    assert_eq!(no_svc_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert!(!no_svc_err.next_steps.is_empty());

    let handoff = coordinator
        .begin_enable_handoff(BoundedWaitPolicy::default(), clock.as_ref())
        .expect("begin enable handoff");
    assert!(matches!(
        handoff.phase,
        OwnershipPhase::HandoffToService { .. }
    ));
    assert_eq!(
        coordinator
            .select_backend(ServiceModePolicy::Disabled, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::ServiceUnavailable
    );

    let harness = Arc::new(MultiStoreHarness::new());
    let server1 = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start primary service owner");

    let competing_err = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect_err("second competing service owner must fail closed");
    assert_eq!(competing_err.code, WorkspaceErrorCode::Conflict);

    assert_eq!(
        coordinator
            .select_backend(ServiceModePolicy::Disabled, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::Conflict
    );

    let stopped_fence = server1.stop_intentionally().expect("intentional stop");
    assert!(matches!(
        stopped_fence.phase,
        OwnershipPhase::IntentionallyStopped { .. }
    ));
    let stop_err = coordinator
        .select_backend(ServiceModePolicy::Enabled, clock.as_ref())
        .expect_err("intentionally stopped service must not fall back silently");
    assert_eq!(stop_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        stop_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("service_intentionally_stopped")
    );

    let server2 = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("restart service after stop");
    server2.simulate_crash();
    assert!(matches!(
        discover_service_descriptor(&state_dir).expect("discover stale"),
        DescriptorDiscovery::Stale { .. }
    ));
    let crash_err = coordinator
        .select_backend(ServiceModePolicy::Enabled, clock.as_ref())
        .expect_err("crashed service must report crash, never silent fallback");
    assert_eq!(crash_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        crash_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("service_crashed")
    );

    let server3 = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        harness,
    )
    .expect("recover service after crash");
    let disabled_fence = server3
        .disable_and_release()
        .expect("disable handoff releases ownership");
    assert_eq!(disabled_fence.phase, OwnershipPhase::Standalone);
    assert!(matches!(
        coordinator
            .select_backend(ServiceModePolicy::Disabled, clock.as_ref())
            .expect("standalone restored after disable"),
        BackendSelection::Embedded
    ));

    let wait_clock = ManualClock::new(1_700_000_000);
    let wait_policy = BoundedWaitPolicy {
        readiness_timeout_ms: 100,
        restart_timeout_ms: 100,
        handoff_drain_timeout_ms: 100,
        poll_interval_ms: 25,
        max_attempts: 10,
    };
    let mut attempts = 0usize;
    let timeout_err = wait_until_ready(
        &wait_clock,
        Duration::from_millis(100),
        wait_policy,
        false,
        |_| {
            attempts += 1;
            wait_clock.advance(Duration::from_millis(30));
            ProbeOutcome::<()>::NotReady("still starting".to_owned())
        },
    )
    .expect_err("bounded wait must time out");
    assert_eq!(timeout_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(attempts, 4);

    let mut fatal_attempts = 0usize;
    let fatal_err = wait_until_ready(
        &wait_clock,
        Duration::from_millis(100),
        wait_policy,
        false,
        |_| {
            fatal_attempts += 1;
            ProbeOutcome::<()>::Fatal(WorkspaceError::permission_denied("spoofed endpoint"))
        },
    )
    .expect_err("fatal error must short-circuit immediately");
    assert_eq!(fatal_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(fatal_attempts, 1);
}

#[test]
fn incompatible_http_handshake_and_cursor_eviction_and_scope_change_fail_or_reset_explicitly() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let primary = init_test_workspace(
        &tmp.path().join("repo-primary"),
        "alpha.txt",
        "primary workspace genesis document\n",
    );
    let store_primary = primary.store.clone();
    let frontier = primary.ws.repo.frontier_id();

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store_primary.clone(),
        primary.ws,
        &tmp.path().join("receipts-primary"),
        "stream-evict-1",
    );
    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start server");

    let incompatible_offer = NegotiationOffer {
        protocol_range: ProtocolVersionRange::new(2, 3).expect("valid v2..=v3"),
        ..NegotiationOffer::default_v1()
    };
    let coordinator = OwnershipCoordinator::new(&state_dir);
    let mismatch_err = connect_or_select_backend(
        &coordinator,
        ServiceModePolicy::Enabled,
        "v2-client",
        &incompatible_offer,
        clock.as_ref(),
        BoundedWaitPolicy {
            readiness_timeout_ms: 500,
            restart_timeout_ms: 500,
            handoff_drain_timeout_ms: 500,
            poll_interval_ms: 10,
            max_attempts: 5,
        },
        false,
    )
    .expect_err("incompatible protocol version must fail immediately without fallback");
    assert_eq!(mismatch_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        mismatch_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("incompatible_version_range")
    );

    let client = ServiceIpcClient::connect(
        server.descriptor(),
        "cursor-client",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect compatible client");

    let seq1 = harness.push_event(&store_primary.workspace_id, &json!("e1"));
    for idx in 2..=12 {
        let _ = harness.push_event(&store_primary.workspace_id, &json!(format!("e{idx}")));
    }
    let scope_unfiltered = compute_subscription_scope_digest(
        &store_primary.workspace_id,
        "cursor-client",
        "caller-default",
        None,
    );
    let evicted_cursor = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store_primary.workspace_id,
        server.descriptor().service_epoch,
        "stream-evict-1",
        "cursor-client",
        &scope_unfiltered,
        seq1,
        frontier.clone(),
    )
    .expect("issue seq1 cursor");
    let evicted_req = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            protocol_version: client.session().contract.protocol_version,
            service_epoch: client.session().service_epoch,
            request_id: "op_cursor_evicted".to_owned(),
            operation: "events.resume".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "cursor-client".to_owned(),
                client_id: "cursor-client".to_owned(),
                requires_agent_credential: false,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: json!({}),
        },
        cursor_token: evicted_cursor.encode_token().expect("encode"),
        module_filter: None,
        agent_credential: None,
    };
    let evicted_resp = client
        .resume_subscription(&evicted_req, clock.as_ref())
        .expect("evicted cursor returns explicit reset");
    assert!(matches!(
        evicted_resp,
        ResumeSubscriptionResponse::ResetRequired {
            reason: CursorResetReason::WindowEvicted { .. },
            ..
        }
    ));

    let recent_cursor = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store_primary.workspace_id,
        server.descriptor().service_epoch,
        "stream-evict-1",
        "cursor-client",
        &scope_unfiltered,
        10,
        frontier,
    )
    .expect("issue recent cursor");
    let narrowed_req = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            request_id: "op_cursor_scope_changed".to_owned(),
            ..evicted_req.request
        },
        cursor_token: recent_cursor.encode_token().expect("encode"),
        module_filter: Some("src/narrow/*".to_owned()),
        agent_credential: None,
    };
    let narrowed_resp = client
        .resume_subscription(&narrowed_req, clock.as_ref())
        .expect("scope change returns explicit reset");
    assert!(matches!(
        narrowed_resp,
        ResumeSubscriptionResponse::ResetRequired {
            reason: CursorResetReason::ScopeChanged,
            ..
        }
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias_root = tmp.path().join("store-alias");
        symlink(&store_primary.canonical_store_root, &alias_root).expect("create alias symlink");
        let resolved_alias =
            CanonicalStoreIdentity::resolve(&alias_root, &store_primary.workspace_id)
                .expect("alias resolves to same canonical identity");
        assert_eq!(resolved_alias, store_primary);

        let fake_store = tmp.path().join("fake-store");
        fs::create_dir_all(&fake_store).expect("create fake store");
        symlink(
            store_primary.canonical_store_root.join(".ket"),
            fake_store.join(".ket"),
        )
        .expect("create symlinked .ket");
        let sym_err = CanonicalStoreIdentity::resolve(&fake_store, &store_primary.workspace_id)
            .expect_err("symlinked .ket directory must fail closed");
        assert_eq!(sym_err.code, WorkspaceErrorCode::IntegrityError);
    }
}

#[test]
fn rejects_forbidden_host_origin_headers_stale_epoch_and_revoked_agent_cursor_resume_after_upgrade()
{
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let mut primary = init_test_workspace(
        &tmp.path().join("repo-primary"),
        "alpha.txt",
        "primary workspace genesis document\n",
    );
    let store_primary = primary.store.clone();
    let frontier = primary.ws.repo.frontier_id();
    let scope_alpha = CertScope {
        allowed_modules: vec!["src/app/*".to_owned()],
        allowed_read_modules: vec!["src/app/*".to_owned()],
        allowed_repos: vec![store_primary.workspace_id.clone()],
        can_land_lens: true,
        ..CertScope::default()
    };
    let (alpha_kp, alpha_cert) = issue_scoped_agent_cert(
        &mut primary.ws,
        &primary.admin,
        "agent-sub",
        scope_alpha,
        300,
    );

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store_primary.clone(),
        primary.ws,
        &tmp.path().join("receipts-primary"),
        "stream-agent-1",
    );

    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start server");

    let host_port = server
        .descriptor()
        .addr
        .strip_prefix("http://")
        .expect("http prefix");
    let mut tcp = std::net::TcpStream::connect(host_port).expect("connect loopback");
    let bad_host_req = "POST /v1/handshake HTTP/1.1\r\nHost: evil.example:9999\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    tcp.write_all(bad_host_req.as_bytes()).expect("write bad host");
    let mut resp_text = String::new();
    tcp.read_to_string(&mut resp_text).expect("read bad host resp");
    assert!(
        resp_text.starts_with("HTTP/1.1 403"),
        "expected 403 for forbidden Host header, got: {resp_text}"
    );

    let mut tcp_origin = std::net::TcpStream::connect(host_port).expect("connect loopback");
    let bad_origin_req = format!(
        "POST /v1/handshake HTTP/1.1\r\nHost: {host_port}\r\nOrigin: http://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    tcp_origin
        .write_all(bad_origin_req.as_bytes())
        .expect("write bad origin");
    let mut origin_resp = String::new();
    tcp_origin
        .read_to_string(&mut origin_resp)
        .expect("read bad origin resp");
    assert!(
        origin_resp.starts_with("HTTP/1.1 403"),
        "expected 403 for forbidden Origin header, got: {origin_resp}"
    );

    let receipts = harness.store_receipts(&store_primary.workspace_id);
    let in_flight_digest = compute_payload_digest_sha512("lens.land", &json!({ "op": "live" }))
        .expect("digest");
    let in_flight_key = ReceiptLookupKey {
        request_id: "op_still_in_flight".to_owned(),
        workspace_id: store_primary.workspace_id.clone(),
        actor_id: "agent-sub".to_owned(),
        operation: "lens.land".to_owned(),
        payload_digest_sha512: in_flight_digest,
        expected_patch_digest_sha512: None,
    };
    receipts
        .begin_in_flight(
            &in_flight_key,
            &server.descriptor().service_id,
            server.descriptor().service_epoch,
            clock.as_ref(),
        )
        .expect("record live in-flight");
    let live_outcome = harness.with_workspace_mut(&store_primary.workspace_id, |ws| {
        receipts
            .reconcile_with_workspace(
                ws,
                &in_flight_key,
                &server.descriptor().service_id,
                server.descriptor().service_epoch,
                clock.as_ref(),
            )
            .expect("reconcile live in-flight")
    });
    assert!(matches!(
        live_outcome,
        ReconciliationOutcome::StillInFlight { .. }
    ));

    let scope_digest = compute_subscription_scope_digest(
        &store_primary.workspace_id,
        "agent-sub",
        "fp-initial",
        Some("src/app/*"),
    );
    let pre_upgrade_cursor = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store_primary.workspace_id,
        server.descriptor().service_epoch,
        "stream-agent-1",
        "agent-sub",
        &scope_digest,
        0,
        frontier,
    )
    .expect("issue pre-upgrade agent cursor");
    let cursor_token = pre_upgrade_cursor.encode_token().expect("encode cursor");

    harness.with_workspace_mut(&store_primary.workspace_id, |ws| {
        ws.revoke_actor("agent-sub")
            .expect("revoke agent before upgrade");
    });
    drop(server);

    let reloaded = open_fresh_workspace(
        &primary.source_dir,
        &primary.store_root,
        &primary.key_home,
    );
    let harness_v2 = Arc::new(MultiStoreHarness::new());
    harness_v2.insert_store(
        store_primary.clone(),
        reloaded,
        &tmp.path().join("receipts-primary"),
        "stream-agent-2",
    );
    let mut offer_v2 = NegotiationOffer::default_v1();
    offer_v2.software_version = "0.3.0".to_owned();
    let server_v2 = ServiceIpcServer::start(
        &state_dir,
        0,
        offer_v2,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        harness_v2,
    )
    .expect("start upgraded server");

    let client_v2 = ServiceIpcClient::connect(
        server_v2.descriptor(),
        "agent-host-upgraded",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("reconnect after upgrade");

    let stale_epoch_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client_v2.session().contract.protocol_version,
            service_epoch: client_v2.session().service_epoch.saturating_sub(1),
            request_id: "op_stale_epoch".to_owned(),
            operation: "workspace.status".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-host-upgraded".to_owned(),
                client_id: "agent-host-upgraded".to_owned(),
                requires_agent_credential: false,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: json!({}),
        },
        agent_credential: None,
        agent_operation: None,
        repo_name: None,
    };
    assert_eq!(
        client_v2
            .dispatch(&stale_epoch_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::StaleState
    );

    let resume_payload = json!({});
    let resume_payload_bytes = serde_json::to_vec(&resume_payload).expect("encode");
    let revoked_pres = AgentCredentialPresentation::sign_for_request(
        &alpha_kp,
        alpha_cert,
        "POST",
        &store_primary.workspace_id,
        "events.resume",
        "op_revoked_cursor_resume",
        &resume_payload_bytes,
        clock.as_ref(),
    )
    .expect("sign PoP");
    let revoked_resume = ResumeSubscriptionRequest {
        request: BoundServiceRequest {
            protocol_version: client_v2.session().contract.protocol_version,
            service_epoch: client_v2.session().service_epoch,
            request_id: "op_revoked_cursor_resume".to_owned(),
            operation: "events.resume".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-sub".to_owned(),
                client_id: "agent-host-upgraded".to_owned(),
                requires_agent_credential: true,
            },
            expected_frontier: None,
            mutates_state: false,
            payload: resume_payload,
        },
        cursor_token,
        module_filter: Some("src/app/*".to_owned()),
        agent_credential: Some(revoked_pres),
    };
    let revoked_resume_err = client_v2
        .resume_subscription(&revoked_resume, clock.as_ref())
        .expect_err("revoked agent must not resume cursor after #409 upgrade");
    assert_eq!(revoked_resume_err.code, WorkspaceErrorCode::PermissionDenied);
}
