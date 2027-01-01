//! Comprehensive security, negative, and crash-recovery integration tests for `#410`
//! authenticated per-user service IPC primitives.

use ket_core::{EventReplayBuffer, VerificationResult, VerificationTimings};
use ket_crypto::{ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::{LifecycleClock, ManualClock};
use ket_daemon::service_ipc::{
    accept_handshake, build_handshake_request, compute_payload_digest_sha512,
    compute_subscription_scope_digest, connect_or_select_backend, discover_service_descriptor,
    negotiate_contract, plan_bound_cursor_resume, reject_private_key_material,
    sign_dispatch_agent_credential, sign_dispatch_human_credential,
    sign_reconcile_agent_credential, sign_reconcile_human_credential, sign_resume_agent_credential,
    sign_resume_human_credential, verify_handshake_response, wait_until_ready, AgentAccessRequest,
    AgentAuthorizer, AgentCredentialPresentation, AgentOperation, AuthenticatedDispatchEnvelope,
    AuthenticatedRequestContext, BackendSelection, BeginMutationDecision, BoundServiceRequest,
    BoundSubscriptionCursor, BoundedWaitPolicy, CallerBinding, CallerCredential,
    CanonicalStoreIdentity, CursorResetReason, CursorResumeContext, CursorResumeDecision,
    DescriptorDiscovery, DrainReason, DurableReceiptStore, HandshakeRequest, HandshakeResponse,
    HumanProofOfPossession, MutationReceiptStatus, NegotiationOffer, NonceReplayWindow,
    OwnershipCoordinator, OwnershipPhase, ProbeOutcome, ProtocolVersionRange, ReceiptLookupKey,
    ReconcileReceiptRequest, ReconciliationOutcome, ResumeSubscriptionRequest,
    ResumeSubscriptionResponse, SelectedBackendClient, ServerOperationPolicy, ServiceCapability,
    ServiceIdentity, ServiceIpcClient, ServiceIpcHandler, ServiceIpcServer, ServiceModePolicy,
    StoreRequestBinding, VerifiedCallerAuthority, HEADER_IPC_SERVER_MAC,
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
use std::sync::{mpsc, Arc, Mutex};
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

fn sign_human_cred(
    human_key: &ActorKeyPair,
    store: &CanonicalStoreIdentity,
    operation: &str,
    request_id: &str,
    payload: &Value,
    clock: &dyn LifecycleClock,
) -> CallerCredential {
    let body = serde_json::to_vec(payload).expect("encode payload");
    CallerCredential::Human(
        HumanProofOfPossession::sign_for_request(
            human_key,
            "POST",
            store,
            operation,
            request_id,
            &body,
            clock,
        )
        .expect("sign human PoP"),
    )
}

fn sign_agent_cred(
    agent_key: &ActorKeyPair,
    cert: ShortLivedCert,
    store: &CanonicalStoreIdentity,
    operation: &str,
    request_id: &str,
    payload: &Value,
    clock: &dyn LifecycleClock,
) -> CallerCredential {
    let body = serde_json::to_vec(payload).expect("encode payload");
    CallerCredential::Agent(Box::new(
        AgentCredentialPresentation::sign_for_request(
            agent_key,
            cert,
            "POST",
            store,
            operation,
            request_id,
            &body,
            clock,
        )
        .expect("sign agent PoP"),
    ))
}

struct LazyStoreConfig {
    source_dir: PathBuf,
    key_home: PathBuf,
    receipt_dir: PathBuf,
    stream_epoch: String,
    canonical_repo_name: Option<String>,
}

struct MutationGateHook {
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

struct MultiStoreHarness {
    stores_by_fp: Mutex<HashMap<String, StoreSlot>>,
    lazy_configs_by_root: Mutex<HashMap<PathBuf, LazyStoreConfig>>,
    mutation_hook: Mutex<Option<Arc<MutationGateHook>>>,
}

struct StoreSlot {
    store: CanonicalStoreIdentity,
    workspace: KetWorkspaceServer,
    receipts: DurableReceiptStore,
    stream_epoch: String,
    canonical_repo_name: Option<String>,
    replay: EventReplayBuffer<Value>,
}

impl MultiStoreHarness {
    fn new() -> Self {
        Self {
            stores_by_fp: Mutex::new(HashMap::new()),
            lazy_configs_by_root: Mutex::new(HashMap::new()),
            mutation_hook: Mutex::new(None),
        }
    }

    fn insert_store(
        &self,
        store: CanonicalStoreIdentity,
        workspace: KetWorkspaceServer,
        receipt_dir: &Path,
        stream_epoch: &str,
    ) {
        let mut guard = self.stores_by_fp.lock().expect("lock stores");
        guard.insert(
            store.store_fingerprint.clone(),
            StoreSlot {
                store,
                workspace,
                receipts: DurableReceiptStore::new(receipt_dir),
                stream_epoch: stream_epoch.to_owned(),
                canonical_repo_name: None,
                replay: EventReplayBuffer::new(8),
            },
        );
    }

    fn allow_lazy_registration(
        &self,
        canonical_store_root: PathBuf,
        source_dir: PathBuf,
        key_home: PathBuf,
        receipt_dir: PathBuf,
        stream_epoch: &str,
        canonical_repo_name: Option<String>,
    ) {
        let mut guard = self.lazy_configs_by_root.lock().expect("lock lazy configs");
        guard.insert(
            canonical_store_root,
            LazyStoreConfig {
                source_dir,
                key_home,
                receipt_dir,
                stream_epoch: stream_epoch.to_owned(),
                canonical_repo_name,
            },
        );
    }

    fn set_mutation_gate(
        &self,
        entered_tx: mpsc::Sender<()>,
        release_rx: mpsc::Receiver<()>,
    ) {
        let mut guard = self.mutation_hook.lock().expect("lock mutation hook");
        *guard = Some(Arc::new(MutationGateHook {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        }));
    }

    fn clear_mutation_gate(&self) {
        let mut guard = self.mutation_hook.lock().expect("lock mutation hook");
        *guard = None;
    }

    fn push_event(&self, store_fingerprint: &str, payload: &Value) -> u64 {
        let mut guard = self.stores_by_fp.lock().expect("lock stores");
        let slot = guard.get_mut(store_fingerprint).expect("store exists");
        let (seq, _) = slot.replay.push_with(|s| json!({ "seq": s, "data": payload }));
        seq
    }

    fn with_workspace_mut<R>(
        &self,
        store_fingerprint: &str,
        f: impl FnOnce(&mut KetWorkspaceServer) -> R,
    ) -> R {
        let mut guard = self.stores_by_fp.lock().expect("lock stores");
        let slot = guard.get_mut(store_fingerprint).expect("store exists");
        f(&mut slot.workspace)
    }

    fn store_receipts(&self, store_fingerprint: &str) -> DurableReceiptStore {
        let guard = self.stores_by_fp.lock().expect("lock stores");
        guard
            .get(store_fingerprint)
            .expect("store exists")
            .receipts
            .clone()
    }

    fn registered_count(&self) -> usize {
        self.stores_by_fp.lock().expect("lock stores").len()
    }
}

impl ServiceIpcHandler for MultiStoreHarness {
    fn resolve_store(
        &self,
        binding: &StoreRequestBinding,
    ) -> WorkspaceResult<CanonicalStoreIdentity> {
        let mut stores = self.stores_by_fp.lock().expect("lock stores");
        if let Some(ref fp) = binding.store_fingerprint {
            if let Some(slot) = stores.get(fp) {
                return Ok(slot.store.clone());
            }
        }
        if let Some(ref raw_root) = binding.store_root {
            let canonical_root = fs::canonicalize(raw_root).map_err(|e| {
                WorkspaceError::from_io_error("Canonicalize store_root", &e)
            })?;
            if let Some(slot) = stores
                .values()
                .find(|slot| slot.store.canonical_store_root == canonical_root)
            {
                return Ok(slot.store.clone());
            }
            let lazy_opt = self
                .lazy_configs_by_root
                .lock()
                .expect("lock lazy configs")
                .remove(&canonical_root);
            if let Some(cfg) = lazy_opt {
                let ws = open_fresh_workspace(&cfg.source_dir, &canonical_root, &cfg.key_home);
                let store = CanonicalStoreIdentity::from_workspace(&ws)?;
                store.verify_binding(binding)?;
                stores.insert(
                    store.store_fingerprint.clone(),
                    StoreSlot {
                        store: store.clone(),
                        workspace: ws,
                        receipts: DurableReceiptStore::new(cfg.receipt_dir),
                        stream_epoch: cfg.stream_epoch,
                        canonical_repo_name: cfg.canonical_repo_name,
                        replay: EventReplayBuffer::new(8),
                    },
                );
                return Ok(store);
            }
        }
        let mut matching: Vec<CanonicalStoreIdentity> = stores
            .values()
            .filter(|slot| slot.store.workspace_id == binding.workspace_id)
            .map(|slot| slot.store.clone())
            .collect();
        if matching.len() == 1 {
            return Ok(matching.remove(0));
        }
        if matching.len() > 1 {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Ambiguous store binding for workspaceId '{}': supply storeRoot or storeFingerprint",
                binding.workspace_id
            )));
        }
        Err(WorkspaceError::missing_dependency(format!(
            "Unknown workspace '{}'",
            binding.workspace_id
        )))
    }

    fn classify_operation(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<ServerOperationPolicy> {
        let canonical_repo_name = self
            .stores_by_fp
            .lock()
            .expect("lock stores")
            .get(&store.store_fingerprint)
            .and_then(|slot| slot.canonical_repo_name.clone());
        match request.operation.as_str() {
            "workspace.status" => Ok(ServerOperationPolicy {
                mutates_state: false,
                required_operation: AgentOperation::ReadStatus,
                canonical_repo_name,
            }),
            "graph.read" => {
                let module = request
                    .payload
                    .get("module")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .ok_or_else(|| {
                        WorkspaceError::invalid_invocation(
                            "graph.read requires a non-empty payload.module",
                        )
                    })?;
                Ok(ServerOperationPolicy {
                    mutates_state: false,
                    required_operation: AgentOperation::ReadModule {
                        module: module.to_owned(),
                    },
                    canonical_repo_name,
                })
            }
            "lens.land" => Ok(ServerOperationPolicy {
                mutates_state: true,
                required_operation: AgentOperation::LandLens,
                canonical_repo_name,
            }),
            "remote.sync" => Ok(ServerOperationPolicy {
                mutates_state: true,
                required_operation: AgentOperation::SyncRemote,
                canonical_repo_name,
            }),
            other => Err(WorkspaceError::invalid_invocation(format!(
                "Unknown or unsupported service IPC operation '{other}'"
            ))
            .with_details(json!({
                "kind": "unknown_operation",
                "operation": other,
            }))),
        }
    }

    fn verify_caller(
        &self,
        store: &CanonicalStoreIdentity,
        credential: &CallerCredential,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        replay_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        let guard = self.stores_by_fp.lock().expect("lock stores");
        let slot = guard.get(&store.store_fingerprint).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Unknown store '{}'",
                store.store_fingerprint
            ))
        })?;
        AgentAuthorizer::verify_caller(
            &slot.workspace,
            store,
            credential,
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
        if ctx.operation_policy.mutates_state {
            let hook = self.mutation_hook.lock().expect("lock hook").clone();
            if let Some(hook) = hook {
                let tx = hook.entered_tx.lock().expect("lock entered").take();
                if let Some(tx) = tx {
                    let _ = tx.send(());
                }
                let rx = hook.release_rx.lock().expect("lock release").take();
                if let Some(rx) = rx {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
        }
        Ok(json!({
            "ok": true,
            "workspaceId": ctx.store.workspace_id,
            "storeFingerprint": ctx.store.store_fingerprint,
            "operation": request.operation,
            "requestId": request.request_id,
            "callerId": ctx.caller_id,
            "callerKind": if ctx.verified_caller.as_agent().is_some() { "agent" } else { "human" },
            "mutatesState": ctx.operation_policy.mutates_state,
            "serviceEpoch": ctx.service_epoch,
        }))
    }

    fn reconcile_receipt(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &ReconcileReceiptRequest,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        let mut guard = self.stores_by_fp.lock().expect("lock stores");
        let slot = guard.get_mut(&ctx.store.store_fingerprint).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Unknown store '{}'",
                ctx.store.store_fingerprint
            ))
        })?;
        let key = ReceiptLookupKey {
            request_id: request.request.request_id.clone(),
            workspace_id: ctx.store.workspace_id.clone(),
            actor_id: ctx.verified_caller.actor_id().to_owned(),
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
        let guard = self.stores_by_fp.lock().expect("lock stores");
        let slot = guard.get(&ctx.store.store_fingerprint).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Unknown store '{}'",
                ctx.store.store_fingerprint
            ))
        })?;
        let cursor = BoundSubscriptionCursor::decode_token(&request.cursor_token)?;
        let scope_digest = compute_subscription_scope_digest(
            &ctx.store.workspace_id,
            ctx.verified_caller.actor_id(),
            ctx.verified_caller.effective_policy_fingerprint(),
            request.module_filter.as_deref(),
        );
        let resume_ctx = CursorResumeContext {
            mac_key: cursor_mac_key,
            workspace_id: &ctx.store.workspace_id,
            service_epoch: ctx.service_epoch,
            stream_epoch: &slot.stream_epoch,
            authenticated_actor_id: ctx.verified_caller.actor_id(),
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
                has_more: false,
                truncated: false,
                earliest_available_seq: slot.replay.earliest_available_seq(),
                latest_seq: slot.replay.latest_seq(),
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
fn single_loopback_endpoint_multiplexes_stores_distinguishes_same_workspace_id_clones_and_blocks_unknown_ops()
{
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let clone_one = init_test_workspace(
        &tmp.path().join("clone-one"),
        "shared.txt",
        "identical genesis content\n",
    );
    let clone_two = init_test_workspace(
        &tmp.path().join("clone-two"),
        "shared.txt",
        "identical genesis content\n",
    );
    assert_eq!(clone_one.store.workspace_id, clone_two.store.workspace_id);
    assert_ne!(
        clone_one.store.store_fingerprint,
        clone_two.store.store_fingerprint
    );

    let store_one = clone_one.store.clone();
    let store_two = clone_two.store.clone();
    let admin_one = clone_one.admin.clone();
    let admin_two = clone_two.admin.clone();

    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store_one.clone(),
        clone_one.ws,
        &tmp.path().join("receipts-one"),
        "epoch-one-1",
    );
    drop(clone_two.ws);
    harness.allow_lazy_registration(
        store_two.canonical_store_root.clone(),
        clone_two.source_dir,
        clone_two.key_home,
        tmp.path().join("receipts-two"),
        "epoch-two-1",
        None,
    );
    assert_eq!(harness.registered_count(), 1);

    let clock = Arc::new(ManualClock::new(now_unix()));
    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start loopback service");

    let client = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-caller-1",
        "human-admin",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("mutual handshake");

    let health = client.health(clock.as_ref()).expect("authenticated health");
    assert_eq!(health.service_id, server.descriptor().service_id);
    assert!(!health.draining);
    assert_eq!(health.in_flight_mutations, 0);

    let payload = json!({ "detail": "summary" });
    let req_one = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client.session().contract.protocol_version,
            service_epoch: client.session().service_epoch,
            request_id: "op_clone_one_1".to_owned(),
            operation: "workspace.status".to_owned(),
            store: StoreRequestBinding::from(&store_one),
            caller: CallerBinding {
                caller_id: "human-admin".to_owned(),
                client_id: "cli-caller-1".to_owned(),
            },
            expected_frontier: None,
            payload: payload.clone(),
        },
        credential: sign_human_cred(
            &admin_one,
            &store_one,
            "workspace.status",
            "op_clone_one_1",
            &payload,
            clock.as_ref(),
        ),
    };
    let resp_one = client.dispatch(&req_one, clock.as_ref()).expect("route clone one");
    assert_eq!(resp_one["storeFingerprint"], store_one.store_fingerprint);
    assert_eq!(resp_one["callerKind"], "human");

    let req_two = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_clone_two_first_access".to_owned(),
            store: StoreRequestBinding {
                workspace_id: store_two.workspace_id.clone(),
                store_root: Some(store_two.canonical_store_root.clone()),
                store_fingerprint: None,
            },
            ..req_one.request.clone()
        },
        credential: sign_human_cred(
            &admin_two,
            &store_two,
            "workspace.status",
            "op_clone_two_first_access",
            &payload,
            clock.as_ref(),
        ),
    };
    let resp_two = client
        .dispatch(&req_two, clock.as_ref())
        .expect("lazy register and route clone two on first access");
    assert_eq!(resp_two["storeFingerprint"], store_two.store_fingerprint);
    assert_eq!(harness.registered_count(), 2);

    let cross_clone_proof_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_cross_clone_proof".to_owned(),
            store: StoreRequestBinding::from(&store_two),
            ..req_one.request.clone()
        },
        credential: sign_human_cred(
            &admin_two,
            &store_one,
            "workspace.status",
            "op_cross_clone_proof",
            &payload,
            clock.as_ref(),
        ),
    };
    assert_eq!(
        client
            .dispatch(&cross_clone_proof_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let unknown_op_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_unknown_op".to_owned(),
            operation: "evil.unregistered_op".to_owned(),
            ..req_one.request.clone()
        },
        credential: sign_human_cred(
            &admin_one,
            &store_one,
            "evil.unregistered_op",
            "op_unknown_op",
            &payload,
            clock.as_ref(),
        ),
    };
    let unknown_err = client
        .dispatch(&unknown_op_req, clock.as_ref())
        .expect_err("unknown operations must fail closed server-side");
    assert_eq!(unknown_err.code, WorkspaceErrorCode::InvalidInvocation);
    assert_eq!(
        unknown_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("unknown_operation")
    );

    let relabel_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_relabel_caller".to_owned(),
            caller: CallerBinding {
                caller_id: "other-caller".to_owned(),
                client_id: "cli-caller-1".to_owned(),
            },
            ..req_one.request
        },
        credential: sign_human_cred(
            &admin_one,
            &store_one,
            "workspace.status",
            "op_relabel_caller",
            &payload,
            clock.as_ref(),
        ),
    };
    let relabel_err = client
        .dispatch(&relabel_req, clock.as_ref())
        .expect_err("relabeling callerId mid-session must fail closed");
    assert_eq!(relabel_err.code, WorkspaceErrorCode::PermissionDenied);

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
            caller_id: handshake_req.caller_id,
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
        "human-admin",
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
        "human-admin",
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
fn independent_agent_and_separate_human_auth_enforce_scope_expiry_anti_relabeling_and_revocation_across_restart()
{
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

    let agent_client = ServiceIpcClient::connect(
        server.descriptor(),
        "agent-host-proc",
        "agent-alpha",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect as agent-alpha");

    let allowed_payload = json!({ "module": "src/app/mod.rs" });

    let spoof_human_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: agent_client.session().contract.protocol_version,
            service_epoch: agent_client.session().service_epoch,
            request_id: "op_agent_as_human".to_owned(),
            operation: "graph.read".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-alpha".to_owned(),
                client_id: "agent-host-proc".to_owned(),
            },
            expected_frontier: None,
            payload: allowed_payload.clone(),
        },
        credential: sign_human_cred(
            &alpha_kp,
            &store_primary,
            "graph.read",
            "op_agent_as_human",
            &allowed_payload,
            clock.as_ref(),
        ),
    };
    let agent_as_human_err = agent_client
        .dispatch(&spoof_human_req, clock.as_ref())
        .expect_err("agent must not bypass certificate checks via CallerCredential::Human");
    assert_eq!(agent_as_human_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        agent_as_human_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("agent_requires_certificate")
    );

    let ok_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_ok_1".to_owned(),
            ..spoof_human_req.request.clone()
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "graph.read",
            "op_agent_ok_1",
            &allowed_payload,
            clock.as_ref(),
        ),
    };
    let ok_resp = agent_client
        .dispatch(&ok_req, clock.as_ref())
        .expect("authorized agent read");
    assert_eq!(ok_resp["callerId"], "agent-alpha");
    assert_eq!(ok_resp["callerKind"], "agent");

    let replay_pop_err = agent_client
        .dispatch(&ok_req, clock.as_ref())
        .expect_err("replayed agent PoP nonce must be rejected");
    assert_eq!(replay_pop_err.code, WorkspaceErrorCode::PermissionDenied);

    let oos_payload = json!({ "module": "src/secrets/vault.rs" });
    let oos_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_oos".to_owned(),
            payload: oos_payload.clone(),
            ..spoof_human_req.request.clone()
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "graph.read",
            "op_agent_oos",
            &oos_payload,
            clock.as_ref(),
        ),
    };
    let oos_err = agent_client
        .dispatch(&oos_req, clock.as_ref())
        .expect_err("server-derived out-of-scope module read must be denied");
    assert_eq!(oos_err.code, WorkspaceErrorCode::PermissionDenied);

    let sync_payload = json!({ "remote": "origin" });
    let denied_sync_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_sync_denied".to_owned(),
            operation: "remote.sync".to_owned(),
            payload: sync_payload.clone(),
            ..spoof_human_req.request.clone()
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "remote.sync",
            "op_agent_sync_denied",
            &sync_payload,
            clock.as_ref(),
        ),
    };
    assert_eq!(
        agent_client
            .dispatch(&denied_sync_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let wrong_ws_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_ws_secondary".to_owned(),
            store: StoreRequestBinding::from(&store_secondary),
            ..spoof_human_req.request.clone()
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_secondary,
            "graph.read",
            "op_agent_ws_secondary",
            &allowed_payload,
            clock.as_ref(),
        ),
    };
    assert_eq!(
        agent_client
            .dispatch(&wrong_ws_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let beta_session = ServiceIpcClient::connect(
        server.descriptor(),
        "agent-host-proc",
        "agent-beta",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect as agent-beta");
    let confusion_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: beta_session.session().contract.protocol_version,
            service_epoch: beta_session.session().service_epoch,
            request_id: "op_agent_confusion".to_owned(),
            operation: "graph.read".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: "agent-beta".to_owned(),
                client_id: "agent-host-proc".to_owned(),
            },
            expected_frontier: None,
            payload: allowed_payload.clone(),
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "graph.read",
            "op_agent_confusion",
            &allowed_payload,
            clock.as_ref(),
        ),
    };
    assert_eq!(
        beta_session
            .dispatch(&confusion_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let payload_bytes = serde_json::to_vec(&allowed_payload).expect("encode");
    assert!(AgentCredentialPresentation::sign_for_request(
        &beta_kp,
        alpha_cert.clone(),
        "POST",
        &store_primary,
        "graph.read",
        "op_wrong_key",
        &payload_bytes,
        clock.as_ref(),
    )
    .is_err());

    clock.advance(Duration::from_secs(400));
    let expired_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_agent_expired".to_owned(),
            ..spoof_human_req.request
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "graph.read",
            "op_agent_expired",
            &allowed_payload,
            clock.as_ref(),
        ),
    };
    let expired_err = agent_client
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
    harness.with_workspace_mut(&store_primary.store_fingerprint, |ws| {
        ws.revoke_actor("agent-alpha").expect("durably revoke agent");
    });
    drop(server);

    let reloaded_ws = open_fresh_workspace(
        &primary.source_dir,
        &primary.store_root,
        &primary.key_home,
    );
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
        "agent-alpha",
        NegotiationOffer::default_v1(),
        fresh_clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("reconnect after restart");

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
            },
            expected_frontier: None,
            payload: allowed_payload.clone(),
        },
        credential: sign_agent_cred(
            &alpha_kp,
            alpha_cert.clone(),
            &store_primary,
            "graph.read",
            "op_after_restart_revoked",
            &allowed_payload,
            fresh_clock.as_ref(),
        ),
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

    let revoked_reconcile_payload = json!({});
    let revoked_reconcile_digest =
        compute_payload_digest_sha512("lens.land", &json!({})).expect("digest");
    let revoked_reconcile_bound = BoundServiceRequest {
        protocol_version: reconnected.session().contract.protocol_version,
        service_epoch: reconnected.session().service_epoch,
        request_id: "op_revoked_reconcile".to_owned(),
        operation: "lens.land".to_owned(),
        store: StoreRequestBinding::from(&store_primary),
        caller: CallerBinding {
            caller_id: "agent-alpha".to_owned(),
            client_id: "agent-host-proc-2".to_owned(),
        },
        expected_frontier: None,
        payload: revoked_reconcile_payload,
    };
    let revoked_reconcile = ReconcileReceiptRequest {
        credential: sign_reconcile_agent_credential(
            &alpha_kp,
            alpha_cert,
            &store_primary,
            &revoked_reconcile_bound,
            &revoked_reconcile_digest,
            None,
            fresh_clock.as_ref(),
        )
        .expect("sign reconcile agent cred"),
        request: revoked_reconcile_bound,
        payload_digest_sha512: revoked_reconcile_digest,
        expected_patch_digest_sha512: None,
    };
    assert_eq!(
        reconnected
            .reconcile_receipt(&revoked_reconcile, fresh_clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
}

#[test]
fn durable_receipts_block_duplicate_in_flight_require_journal_reconciliation_and_recover_crashes() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let receipt_dir = tmp.path().join("receipts");
    let lens_dir = tmp.path().join("lens");
    fs::create_dir_all(&lens_dir).expect("create lens dir");

    let fixture = init_test_workspace(&tmp.path().join("ws"), "notes.txt", "initial notes\n");
    let store = fixture.store.clone();
    let admin = fixture.admin.clone();

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(store.clone(), fixture.ws, &receipt_dir, "epoch-1");

    let receipts = harness.store_receipts(&store.store_fingerprint);
    let digest_dup =
        compute_payload_digest_sha512("lens.land", &json!({ "file": "dup.txt" })).expect("digest");
    let key_dup = ReceiptLookupKey {
        request_id: "op_dup_in_flight".to_owned(),
        workspace_id: store.workspace_id.clone(),
        actor_id: admin.actor_id.clone(),
        operation: "lens.land".to_owned(),
        payload_digest_sha512: digest_dup,
        expected_patch_digest_sha512: None,
    };

    assert!(matches!(
        receipts
            .begin_in_flight(&key_dup, "svc_live", 1, clock.as_ref())
            .expect("first in-flight admitted"),
        BeginMutationDecision::Admitted {
            recovered_from_crash: false,
            ..
        }
    ));

    let dup_err = receipts
        .begin_in_flight(&key_dup, "svc_live", 1, clock.as_ref())
        .expect_err("repeated InFlight in same epoch must not admit duplicate concurrent execution");
    assert_eq!(dup_err.code, WorkspaceErrorCode::Conflict);
    assert_eq!(
        dup_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("duplicate_in_flight")
    );

    let stale_err = receipts
        .begin_in_flight(&key_dup, "svc_after_crash", 2, clock.as_ref())
        .expect_err("prior-epoch InFlight must require commit-journal reconciliation first");
    assert_eq!(stale_err.code, WorkspaceErrorCode::StaleState);
    assert_eq!(
        stale_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("reconciliation_required")
    );

    let still_live = harness.with_workspace_mut(&store.store_fingerprint, |ws| {
        receipts
            .begin_or_reconcile_with_workspace(ws, &key_dup, "svc_live", 1, clock.as_ref())
            .expect("same-epoch check")
    });
    assert!(matches!(
        still_live,
        BeginMutationDecision::AlreadyInFlight { .. }
    ));

    let recovered_before_commit = harness.with_workspace_mut(&store.store_fingerprint, |ws| {
        receipts
            .begin_or_reconcile_with_workspace(ws, &key_dup, "svc_after_crash", 2, clock.as_ref())
            .expect("journal-first recovery after crash before commit")
    });
    assert!(matches!(
        recovered_before_commit,
        BeginMutationDecision::Admitted {
            recovered_from_crash: true,
            ..
        }
    ));

    let digest_after = compute_payload_digest_sha512("lens.land", &json!({ "file": "notes.txt" }))
        .expect("payload digest");
    let key_after = ReceiptLookupKey {
        request_id: "op_crash_after_commit".to_owned(),
        workspace_id: store.workspace_id.clone(),
        actor_id: admin.actor_id.clone(),
        operation: "lens.land".to_owned(),
        payload_digest_sha512: digest_after.clone(),
        expected_patch_digest_sha512: None,
    };
    assert!(matches!(
        receipts
            .begin_in_flight(&key_after, "svc_old", 1, clock.as_ref())
            .expect("record in-flight before commit"),
        BeginMutationDecision::Admitted { .. }
    ));

    harness.with_workspace_mut(&store.store_fingerprint, |ws| {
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
            "add line with durable operationId",
            None,
            &opts,
        )
        .expect("land into #405 commit journal");
        assert!(!report.landed_patches.is_empty());
    });

    let journal_first_after_commit = harness.with_workspace_mut(&store.store_fingerprint, |ws| {
        receipts
            .begin_or_reconcile_with_workspace(ws, &key_after, "svc_recovered", 2, clock.as_ref())
            .expect("journal-first check after crash post-commit")
    });
    match journal_first_after_commit {
        BeginMutationDecision::AlreadyCompleted {
            receipt,
            from_commit_journal,
        } => {
            assert!(from_commit_journal);
            assert!(matches!(
                receipt.status,
                MutationReceiptStatus::Committed { .. }
            ));
        }
        other => panic!("expected AlreadyCompleted from #405 commit journal, got {other:?}"),
    }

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
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect");

    let empty_payload = json!({});
    let reconcile_after_bound = BoundServiceRequest {
        protocol_version: client.session().contract.protocol_version,
        service_epoch: client.session().service_epoch,
        request_id: key_after.request_id,
        operation: "lens.land".to_owned(),
        store: StoreRequestBinding::from(&store),
        caller: CallerBinding {
            caller_id: admin.actor_id.clone(),
            client_id: "cli-reconcile".to_owned(),
        },
        expected_frontier: None,
        payload: empty_payload,
    };
    let reconcile_after = ReconcileReceiptRequest {
        credential: sign_reconcile_human_credential(
            &admin,
            &store,
            &reconcile_after_bound,
            &digest_after,
            None,
            clock.as_ref(),
        )
        .expect("sign reconcile cred"),
        request: reconcile_after_bound,
        payload_digest_sha512: digest_after,
        expected_patch_digest_sha512: None,
    };
    let outcome_after = client
        .reconcile_receipt(&reconcile_after, clock.as_ref())
        .expect("reconcile crash after commit over HTTP");
    assert!(matches!(
        outcome_after,
        ReconciliationOutcome::AlreadyCompleted {
            from_commit_journal: true,
            ..
        }
    ));

    let conflicting_digest =
        compute_payload_digest_sha512("lens.land", &json!({ "file": "different.txt" }))
            .expect("conflicting digest");
    let conflict_req = ReconcileReceiptRequest {
        credential: sign_reconcile_human_credential(
            &admin,
            &store,
            &reconcile_after.request,
            &conflicting_digest,
            None,
            clock.as_ref(),
        )
        .expect("sign conflict reconcile cred"),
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
fn drain_fences_in_flight_mutations_with_bounded_wait_and_completes_once_drained() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let fixture = init_test_workspace(&tmp.path().join("ws"), "notes.txt", "initial\n");
    let store = fixture.store.clone();
    let admin = fixture.admin.clone();

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store.clone(),
        fixture.ws,
        &tmp.path().join("receipts"),
        "epoch-drain-1",
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    harness.set_mutation_gate(entered_tx, release_rx);

    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start server");

    let client_for_inflight = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-inflight",
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect inflight client");
    let client_for_second = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-second",
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect second client");

    let payload = json!({ "intent": "slow land" });
    let inflight_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client_for_inflight.session().contract.protocol_version,
            service_epoch: client_for_inflight.session().service_epoch,
            request_id: "op_in_flight_land".to_owned(),
            operation: "lens.land".to_owned(),
            store: StoreRequestBinding::from(&store),
            caller: CallerBinding {
                caller_id: admin.actor_id.clone(),
                client_id: "cli-inflight".to_owned(),
            },
            expected_frontier: None,
            payload: payload.clone(),
        },
        credential: sign_human_cred(
            &admin,
            &store,
            "lens.land",
            "op_in_flight_land",
            &payload,
            clock.as_ref(),
        ),
    };
    let worker_clock = Arc::clone(&clock);
    let inflight_thread = thread::spawn(move || {
        client_for_inflight.dispatch(&inflight_req, worker_clock.as_ref())
    });

    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("in-flight mutation entered handler");
    assert_eq!(server.in_flight_mutations(), 1);

    let short_policy = BoundedWaitPolicy {
        handoff_drain_timeout_ms: 40,
        ..BoundedWaitPolicy::default()
    };
    let timeout_err = server
        .begin_drain(
            DrainReason::Upgrade {
                target_software_version: "0.3.0".to_owned(),
            },
            short_policy,
        )
        .expect_err("drain must time out deterministically while in-flight mutation is blocked");
    assert_eq!(timeout_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        timeout_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("drain_timeout")
    );
    assert_eq!(
        timeout_err
            .details
            .as_ref()
            .and_then(|d| d.get("remainingInFlight"))
            .and_then(Value::as_u64),
        Some(1)
    );
    assert!(server.is_draining());

    let blocked_new_mut = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: client_for_second.session().contract.protocol_version,
            service_epoch: client_for_second.session().service_epoch,
            request_id: "op_new_mut_during_drain".to_owned(),
            operation: "lens.land".to_owned(),
            store: StoreRequestBinding::from(&store),
            caller: CallerBinding {
                caller_id: admin.actor_id.clone(),
                client_id: "cli-second".to_owned(),
            },
            expected_frontier: None,
            payload: payload.clone(),
        },
        credential: sign_human_cred(
            &admin,
            &store,
            "lens.land",
            "op_new_mut_during_drain",
            &payload,
            clock.as_ref(),
        ),
    };
    let fenced_err = client_for_second
        .dispatch(&blocked_new_mut, clock.as_ref())
        .expect_err("new server-classified mutation must be fenced during drain");
    assert_eq!(fenced_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        fenced_err
            .details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str),
        Some("service_draining")
    );

    release_tx.send(()).expect("release in-flight mutation");
    let finished = inflight_thread
        .join()
        .expect("join inflight thread")
        .expect("in-flight mutation completes cleanly");
    assert_eq!(finished["mutatesState"], true);

    harness.clear_mutation_gate();
    let drained = server
        .begin_drain(
            DrainReason::Upgrade {
                target_software_version: "0.3.0".to_owned(),
            },
            BoundedWaitPolicy::default(),
        )
        .expect("drain succeeds once in-flight mutations finish");
    assert_eq!(drained.remaining_in_flight, 0);
    assert_eq!(server.in_flight_mutations(), 0);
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
    let admin_primary = primary.admin.clone();
    let admin_secondary = secondary.admin.clone();
    let frontier_primary = primary.ws.repo.frontier_id();
    let admin_policy_fp = ket_daemon::workspace::policy_fingerprint(
        primary.ws.policies.get(&admin_primary.actor_id),
    );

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
    let _ = harness_v1.push_event(&store_primary.store_fingerprint, &json!("e1"));
    let seq2 = harness_v1.push_event(&store_primary.store_fingerprint, &json!("e2"));
    let _ = harness_v1.push_event(&store_primary.store_fingerprint, &json!("e3"));
    let _ = harness_v1.push_event(&store_primary.store_fingerprint, &json!("e4"));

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
        &admin_primary.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect v1");

    let scope_digest = compute_subscription_scope_digest(
        &store_primary.workspace_id,
        &admin_primary.actor_id,
        &admin_policy_fp,
        None,
    );
    let cursor_seq2 = BoundSubscriptionCursor::issue(
        server_v1.cursor_mac_key(),
        &store_primary.workspace_id,
        server_v1.descriptor().service_epoch,
        "stream-v1",
        &admin_primary.actor_id,
        &scope_digest,
        seq2,
        frontier_primary,
    )
    .expect("issue bound cursor");
    let cursor_token = cursor_seq2.encode_token().expect("encode cursor");

    let empty_payload = json!({});
    let resume_bound = BoundServiceRequest {
        protocol_version: client_v1.session().contract.protocol_version,
        service_epoch: client_v1.session().service_epoch,
        request_id: "op_sub_resume_1".to_owned(),
        operation: "events.resume".to_owned(),
        store: StoreRequestBinding::from(&store_primary),
        caller: CallerBinding {
            caller_id: admin_primary.actor_id.clone(),
            client_id: "sub-client".to_owned(),
        },
        expected_frontier: None,
        payload: empty_payload,
    };
    let resume_req = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin_primary,
            &store_primary,
            &resume_bound,
            &cursor_token,
            None,
            clock.as_ref(),
        )
        .expect("sign resume cred"),
        request: resume_bound,
        cursor_token: cursor_token.clone(),
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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

    let wrong_ws_bound = BoundServiceRequest {
        request_id: "op_sub_wrong_ws".to_owned(),
        store: StoreRequestBinding::from(&store_secondary),
        ..resume_req.request.clone()
    };
    let wrong_ws_resume = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin_secondary,
            &store_secondary,
            &wrong_ws_bound,
            &cursor_token,
            None,
            clock.as_ref(),
        )
        .expect("sign wrong-ws resume cred"),
        request: wrong_ws_bound,
        cursor_token: cursor_token.clone(),
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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
    let tampered_token = tampered.encode_token().expect("encode tampered");
    let tampered_bound = BoundServiceRequest {
        request_id: "op_sub_tampered".to_owned(),
        ..resume_req.request.clone()
    };
    let tampered_req = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin_primary,
            &store_primary,
            &tampered_bound,
            &tampered_token,
            None,
            clock.as_ref(),
        )
        .expect("sign tampered-cursor resume cred"),
        request: tampered_bound,
        cursor_token: tampered_token,
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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

    let land_payload = json!({ "intent": "fenced" });
    let fenced_mut = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            request_id: "op_fenced_during_upgrade".to_owned(),
            operation: "lens.land".to_owned(),
            payload: land_payload.clone(),
            ..resume_req.request.clone()
        },
        credential: sign_human_cred(
            &admin_primary,
            &store_primary,
            "lens.land",
            "op_fenced_during_upgrade",
            &land_payload,
            clock.as_ref(),
        ),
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
        store_primary.clone(),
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
        &admin_primary.actor_id,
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

    let upgrade_resume_bound = BoundServiceRequest {
        protocol_version: client_v2.session().contract.protocol_version,
        service_epoch: client_v2.session().service_epoch,
        request_id: "op_sub_after_upgrade".to_owned(),
        ..resume_req.request
    };
    let upgrade_resume = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin_primary,
            &store_primary,
            &upgrade_resume_bound,
            &cursor_token,
            None,
            clock.as_ref(),
        )
        .expect("sign post-upgrade resume cred"),
        request: upgrade_resume_bound,
        cursor_token,
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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

    let stopped_fence = server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .expect("intentional stop");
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
        .disable_and_release(BoundedWaitPolicy::default())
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
    let admin = primary.admin.clone();
    let frontier = primary.ws.repo.frontier_id();
    let admin_policy_fp =
        ket_daemon::workspace::policy_fingerprint(primary.ws.policies.get(&admin.actor_id));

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
        &admin.actor_id,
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
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect compatible client");

    let seq1 = harness.push_event(&store_primary.store_fingerprint, &json!("e1"));
    for idx in 2..=12 {
        let _ = harness.push_event(
            &store_primary.store_fingerprint,
            &json!(format!("e{idx}")),
        );
    }
    let scope_unfiltered = compute_subscription_scope_digest(
        &store_primary.workspace_id,
        &admin.actor_id,
        &admin_policy_fp,
        None,
    );
    let evicted_cursor = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store_primary.workspace_id,
        server.descriptor().service_epoch,
        "stream-evict-1",
        &admin.actor_id,
        &scope_unfiltered,
        seq1,
        frontier.clone(),
    )
    .expect("issue seq1 cursor");
    let empty_payload = json!({});
    let evicted_token = evicted_cursor.encode_token().expect("encode");
    let evicted_bound = BoundServiceRequest {
        protocol_version: client.session().contract.protocol_version,
        service_epoch: client.session().service_epoch,
        request_id: "op_cursor_evicted".to_owned(),
        operation: "events.resume".to_owned(),
        store: StoreRequestBinding::from(&store_primary),
        caller: CallerBinding {
            caller_id: admin.actor_id.clone(),
            client_id: "cursor-client".to_owned(),
        },
        expected_frontier: None,
        payload: empty_payload,
    };
    let evicted_req = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin,
            &store_primary,
            &evicted_bound,
            &evicted_token,
            None,
            clock.as_ref(),
        )
        .expect("sign evicted resume cred"),
        request: evicted_bound,
        cursor_token: evicted_token,
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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
        &admin.actor_id,
        &scope_unfiltered,
        10,
        frontier,
    )
    .expect("issue recent cursor");
    let recent_token = recent_cursor.encode_token().expect("encode");
    let narrowed_bound = BoundServiceRequest {
        request_id: "op_cursor_scope_changed".to_owned(),
        ..evicted_req.request
    };
    let narrowed_req = ResumeSubscriptionRequest {
        credential: sign_resume_human_credential(
            &admin,
            &store_primary,
            &narrowed_bound,
            &recent_token,
            Some("src/narrow/*"),
            clock.as_ref(),
        )
        .expect("sign narrowed resume cred"),
        request: narrowed_bound,
        cursor_token: recent_token,
        module_filter: Some("src/narrow/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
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
    let admin = primary.admin.clone();
    let frontier = primary.ws.repo.frontier_id();
    let scope_alpha = CertScope {
        allowed_modules: vec!["src/app/*".to_owned()],
        allowed_read_modules: vec!["src/app/*".to_owned()],
        allowed_repos: vec![store_primary.workspace_id.clone()],
        can_land_lens: true,
        ..CertScope::default()
    };
    let (alpha_kp, alpha_cert) =
        issue_scoped_agent_cert(&mut primary.ws, &admin, "agent-sub", scope_alpha, 300);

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

    harness.with_workspace_mut(&store_primary.store_fingerprint, |ws| {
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

    let human_client_v2 = ServiceIpcClient::connect(
        server_v2.descriptor(),
        "cli-upgraded",
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("reconnect human after upgrade");

    let empty_payload = json!({});
    let stale_epoch_req = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            protocol_version: human_client_v2.session().contract.protocol_version,
            service_epoch: human_client_v2.session().service_epoch.saturating_sub(1),
            request_id: "op_stale_epoch".to_owned(),
            operation: "workspace.status".to_owned(),
            store: StoreRequestBinding::from(&store_primary),
            caller: CallerBinding {
                caller_id: admin.actor_id.clone(),
                client_id: "cli-upgraded".to_owned(),
            },
            expected_frontier: None,
            payload: empty_payload.clone(),
        },
        credential: sign_human_cred(
            &admin,
            &store_primary,
            "workspace.status",
            "op_stale_epoch",
            &empty_payload,
            clock.as_ref(),
        ),
    };
    assert_eq!(
        human_client_v2
            .dispatch(&stale_epoch_req, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::StaleState
    );

    let agent_client_v2 = ServiceIpcClient::connect(
        server_v2.descriptor(),
        "agent-host-upgraded",
        "agent-sub",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("reconnect agent after upgrade");

    let revoked_resume_bound = BoundServiceRequest {
        protocol_version: agent_client_v2.session().contract.protocol_version,
        service_epoch: agent_client_v2.session().service_epoch,
        request_id: "op_revoked_cursor_resume".to_owned(),
        operation: "events.resume".to_owned(),
        store: StoreRequestBinding::from(&store_primary),
        caller: CallerBinding {
            caller_id: "agent-sub".to_owned(),
            client_id: "agent-host-upgraded".to_owned(),
        },
        expected_frontier: None,
        payload: empty_payload,
    };
    let revoked_resume = ResumeSubscriptionRequest {
        credential: sign_resume_agent_credential(
            &alpha_kp,
            alpha_cert,
            &store_primary,
            &revoked_resume_bound,
            &cursor_token,
            Some("src/app/*"),
            clock.as_ref(),
        )
        .expect("sign revoked resume cred"),
        request: revoked_resume_bound,
        cursor_token,
        module_filter: Some("src/app/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
    };
    let revoked_resume_err = agent_client_v2
        .resume_subscription(&revoked_resume, clock.as_ref())
        .expect_err("revoked agent must not resume cursor after #409 upgrade");
    assert_eq!(revoked_resume_err.code, WorkspaceErrorCode::PermissionDenied);
}

#[test]
fn caller_proofs_bind_endpoint_route_and_all_outer_semantic_parameters_even_under_fresh_session_mac()
{
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("service-state");
    let mut fixture = init_test_workspace(
        &tmp.path().join("repo"),
        "alpha.txt",
        "route binding regression fixture\n",
    );
    let store = fixture.store.clone();
    let admin = fixture.admin.clone();
    let frontier = fixture.ws.repo.frontier_id();
    let scope_alpha = CertScope {
        allowed_modules: vec!["src/app/*".to_owned()],
        allowed_read_modules: vec!["src/app/*".to_owned()],
        allowed_repos: vec![store.workspace_id.clone()],
        can_land_lens: true,
        ..CertScope::default()
    };
    let (agent_kp, agent_cert) =
        issue_scoped_agent_cert(&mut fixture.ws, &admin, "agent-bound", scope_alpha, 300);

    let clock = Arc::new(ManualClock::new(now_unix()));
    let harness = Arc::new(MultiStoreHarness::new());
    harness.insert_store(
        store.clone(),
        fixture.ws,
        &tmp.path().join("receipts"),
        "stream-bound-1",
    );
    let _ = harness.push_event(&store.store_fingerprint, &json!("ev1"));
    let _ = harness.push_event(&store.store_fingerprint, &json!("ev2"));

    let server = ServiceIpcServer::start(
        &state_dir,
        0,
        NegotiationOffer::default_v1(),
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Arc::clone(&harness) as Arc<dyn ServiceIpcHandler>,
    )
    .expect("start server");

    let agent_client = ServiceIpcClient::connect(
        server.descriptor(),
        "agent-proc",
        "agent-bound",
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect agent");
    let human_client = ServiceIpcClient::connect(
        server.descriptor(),
        "human-proc",
        &admin.actor_id,
        NegotiationOffer::default_v1(),
        clock.as_ref(),
        Some(Duration::from_secs(5)),
    )
    .expect("connect human");

    let digest_a =
        compute_payload_digest_sha512("lens.land", &json!({ "file": "a.txt" })).expect("digest a");
    let digest_b =
        compute_payload_digest_sha512("lens.land", &json!({ "file": "b.txt" })).expect("digest b");

    let cursor_one = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store.workspace_id,
        server.descriptor().service_epoch,
        "stream-bound-1",
        "agent-bound",
        compute_subscription_scope_digest(&store.workspace_id, "agent-bound", "fp", Some("src/app/*")),
        1,
        frontier.clone(),
    )
    .expect("cursor 1")
    .encode_token()
    .expect("encode cursor 1");
    let cursor_two = BoundSubscriptionCursor::issue(
        server.cursor_mac_key(),
        &store.workspace_id,
        server.descriptor().service_epoch,
        "stream-bound-1",
        "agent-bound",
        compute_subscription_scope_digest(&store.workspace_id, "agent-bound", "fp", Some("src/app/*")),
        2,
        frontier.clone(),
    )
    .expect("cursor 2")
    .encode_token()
    .expect("encode cursor 2");

    let base_agent_bound = BoundServiceRequest {
        protocol_version: agent_client.session().contract.protocol_version,
        service_epoch: agent_client.session().service_epoch,
        request_id: "op_cross_route_1".to_owned(),
        operation: "lens.land".to_owned(),
        store: StoreRequestBinding::from(&store),
        caller: CallerBinding {
            caller_id: "agent-bound".to_owned(),
            client_id: "agent-proc".to_owned(),
        },
        expected_frontier: None,
        payload: json!({}),
    };

    let dispatch_cred = sign_dispatch_agent_credential(
        &agent_kp,
        agent_cert.clone(),
        &store,
        &base_agent_bound,
        clock.as_ref(),
    )
    .expect("sign dispatch cred");
    let dispatch_replayed_as_reconcile = ReconcileReceiptRequest {
        request: base_agent_bound.clone(),
        payload_digest_sha512: digest_a.clone(),
        expected_patch_digest_sha512: None,
        credential: dispatch_cred.clone(),
    };
    assert_eq!(
        agent_client
            .reconcile_receipt(&dispatch_replayed_as_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let dispatch_replayed_as_resume = ResumeSubscriptionRequest {
        request: base_agent_bound.clone(),
        cursor_token: cursor_one.clone(),
        module_filter: Some("src/app/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
        credential: dispatch_cred,
    };
    assert_eq!(
        agent_client
            .resume_subscription(&dispatch_replayed_as_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let reconcile_cred = sign_reconcile_agent_credential(
        &agent_kp,
        agent_cert.clone(),
        &store,
        &base_agent_bound,
        &digest_a,
        None,
        clock.as_ref(),
    )
    .expect("sign reconcile cred");
    let reconcile_replayed_as_dispatch = AuthenticatedDispatchEnvelope {
        request: base_agent_bound.clone(),
        credential: reconcile_cred.clone(),
    };
    assert_eq!(
        agent_client
            .dispatch(&reconcile_replayed_as_dispatch, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let reconcile_replayed_as_resume = ResumeSubscriptionRequest {
        request: base_agent_bound.clone(),
        cursor_token: cursor_one.clone(),
        module_filter: Some("src/app/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
        credential: reconcile_cred.clone(),
    };
    assert_eq!(
        agent_client
            .resume_subscription(&reconcile_replayed_as_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let tampered_digest_reconcile = ReconcileReceiptRequest {
        request: base_agent_bound.clone(),
        payload_digest_sha512: digest_b,
        expected_patch_digest_sha512: None,
        credential: reconcile_cred.clone(),
    };
    assert_eq!(
        agent_client
            .reconcile_receipt(&tampered_digest_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let tampered_patch_digest_reconcile = ReconcileReceiptRequest {
        request: base_agent_bound.clone(),
        payload_digest_sha512: digest_a.clone(),
        expected_patch_digest_sha512: Some("aa".repeat(64)),
        credential: reconcile_cred.clone(),
    };
    assert_eq!(
        agent_client
            .reconcile_receipt(&tampered_patch_digest_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let tampered_op_reconcile = ReconcileReceiptRequest {
        request: BoundServiceRequest {
            operation: "workspace.status".to_owned(),
            ..base_agent_bound.clone()
        },
        payload_digest_sha512: digest_a.clone(),
        expected_patch_digest_sha512: None,
        credential: reconcile_cred,
    };
    assert_eq!(
        agent_client
            .reconcile_receipt(&tampered_op_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let resume_cred = sign_resume_agent_credential(
        &agent_kp,
        agent_cert.clone(),
        &store,
        &base_agent_bound,
        &cursor_one,
        Some("src/app/*"),
        clock.as_ref(),
    )
    .expect("sign resume cred");
    let resume_replayed_as_dispatch = AuthenticatedDispatchEnvelope {
        request: base_agent_bound.clone(),
        credential: resume_cred.clone(),
    };
    assert_eq!(
        agent_client
            .dispatch(&resume_replayed_as_dispatch, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let resume_replayed_as_reconcile = ReconcileReceiptRequest {
        request: base_agent_bound.clone(),
        payload_digest_sha512: digest_a.clone(),
        expected_patch_digest_sha512: None,
        credential: resume_cred.clone(),
    };
    assert_eq!(
        agent_client
            .reconcile_receipt(&resume_replayed_as_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let tampered_cursor_resume = ResumeSubscriptionRequest {
        request: base_agent_bound.clone(),
        cursor_token: cursor_two,
        module_filter: Some("src/app/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
        credential: resume_cred.clone(),
    };
    assert_eq!(
        agent_client
            .resume_subscription(&tampered_cursor_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let tampered_filter_resume = ResumeSubscriptionRequest {
        request: base_agent_bound.clone(),
        cursor_token: cursor_one.clone(),
        module_filter: Some("src/app/sub/*".to_owned()),
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
        credential: resume_cred,
    };
    assert_eq!(
        agent_client
            .resume_subscription(&tampered_filter_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );

    let frontier_bound = BoundServiceRequest {
        request_id: "op_frontier_bound".to_owned(),
        operation: "workspace.status".to_owned(),
        expected_frontier: Some(frontier),
        ..base_agent_bound
    };
    let frontier_dispatch_cred = sign_dispatch_agent_credential(
        &agent_kp,
        agent_cert,
        &store,
        &frontier_bound,
        clock.as_ref(),
    )
    .expect("sign frontier-bound dispatch");
    let tampered_frontier_dispatch = AuthenticatedDispatchEnvelope {
        request: BoundServiceRequest {
            expected_frontier: Some("F999".to_owned()),
            ..frontier_bound.clone()
        },
        credential: frontier_dispatch_cred.clone(),
    };
    assert_eq!(
        agent_client
            .dispatch(&tampered_frontier_dispatch, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let ok_frontier_dispatch = AuthenticatedDispatchEnvelope {
        request: frontier_bound,
        credential: frontier_dispatch_cred,
    };
    assert_eq!(
        agent_client
            .dispatch(&ok_frontier_dispatch, clock.as_ref())
            .expect("exact expectedFrontier dispatch succeeds")["ok"],
        true
    );

    let human_bound = BoundServiceRequest {
        protocol_version: human_client.session().contract.protocol_version,
        service_epoch: human_client.session().service_epoch,
        request_id: "op_human_cross_route".to_owned(),
        operation: "workspace.status".to_owned(),
        store: StoreRequestBinding::from(&store),
        caller: CallerBinding {
            caller_id: admin.actor_id.clone(),
            client_id: "human-proc".to_owned(),
        },
        expected_frontier: None,
        payload: json!({}),
    };
    let human_dispatch_cred =
        sign_dispatch_human_credential(&admin, &store, &human_bound, clock.as_ref())
            .expect("sign human dispatch");
    let human_dispatch_as_reconcile = ReconcileReceiptRequest {
        request: human_bound.clone(),
        payload_digest_sha512: digest_a,
        expected_patch_digest_sha512: None,
        credential: human_dispatch_cred.clone(),
    };
    assert_eq!(
        human_client
            .reconcile_receipt(&human_dispatch_as_reconcile, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
    let human_dispatch_as_resume = ResumeSubscriptionRequest {
        request: human_bound,
        cursor_token: cursor_one,
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: None,
        credential: human_dispatch_cred,
    };
    assert_eq!(
        human_client
            .resume_subscription(&human_dispatch_as_resume, clock.as_ref())
            .unwrap_err()
            .code,
        WorkspaceErrorCode::PermissionDenied
    );
}
