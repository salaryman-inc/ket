//! Comprehensive end-to-end integration tests for `#391`:
//! Unifying MCP and filesystem lens landings around one authenticated `ket-change-set-v1`
//! change set per publication across standalone and per-user service modes while keeping
//! default writes gated on `ket-patch-v1:`.

use ket_agent::{AgentSigner, ClientChangeSetSigner, IntendedMemberOperation};
use ket_core::{FinalityState, PatchCorrelation};
use ket_crypto::change_set::{
    sign_format_activation, AuditLogEntry, ChangeSetErrorCode, ChangeSetWriteGate,
    FormatActivationPayload, PreparedChangeSetCandidate, MIN_WRITE_PROTOCOL_VERSION_V2,
    PROTOCOL_ID, PROTOCOL_VERSION,
};
use ket_crypto::{
    sign_cert, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, CertScope,
    ShortLivedCert,
};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ReconciliationOutcome,
    ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner,
    LandChangeSetSubmitRequest, UserServiceClient, UserServiceConfig, UserServiceServer,
    OP_LENS_LAND_SUBMIT_CHANGE_SET,
};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::workspace::private_lens::PrivateDraft;
use ket_daemon::ManualClock;
use ket_workspace::{
    dry_check_human_lens_with_options,
    land_human_lens_with_transport,
    open_human_lens,
    sync_human_lens,
    CandidateScopeMode,
    DaemonLandPrepareRequest,
    DaemonLandReconcileRequest,
    KetWorkspaceServer,
    LensCheckOptions,
    LensLandOptions,
    LensLandStatus,
    McpProfile,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_767_225_600, |d| d.as_secs())
}

fn write_three_module_repo(src: &Path) {
    fs::create_dir_all(src).unwrap();
    fs::write(src.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(src.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(src.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
}

struct TestFixture {
    dir: tempfile::TempDir,
    _src: PathBuf,
    store: PathBuf,
    operator: ActorKeyPair,
}

impl TestFixture {
    fn new(activate_v2: bool) -> (Self, KetWorkspaceServer) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let store = dir.path().join("store");
        write_three_module_repo(&src);

        let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
        let operator = ActorKeyPair::generate("operator").unwrap();
        ws.keys
            .register_public_key("operator", &operator.public_key_b64);
        ws.policies
            .insert("operator".to_owned(), CapabilityPolicy::operator_full());
        ws.human_actors.insert("operator".to_owned());
        ws.trusted_cas
            .insert("operator".to_owned(), operator.public_only());
        ws.persist_all().unwrap();

        if activate_v2 {
            activate_v2_format(&mut ws, &operator);
        }

        (
            Self {
                dir,
                _src: src,
                store,
                operator,
            },
            ws,
        )
    }

    fn issue_agent(
        &self,
        ws: &mut KetWorkspaceServer,
        actor_id: &str,
        allowed_modules: &[&str],
        allowed_tracks: &[&str],
        pinned_goal_id: Option<&str>,
        can_land_lens: bool,
    ) -> (ActorKeyPair, ShortLivedCert) {
        let key = ActorKeyPair::generate(actor_id).unwrap();
        let now = now_unix();
        let cert = sign_cert(
            &self.operator,
            ShortLivedCert {
                cert_id: format!("cert-{actor_id}-1"),
                actor_id: actor_id.to_owned(),
                issuer_id: self.operator.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_owned()],
                scope: Some(CertScope {
                    allowed_repos: vec![ws.workspace_id()],
                    allowed_modules: allowed_modules.iter().map(|s| (*s).to_owned()).collect(),
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_tracks: allowed_tracks.iter().map(|s| (*s).to_owned()).collect(),
                    pinned_goal_id: pinned_goal_id.map(str::to_owned),
                    can_land_lens,
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap();
        ws.keys.register_public_key(actor_id, &key.public_key_b64);
        ws.policies.insert(
            actor_id.to_owned(),
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                can_land_lens,
                ..CapabilityPolicy::default()
            },
        );
        ws.access
            .issued_certs
            .insert(cert.cert_id.clone(), cert.clone());
        ws.access
            .active_certs
            .insert(actor_id.to_owned(), cert.cert_id.clone());
        ws.persist_all().unwrap();
        (key, cert)
    }

    fn store_identity(&self) -> CanonicalStoreIdentity {
        resolve_local_store_identity(&self.store).unwrap()
    }
}

fn activate_v2_format(ws: &mut KetWorkspaceServer, operator: &ActorKeyPair) {
    let activation = sign_format_activation(
        operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: now_unix(),
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(now_unix()),
    )
    .unwrap();
}

fn rpc_tool_call(id: u64, name: &str, args: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": args,
        }
    })
}

fn decode_mcp_result(resp: &Value) -> Value {
    assert!(resp["error"].is_null(), "unexpected RPC error: {resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing MCP content text: {resp}"));
    serde_json::from_str(text).unwrap()
}

fn forward_to_workspace(
    signer: &AgentSigner,
    ws: &mut KetWorkspaceServer,
    req: Value,
) -> Value {
    let (resp, _timings) = signer
        .forward_with_timings(req, |msg| {
            let name = msg["params"]["name"].as_str().unwrap();
            let args = &msg["params"]["arguments"];
            let out = ws.call_tool(name, args)?;
            Ok(json!({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "isError": out["ok"] != true,
                    "content": [{ "type": "text", "text": serde_json::to_string(&out).unwrap() }]
                }
            }))
        })
        .unwrap();
    decode_mcp_result(&resp)
}

fn forward_to_service(
    signer: &AgentSigner,
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller: &CallerSigner,
    clock: &ManualClock,
    req: Value,
) -> Value {
    let (resp, _timings) = signer
        .forward_with_timings(req, |msg| {
            let name = msg["params"]["name"].as_str().unwrap();
            let args = msg["params"]["arguments"].clone();
            let op_id = args
                .get("operationId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let out = client
                .call_tool(store, caller, op_id, name, args, clock)
                .map_err(ket_workspace::WorkspaceError::into_message)?;
            Ok(json!({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "isError": out["ok"] != true,
                    "content": [{ "type": "text", "text": serde_json::to_string(&out).unwrap() }]
                }
            }))
        })
        .unwrap();
    decode_mcp_result(&resp)
}

fn connect_service(
    state_dir: &Path,
    actor_id: &str,
    clock: &Arc<ManualClock>,
) -> UserServiceClient {
    let backend = connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        "test-client",
        actor_id,
        &NegotiationOffer::default_v1(),
        clock.as_ref(),
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap();
    match backend {
        ket_daemon::user_service::UserServiceBackend::Service(c) => *c,
        ket_daemon::user_service::UserServiceBackend::Embedded => {
            panic!("expected per-user service")
        }
    }
}

#[test]
fn default_writes_stay_gated_no_dry_run_alias_and_activated_blocks_downgrade() {
    let (fixture, mut ws) = TestFixture::new(false);

    assert!(!ws.change_set_write_gate().is_enabled());
    assert!(!ws.change_set_publication_active());

    let (alice_key, alice_cert) = fixture.issue_agent(
        &mut ws,
        "alice",
        &["*"],
        &["dev"],
        None,
        true,
    );

    let ket_bin = env!("CARGO_BIN_EXE_ket");
    let dry_run_out = Command::new(ket_bin)
        .args(["land", "--dry-run", "-m", "nope"])
        .output()
        .unwrap();
    assert!(
        !dry_run_out.status.success(),
        "ket land must never accept a --dry-run alias"
    );

    let signer = AgentSigner::new(alice_key.clone(), alice_cert.clone()).unwrap();
    let v1_land = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(
            1,
            "ket_land",
            &json!({
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 10\n",
                "intent": "v1 default edit"
            }),
        ),
    );
    assert_eq!(v1_land["ok"], true, "{v1_land}");
    assert!(v1_land["changeSetId"].is_null());
    let entries = ws.audit_entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(matches!(entries[0], AuditLogEntry::V1(_)));

    let fake_cs_resp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 11\n",
                "intent": "blocked v2 write",
                "signedChangeSet": { "protocolVersion": 1 }
            }),
        )
        .unwrap();
    assert_eq!(fake_cs_resp["ok"], false);
    assert_eq!(
        fake_cs_resp["errorCode"],
        ChangeSetErrorCode::WriteGated.as_code()
    );

    activate_v2_format(&mut ws, &fixture.operator);
    assert!(ws.change_set_publication_active());

    let prep = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 20\n",
                "intent": "downgrade attempt",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    assert_eq!(prep["protocolFormat"], PROTOCOL_ID);
    assert!(prep["unsignedChangeSet"].is_object());

    let mut legacy_patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let legacy_sig = sign_patch(&mut legacy_patch, &alice_key).unwrap();
    let downgrade_resp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 20\n",
                "intent": "downgrade attempt",
                "clientSignature": legacy_sig,
                "prepareOnly": false
            }),
        )
        .unwrap();
    assert_eq!(downgrade_resp["ok"], false, "{downgrade_resp}");
    assert_eq!(
        downgrade_resp["errorCode"],
        ChangeSetErrorCode::ProtocolDowngradeForbidden.as_code()
    );

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn unified_mcp_single_and_atomic_batch_foreground_and_service() {
    let (fixture, mut ws) = TestFixture::new(true);
    let (alice_key, alice_cert) = fixture.issue_agent(
        &mut ws,
        "alice",
        &["mod_a", "mod_b"],
        &["dev"],
        Some("goal-mcp-1"),
        false,
    );
    let signer = AgentSigner::new(alice_key.clone(), alice_cert.clone()).unwrap();

    let read_res = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(1, "ket_read", &json!({ "symbol": "mod_a::alpha" })),
    );
    assert_eq!(read_res["ok"], true, "{read_res}");
    assert_eq!(read_res["frontier"], "F0");

    let check_res = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(
            2,
            "ket_check",
            &json!({
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 42\n",
                "intent": "Check alpha update",
                "goalId": "goal-mcp-1"
            }),
        ),
    );
    assert_eq!(check_res["ok"], true, "{check_res}");
    assert_eq!(check_res["dryRun"], true);
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);

    let land1 = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(
            3,
            "ket_land",
            &json!({
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 42\n",
                "intent": "Update alpha to 42",
                "goalId": "goal-mcp-1"
            }),
        ),
    );
    assert_eq!(land1["ok"], true, "{land1}");
    assert_eq!(land1["protocolFormat"], PROTOCOL_ID);
    assert!(land1["changeSetId"].as_str().unwrap().starts_with("cs1_"));
    assert_eq!(land1["memberPatchIds"].as_array().unwrap().len(), 1);
    assert_eq!(land1["goalId"], "goal-mcp-1");
    assert_eq!(land1["status"], "collapsed");
    assert_eq!(land1["finality"]["state"], "settled");
    assert_eq!(land1["frontier"], "F1");
    let pid1 = land1["memberPatchIds"][0].as_str().unwrap();
    assert_eq!(land1["memberFinality"][pid1]["state"], "settled");

    drop(ws);
    let state_dir = fixture.dir.path().join("service-state");
    let clock = Arc::new(ManualClock::new(now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_service(&state_dir, "alice", &clock);
    let store_id = fixture.store_identity();
    let caller = CallerSigner::agent(alice_key, alice_cert).unwrap();

    let batch_land = forward_to_service(
        &signer,
        &client,
        &store_id,
        &caller,
        clock.as_ref(),
        rpc_tool_call(
            4,
            "ket_land",
            &json!({
                "changes": [
                    { "symbol": "mod_a::alpha", "code": "def alpha():\n    return 100\n" },
                    { "symbol": "mod_b::beta", "code": "def beta():\n    return 200\n" }
                ],
                "intent": "Atomic batch across mod_a and mod_b",
                "goalId": "goal-mcp-1"
            }),
        ),
    );
    assert_eq!(batch_land["ok"], true, "{batch_land}");
    assert_eq!(batch_land["protocolFormat"], PROTOCOL_ID);
    assert!(batch_land["changeSetId"]
        .as_str()
        .unwrap()
        .starts_with("cs1_"));
    assert_eq!(batch_land["memberPatchIds"].as_array().unwrap().len(), 1);
    assert_eq!(batch_land["goalId"], "goal-mcp-1");
    assert_eq!(batch_land["status"], "collapsed");
    assert_eq!(batch_land["finality"]["state"], "settled");
    assert_eq!(batch_land["frontier"], "F2");

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn unified_lens_multi_file_independent_siblings_standalone_and_service() {
    let (fixture, mut ws) = TestFixture::new(true);
    let lens_dir = fixture.dir.path().join("human-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();

    fs::write(lens_dir.join("mod_a.py"), "def alpha():\n    return 11\n").unwrap();
    fs::write(lens_dir.join("mod_b.py"), "def beta():\n    return 22\n").unwrap();
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(ws.repo.frontier_id(), "F0");

    let check_rep = dry_check_human_lens_with_options(
        &lens_dir,
        &ws,
        &LensCheckOptions {
            scope: CandidateScopeMode::Frontier,
            actor_id: Some("operator".to_owned()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(check_rep.ok, "lens check failed: {check_rep:?}");
    assert!(check_rep.dry_run);
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(ws.repo.frontier_id(), "F0");

    let standalone_report = land_human_lens_with_transport(
        &lens_dir,
        &mut ws,
        "operator",
        "Independent updates to mod_a and mod_b",
        None,
        &LensLandOptions {
            goal_id: Some("goal-lens-1".to_owned()),
            signer: Some(fixture.operator.clone()),
            ..LensLandOptions::default()
        },
    )
    .unwrap();
    assert!(standalone_report.ok, "{standalone_report:?}");
    assert_eq!(standalone_report.status, LensLandStatus::Landed);
    assert_eq!(standalone_report.frontier, "F1");
    assert_eq!(
        standalone_report.correlation.goal_id.as_deref(),
        Some("goal-lens-1")
    );
    let cs1_id = standalone_report
        .change_set_id
        .as_deref()
        .expect("changeSetId returned");
    assert!(cs1_id.starts_with("cs1_"));
    assert_eq!(standalone_report.member_patch_ids.len(), 2);
    assert_eq!(standalone_report.landed_patches.len(), 2);
    for pid in &standalone_report.member_patch_ids {
        assert_eq!(
            standalone_report.finality.get(pid).map(|f| &f.state),
            Some(&FinalityState::Settled)
        );
    }

    let entries = ws.audit_entries().unwrap();
    assert_eq!(entries.len(), 1);
    let AuditLogEntry::V2(ref v2) = entries[0] else {
        panic!("expected LogEntryV2");
    };
    assert_eq!(v2.members.len(), 2);
    assert!(
        !v2.members[1].parents.contains(&v2.members[0].patch_id),
        "independent sibling member[1] must NOT depend on member[0]: {:?}",
        v2.members[1].parents
    );
    assert!(
        !v2.members[0].parents.contains(&v2.members[1].patch_id),
        "independent sibling member[0] must NOT depend on member[1]"
    );

    drop(ws);
    fs::write(lens_dir.join("mod_b.py"), "def beta():\n    return 220\n").unwrap();
    fs::write(lens_dir.join("mod_c.py"), "def gamma():\n    return 330\n").unwrap();

    let state_dir = fixture.dir.path().join("service-state-lens");
    let clock = Arc::new(ManualClock::new(now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_service(&state_dir, "operator", &clock);
    let store_id = fixture.store_identity();
    let caller = CallerSigner::human(fixture.operator.clone()).unwrap();

    let op_id = "lens-service-op-1";
    let prepared = client
        .prepare_lens_land(
            &store_id,
            &caller,
            &DaemonLandPrepareRequest {
                work_dir: lens_dir.clone(),
                actor_id: "operator".to_owned(),
                intent: "Service lens updates to mod_b and mod_c".to_owned(),
                correlation: PatchCorrelation {
                    goal_id: Some("goal-lens-2".to_owned()),
                    ..PatchCorrelation::default()
                },
                operation_id: Some(op_id.to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            clock.as_ref(),
        )
        .unwrap();
    let cs_cand = prepared
        .unsigned_change_set
        .expect("service prepare_lens_land must return unsignedChangeSet on v2 repo");
    assert_eq!(cs_cand.members.len(), 2);
    assert!(!cs_cand.members[1]
        .parents
        .contains(&cs_cand.members[0].patch_id));

    let local_signer = ClientChangeSetSigner::from_key(fixture.operator.clone()).unwrap();
    let intended: Vec<IntendedMemberOperation> = cs_cand
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (signed_cs, binding) = local_signer
        .review_and_sign_candidate(
            &cs_cand.repository,
            &cs_cand.authorization_context.target_track,
            &intended,
            &cs_cand,
            now_unix(),
        )
        .unwrap();

    let submit_resp = client
        .land_change_set_with_options(
            &store_id,
            &caller,
            op_id.to_owned(),
            &LandChangeSetSubmitRequest {
                signed_change_set: signed_cs,
                candidate_binding: Some(binding),
                cert: None,
                cosigner_certs: BTreeMap::new(),
                fresh: false,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(submit_resp.ok, "{submit_resp:?}");
    assert_eq!(submit_resp.status, LensLandStatus::Landed);
    assert_eq!(submit_resp.frontier, "F2");
    assert_eq!(submit_resp.goal_id.as_deref(), Some("goal-lens-2"));
    assert_eq!(submit_resp.member_patch_ids.len(), 2);
    for pid in &submit_resp.member_patch_ids {
        assert_eq!(
            submit_resp.finality.get(pid).map(|f| &f.state),
            Some(&FinalityState::Settled)
        );
    }

    let rec = client
        .reconcile_lens_land(
            &store_id,
            &caller,
            &DaemonLandReconcileRequest {
                work_dir: lens_dir,
                processed: prepared.processed,
                accepted: prepared.accepted,
                landed_nodes: prepared
                    .batches
                    .iter()
                    .flat_map(|b| b.batch_node_ids.iter().cloned())
                    .collect(),
                clear_reads: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(rec.frontier, "F2");

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn concurrent_agents_compatible_incompatible_resolution_and_handoff() {
    let (fixture, mut ws) = TestFixture::new(true);
    let (key_a, cert_a) = fixture.issue_agent(&mut ws, "agent-a", &["*"], &["dev"], None, false);
    let (key_b, cert_b) = fixture.issue_agent(&mut ws, "agent-b", &["*"], &["dev"], None, false);
    let (key_r, cert_r) = fixture.issue_agent(&mut ws, "agent-resolver", &["*"], &["dev"], None, false);
    let signer_a = AgentSigner::new(key_a, cert_a).unwrap();
    let signer_b = AgentSigner::new(key_b, cert_b).unwrap();
    let signer_r = AgentSigner::new(key_r, cert_r).unwrap();

    let _ = forward_to_workspace(
        &signer_a,
        &mut ws,
        rpc_tool_call(1, "ket_read", &json!({ "symbol": "mod_a::alpha" })),
    );
    let _ = forward_to_workspace(
        &signer_b,
        &mut ws,
        rpc_tool_call(2, "ket_read", &json!({ "symbol": "mod_b::beta" })),
    );

    let land_a = forward_to_workspace(
        &signer_a,
        &mut ws,
        rpc_tool_call(
            3,
            "ket_land",
            &json!({
                "symbol": "mod_a::alpha",
                "baseFrontier": "F0",
                "code": "def alpha():\n    return 101\n",
                "intent": "agent-a updates alpha"
            }),
        ),
    );
    assert_eq!(land_a["ok"], true, "{land_a}");
    assert_eq!(land_a["frontier"], "F1");

    let land_b = forward_to_workspace(
        &signer_b,
        &mut ws,
        rpc_tool_call(
            4,
            "ket_land",
            &json!({
                "symbol": "mod_b::beta",
                "baseFrontier": "F0",
                "code": "def beta():\n    return 202\n",
                "intent": "agent-b updates beta"
            }),
        ),
    );
    assert_eq!(land_b["ok"], true, "{land_b}");
    assert_eq!(land_b["frontier"], "F2");
    assert_ne!(land_a["changeSetId"], land_b["changeSetId"]);

    let gamma_a = forward_to_workspace(
        &signer_a,
        &mut ws,
        rpc_tool_call(
            5,
            "ket_land",
            &json!({
                "symbol": "mod_c::gamma",
                "baseFrontier": "F2",
                "code": "def gamma():\n    return 301\n",
                "intent": "agent-a sets gamma to 301"
            }),
        ),
    );
    assert_eq!(gamma_a["ok"], true, "{gamma_a}");
    assert_eq!(gamma_a["frontier"], "F3");

    let gamma_b = forward_to_workspace(
        &signer_b,
        &mut ws,
        rpc_tool_call(
            6,
            "ket_land",
            &json!({
                "symbol": "mod_c::gamma",
                "baseFrontier": "F2",
                "code": "def gamma():\n    return 302\n",
                "intent": "agent-b sets gamma to 302"
            }),
        ),
    );
    assert_eq!(gamma_b["ok"], false, "{gamma_b}");
    assert_eq!(gamma_b["status"], "superposition");
    assert_eq!(ws.repo.frontier_id(), "F3");
    assert_eq!(ws.repo.active_superpositions.len(), 1);

    let resolved = forward_to_workspace(
        &signer_r,
        &mut ws,
        rpc_tool_call(
            7,
            "ket_resolve",
            &json!({
                "symbol": "mod_c::gamma",
                "code": "def gamma():\n    return 303\n",
                "rationale": "Unify gamma variants cleanly"
            }),
        ),
    );
    assert_eq!(resolved["ok"], true, "{resolved}");
    assert_eq!(resolved["protocolFormat"], PROTOCOL_ID);
    assert!(resolved["changeSetId"].as_str().unwrap().starts_with("cs1_"));
    assert_eq!(resolved["status"], "resolved");
    assert_eq!(resolved["finality"]["state"], "settled");
    assert_eq!(resolved["remainingSuperpositions"], 0);
    assert_eq!(resolved["frontier"], "F4");

    let lens_dir = fixture.dir.path().join("handoff-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    let _ = sync_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, "F4").unwrap();
    assert!(fs::read_to_string(lens_dir.join("mod_c.py"))
        .unwrap()
        .contains("return 303"));
    fs::write(lens_dir.join("mod_c.py"), "def gamma():\n    return 404\n").unwrap();

    let lens_rep = land_human_lens_with_transport(
        &lens_dir,
        &mut ws,
        "operator",
        "Human lens handoff update",
        None,
        &LensLandOptions {
            signer: Some(fixture.operator.clone()),
            ..LensLandOptions::default()
        },
    )
    .unwrap();
    assert!(lens_rep.ok, "{lens_rep:?}");
    assert_eq!(lens_rep.frontier, "F5");
    assert!(lens_rep.change_set_id.is_some());

    let mcp_read = forward_to_workspace(
        &signer_a,
        &mut ws,
        rpc_tool_call(8, "ket_read", &json!({ "symbol": "mod_c::gamma" })),
    );
    assert_eq!(mcp_read["frontier"], "F5");
    assert!(mcp_read["code"].as_str().unwrap().contains("return 404"));

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn denied_member_rejects_entire_change_set_atomically() {
    let (fixture, mut ws) = TestFixture::new(true);
    let (bob_key, bob_cert) = fixture.issue_agent(
        &mut ws,
        "bob",
        &["mod_a"],
        &["dev"],
        None,
        true,
    );

    let lens_dir = fixture.dir.path().join("scoped-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    fs::write(lens_dir.join("mod_a.py"), "def alpha():\n    return 55\n").unwrap();
    fs::write(lens_dir.join("mod_b.py"), "def beta():\n    return 66\n").unwrap();

    let check_rep = dry_check_human_lens_with_options(
        &lens_dir,
        &ws,
        &LensCheckOptions {
            scope: CandidateScopeMode::Frontier,
            actor_id: Some("bob".to_owned()),
            cert: Some(bob_cert.clone()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!check_rep.ok);
    assert_eq!(check_rep.status.as_deref(), Some("security_rejected"));

    let land_err = land_human_lens_with_transport(
        &lens_dir,
        &mut ws,
        "bob",
        "Attempt disallowed mod_b edit alongside allowed mod_a",
        None,
        &LensLandOptions {
            signer: Some(bob_key),
            cert: Some(bob_cert),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        land_err.contains("POLICY_VIOLATION") || land_err.contains("PolicyViolation") || land_err.contains("Denied"),
        "expected policy violation error, got: {land_err}"
    );
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);
}

#[test]
fn verification_failure_cancellation_private_recovery_and_checkpoint_sealing() {
    let (fixture, mut ws) = TestFixture::new(true);
    let (alice_key, alice_cert) = fixture.issue_agent(
        &mut ws,
        "alice",
        &["*"],
        &["dev"],
        None,
        true,
    );
    let signer = AgentSigner::new(alice_key, alice_cert).unwrap();

    let fail_land = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(
            1,
            "ket_land",
            &json!({
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 999\n",
                "intent": "Failing witness edit",
                "witnesses": [{
                    "id": "w_fail_alpha",
                    "description": "alpha must return 1",
                    "code": "assert alpha() == 1",
                    "targetNodes": []
                }]
            }),
        ),
    );
    assert_eq!(fail_land["ok"], false, "{fail_land}");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);
    let blocked = ws.load_blocked_landings();
    assert!(!blocked.is_empty(), "private blocked-landing recovery must be recorded");

    let lens_dir = fixture.dir.path().join("cancel-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    let edited_code = "def alpha():\n    return 77\n";
    fs::write(lens_dir.join("mod_a.py"), edited_code).unwrap();

    let cancel_flag = ket_lang::CancelFlag::new();
    cancel_flag.cancel();
    ws = ws.with_verification_cancel_flag(cancel_flag);
    let cancel_err = land_human_lens_with_transport(
        &lens_dir,
        &mut ws,
        "operator",
        "Cancelled lens edit",
        None,
        &LensLandOptions {
            signer: Some(fixture.operator.clone()),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        cancel_err.to_lowercase().contains("cancel"),
        "expected cancellation error, got: {cancel_err}"
    );
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(fs::read_to_string(lens_dir.join("mod_a.py")).unwrap(), edited_code);

    ws = ws.with_verification_cancel_flag(ket_lang::CancelFlag::new());

    let op_kem = ActorEncryptionKeyPair::generate_bound(&fixture.operator).unwrap();
    let tenant = "ket-tenant-v1:acme/repo";
    let mut private_lens = ws
        .create_private_lens(
            tenant,
            &fixture.operator,
            &[op_kem.public_only()],
            &BTreeMap::new(),
            PrivateDraft {
                name: "secret-refactor".to_owned(),
                intent: "Private checkpoint 1".to_owned(),
                changes: vec![
                    json!({ "symbol": "mod_a::alpha", "code": "def alpha():\n    return 500\n" }),
                    json!({ "symbol": "mod_b::beta", "code": "def beta():\n    return 600\n" }),
                ],
            },
        )
        .unwrap();
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(ws.repo.frontier_id(), "F0");

    ws.rebase_private_lens(
        tenant,
        &mut private_lens,
        &fixture.operator,
        &op_kem,
        Some(PrivateDraft {
            name: "secret-refactor".to_owned(),
            intent: "Private checkpoint 2".to_owned(),
            changes: vec![
                json!({ "symbol": "mod_a::alpha", "code": "def alpha():\n    return 501\n" }),
                json!({ "symbol": "mod_b::beta", "code": "def beta():\n    return 601\n" }),
            ],
        }),
    )
    .unwrap();
    assert_eq!(ws.audit_entry_count(), 0);

    let released_ids = ws
        .declassify_private_lens(tenant, &private_lens, &fixture.operator, &op_kem, None, false)
        .unwrap();
    assert_eq!(released_ids.len(), 2);
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.audit_entry_count(), 1);
    let entries = ws.audit_entries().unwrap();
    assert!(matches!(entries[0], AuditLogEntry::V2(ref v2) if v2.members.len() == 2));

    let dup_release = ws.declassify_private_lens(
        tenant,
        &private_lens,
        &fixture.operator,
        &op_kem,
        None,
        false,
    );
    assert!(dup_release.is_err());

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn overlapping_preparations_and_idempotent_lost_response_reconciliation() {
    let (fixture, mut ws) = TestFixture::new(true);
    let (alice_key, alice_cert) = fixture.issue_agent(
        &mut ws,
        "alice",
        &["*"],
        &["dev"],
        None,
        true,
    );
    let (bob_key, bob_cert) = fixture.issue_agent(
        &mut ws,
        "bob",
        &["*"],
        &["dev"],
        None,
        true,
    );

    let prep_alice = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 12\n",
                "intent": "alice earlier prep",
                "operationId": "op-alice-earlier",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(prep_alice["ok"], true, "{prep_alice}");
    let cand_earlier: PreparedChangeSetCandidate =
        serde_json::from_value(prep_alice["unsignedChangeSet"].clone()).unwrap();

    let signer_alice = AgentSigner::new(alice_key.clone(), alice_cert.clone()).unwrap();
    let first_land = forward_to_workspace(
        &signer_alice,
        &mut ws,
        rpc_tool_call(
            1,
            "ket_land",
            &json!({
                "symbol": "mod_b::beta",
                "code": "def beta():\n    return 24\n",
                "intent": "alice publishes beta first",
                "operationId": "op-alice-first"
            }),
        ),
    );
    assert_eq!(first_land["ok"], true, "{first_land}");
    let first_cs_id = first_land["changeSetId"].as_str().unwrap().to_owned();
    let first_member_ids = first_land["memberPatchIds"].clone();

    let cs_signer_alice =
        ClientChangeSetSigner::from_key_and_cert(alice_key, alice_cert.clone()).unwrap();
    let intended_earlier: Vec<IntendedMemberOperation> = cand_earlier
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (signed_earlier, binding_earlier) = cs_signer_alice
        .review_and_sign_candidate(
            &cand_earlier.repository,
            &cand_earlier.authorization_context.target_track,
            &intended_earlier,
            &cand_earlier,
            now_unix(),
        )
        .unwrap();
    let earlier_resp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 12\n",
                "intent": "alice earlier prep",
                "operationId": "op-alice-earlier",
                "signedChangeSet": signed_earlier,
                "expectedChangeSetId": signed_earlier.envelope.change_set_id,
                "expectedCandidateBinding": binding_earlier,
                "prepareOnly": false
            }),
        )
        .unwrap();
    assert_eq!(earlier_resp["ok"], true, "{earlier_resp}");
    assert_eq!(earlier_resp["patchId"], cand_earlier.members[0].patch_id);
    assert_ne!(earlier_resp["patchId"], first_member_ids[0]);

    let reconciled_mcp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "reconcileOnly": true,
                "operationId": "op-alice-first",
                "expectedChangeSetId": first_cs_id
            }),
        )
        .unwrap();
    assert_eq!(reconciled_mcp["ok"], true, "{reconciled_mcp}");
    assert_eq!(reconciled_mcp["reconciled"], true);
    assert_eq!(reconciled_mcp["changeSetId"], first_cs_id);
    assert_eq!(reconciled_mcp["memberPatchIds"], first_member_ids);
    assert_eq!(reconciled_mcp["finality"]["state"], "settled");
    assert_eq!(ws.audit_entry_count(), 2);

    let conflict_resp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 99\n",
                "intent": "conflicting op reuse",
                "operationId": "op-alice-first",
                "expectedChangeSetId": "cs1_00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "reconcileOnly": true
            }),
        )
        .unwrap();
    assert_eq!(conflict_resp["ok"], false, "{conflict_resp}");
    assert_eq!(conflict_resp["reason"], "operation_id_conflict");

    let now = now_unix();
    let bob_cert_v2 = sign_cert(
        &fixture.operator,
        ShortLivedCert {
            cert_id: "cert-bob-2".to_owned(),
            actor_id: "bob".to_owned(),
            issuer_id: fixture.operator.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 7200,
            subject_public_key_b64: bob_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: bob_cert.scope,
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    ws.access
        .issued_certs
        .insert(bob_cert_v2.cert_id.clone(), bob_cert_v2.clone());
    ws.access
        .active_certs
        .insert("bob".to_owned(), bob_cert_v2.cert_id.clone());
    ws.persist_all().unwrap();

    let signer_bob_rotated = AgentSigner::new(bob_key, bob_cert_v2).unwrap();
    let rotated_land = forward_to_workspace(
        &signer_bob_rotated,
        &mut ws,
        rpc_tool_call(
            2,
            "ket_land",
            &json!({
                "symbol": "mod_c::gamma",
                "code": "def gamma():\n    return 333\n",
                "intent": "Land with rotated cert",
                "operationId": "op-bob-rotated"
            }),
        ),
    );
    assert_eq!(rotated_land["ok"], true, "{rotated_land}");
    assert_eq!(rotated_land["finality"]["state"], "settled");

    let lens_dir = fixture.dir.path().join("reconcile-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    drop(ws);

    fs::write(lens_dir.join("mod_a.py"), "def alpha():\n    return 888\n").unwrap();

    let state_dir = fixture.dir.path().join("service-reconcile-state");
    let clock = Arc::new(ManualClock::new(now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server1 = UserServiceServer::start(cfg.clone()).unwrap();
    let client1 = connect_service(&state_dir, "operator", &clock);
    let store_id = fixture.store_identity();
    let caller = CallerSigner::human(fixture.operator.clone()).unwrap();

    let svc_op_id = "op-svc-reconcile-cs-1";
    let prep_svc = client1
        .prepare_lens_land(
            &store_id,
            &caller,
            &DaemonLandPrepareRequest {
                work_dir: lens_dir,
                actor_id: "operator".to_owned(),
                intent: "Service reconcile test".to_owned(),
                correlation: PatchCorrelation {
                    goal_id: Some("goal-rec".to_owned()),
                    ..PatchCorrelation::default()
                },
                operation_id: Some(svc_op_id.to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            clock.as_ref(),
        )
        .unwrap();
    let cs_cand = prep_svc.unsigned_change_set.unwrap();
    let local_signer = ClientChangeSetSigner::from_key(fixture.operator.clone()).unwrap();
    let intended: Vec<IntendedMemberOperation> = cs_cand
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (signed_cs, binding) = local_signer
        .review_and_sign_candidate(
            &cs_cand.repository,
            &cs_cand.authorization_context.target_track,
            &intended,
            &cs_cand,
            now_unix(),
        )
        .unwrap();
    let expected_cs_id = signed_cs.envelope.change_set_id.clone();
    let submit_req = LandChangeSetSubmitRequest {
        signed_change_set: signed_cs,
        candidate_binding: Some(binding),
        cert: None,
        cosigner_certs: BTreeMap::new(),
        fresh: false,
        diagnostic_options: ket_core::DiagnosticOptions::default(),
    };
    let submit_out = client1
        .land_change_set_with_options(
            &store_id,
            &caller,
            svc_op_id.to_owned(),
            &submit_req,
            clock.as_ref(),
        )
        .unwrap();
    assert!(submit_out.ok);
    assert_eq!(submit_out.change_set_id, expected_cs_id);

    server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();
    let server2 = UserServiceServer::start(cfg).unwrap();
    let client2 = connect_service(&state_dir, "operator", &clock);
    let submit_payload = serde_json::to_value(&submit_req).unwrap();
    let rec_outcome = client2
        .reconcile_mutation(
            &store_id,
            &caller,
            svc_op_id,
            OP_LENS_LAND_SUBMIT_CHANGE_SET,
            &submit_payload,
            Some(expected_cs_id.clone()),
            clock.as_ref(),
        )
        .unwrap();
    match rec_outcome {
        ReconciliationOutcome::AlreadyCompleted { receipt, .. } => {
            let outcome_json = receipt.outcome_json.expect("reconciled outcome_json");
            assert_eq!(outcome_json["ok"], true);
            assert_eq!(outcome_json["changeSetId"], expected_cs_id);
            assert_eq!(outcome_json["goalId"], "goal-rec");
        }
        other => panic!("expected AlreadyCompleted reconciliation, got {other:?}"),
    }

    server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
fn cli_subprocess_check_and_land_json_and_queued_multi_author_solve() {
    let (fixture, mut ws) = TestFixture::new(true);

    let (key_a, cert_a) = fixture.issue_agent(&mut ws, "alice", &["*"], &["dev"], None, false);
    let (key_b, cert_b) = fixture.issue_agent(&mut ws, "bob", &["*"], &["dev"], None, false);
    let signer_a = AgentSigner::new(key_a, cert_a).unwrap();
    let signer_b = AgentSigner::new(key_b, cert_b).unwrap();

    let q_a = forward_to_workspace(
        &signer_a,
        &mut ws,
        rpc_tool_call(
            1,
            "ket_land",
            &json!({
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 701\n",
                "intent": "alice queued change",
                "solveMode": "queue"
            }),
        ),
    );
    assert_eq!(q_a["ok"], true, "{q_a}");
    assert_eq!(q_a["status"], "queued");
    let cs_a = q_a["changeSetId"].as_str().unwrap().to_owned();

    let q_b = forward_to_workspace(
        &signer_b,
        &mut ws,
        rpc_tool_call(
            2,
            "ket_land",
            &json!({
                "symbol": "mod_b::beta",
                "code": "def beta():\n    return 702\n",
                "intent": "bob queued change",
                "solveMode": "queue"
            }),
        ),
    );
    assert_eq!(q_b["ok"], true, "{q_b}");
    assert_eq!(q_b["status"], "queued");
    let cs_b = q_b["changeSetId"].as_str().unwrap().to_owned();
    assert_ne!(cs_a, cs_b);
    assert_eq!(ws.audit_entry_count(), 0);
    let _ = fsck(&fixture.store, false, None).unwrap();

    let solve_prep = ws
        .call_tool(
            "ket_solve",
            &json!({ "actorId": "operator", "prepareOnly": true }),
        )
        .unwrap();
    assert_eq!(solve_prep["ok"], true, "{solve_prep}");
    let solve_payload = ket_crypto::canonical_rpc_action_payload(
        solve_prep["action"].as_str().unwrap(),
        solve_prep["workspaceId"].as_str().unwrap(),
        solve_prep["frontier"].as_str().unwrap(),
        solve_prep["actorId"].as_str().unwrap(),
        &solve_prep["target"],
        solve_prep["nonce"].as_str().unwrap(),
        solve_prep["timestamp"].as_u64().unwrap(),
    )
    .unwrap();
    let solve_sig = fixture.operator.sign_bytes(&solve_payload).unwrap();
    let solve_res = ws
        .call_tool(
            "ket_solve",
            &json!({
                "actorId": "operator",
                "nonce": solve_prep["nonce"],
                "timestamp": solve_prep["timestamp"],
                "signature": solve_sig,
                "prepareOnly": false
            }),
        )
        .unwrap();
    assert_eq!(solve_res["ok"], true, "{solve_res}");
    assert_eq!(solve_res["changeSetIds"].as_array().unwrap().len(), 2);
    assert_eq!(ws.audit_entry_count(), 2);
    let entries = ws.audit_entries().unwrap();
    let authors: Vec<&str> = entries
        .iter()
        .map(|e| e.envelope().unwrap().header.author.as_str())
        .collect();
    assert!(authors.contains(&"alice"));
    assert!(authors.contains(&"bob"));
    assert_eq!(ws.repo.frontier_id(), "F2");

    let lens_dir = fixture.dir.path().join("cli-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    drop(ws);

    let fake_home = fixture.dir.path().join("fake-home");
    let key_dir = fake_home.join(".ket").join("keys");
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(
        key_dir.join("operator.json"),
        serde_json::to_vec_pretty(&fixture.operator).unwrap(),
    )
    .unwrap();
    fs::write(lens_dir.join("mod_c.py"), "def gamma():\n    return 909\n").unwrap();

    let ket_bin = env!("CARGO_BIN_EXE_ket");
    let check_out = Command::new(ket_bin)
        .current_dir(&lens_dir)
        .env("HOME", &fake_home)
        .env("KET_SERVICE_MODE", "embedded")
        .args([
            "check",
            "--json",
            "--actor",
            "operator",
            "--store",
            fixture.store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "ket check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["ok"], true, "{check_json}");
    assert_eq!(check_json["dryRun"], true);

    let land_out = Command::new(ket_bin)
        .current_dir(&lens_dir)
        .env("HOME", &fake_home)
        .env("KET_SIGNING_KEY", key_dir.join("operator.json"))
        .env("KET_SERVICE_MODE", "embedded")
        .args([
            "land",
            "--json",
            "--actor",
            "operator",
            "--goal",
            "goal-cli-v2",
            "--store",
            fixture.store.to_str().unwrap(),
            "-m",
            "CLI standalone v2 land",
        ])
        .output()
        .unwrap();
    assert!(
        land_out.status.success(),
        "ket land failed: stdout={} stderr={}",
        String::from_utf8_lossy(&land_out.stdout),
        String::from_utf8_lossy(&land_out.stderr)
    );
    let land_json: Value = serde_json::from_slice(&land_out.stdout).unwrap();
    assert_eq!(land_json["ok"], true, "{land_json}");
    assert_eq!(land_json["status"], "landed");
    assert_eq!(land_json["frontier"], "F3");
    assert!(land_json["changeSetId"]
        .as_str()
        .unwrap()
        .starts_with("cs1_"));
    assert_eq!(land_json["memberPatchIds"].as_array().unwrap().len(), 1);
    assert_eq!(land_json["goalId"], "goal-cli-v2");
    let pid = land_json["memberPatchIds"][0].as_str().unwrap();
    assert_eq!(land_json["finality"][pid]["state"], "settled");

    let _ = fsck(&fixture.store, false, None).unwrap();
}

#[test]
#[allow(clippy::redundant_clone)]
fn tampered_service_and_daemon_lens_candidates_fail_closed_without_signing_or_submitting() {
    use ket_core::GraphOp;
    use ket_crypto::change_set::{
        ApplicationConstraints, RepositoryBinding,
    };
    use ket_daemon::server::DaemonWorkspaceContext;
    use ket_workspace::{
        prepare_lens_land, verify_and_sign_prepared_lens_change_set,
        verify_pre_reconciled_lens_change_set, LocalLensLandTrust,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    let (fixture, mut ws) = TestFixture::new(true);
    let lens_dir = fixture.dir.path().join("tamper-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    let mut manifest = ket_workspace::LocalLensManifest::load(&lens_dir).unwrap();
    manifest.store_root = Some(fixture.store.clone());
    manifest.source_dir = Some(fixture.store.clone());
    manifest.save(&lens_dir).unwrap();

    fs::write(lens_dir.join("mod_a.py"), "def alpha():\n    return 42\n").unwrap();

    let requested_corr = PatchCorrelation {
        goal_id: Some("goal-orig".to_owned()),
        session_id: Some("sess-orig".to_owned()),
        metadata: BTreeMap::from([("ticket".to_owned(), "KET-391".to_owned())]),
    };
    let explicit_op_id = "lensop-explicit-391";
    let local_trust = LocalLensLandTrust::load(
        &fixture.store,
        Some(&ws.workspace_id()),
        &lens_dir,
        "operator",
        "Intended alpha update",
        &requested_corr,
        Some(explicit_op_id),
        None,
        None,
    )
    .unwrap();
    assert!(local_trust.format_activation_active);
    assert_eq!(local_trust.expected_operation_id, explicit_op_id);
    assert_eq!(local_trust.expected_track, "dev");

    let honest_prepared = prepare_lens_land(
        &mut ws,
        &DaemonLandPrepareRequest {
            work_dir: lens_dir.clone(),
            actor_id: "operator".to_owned(),
            intent: "Intended alpha update".to_owned(),
            correlation: requested_corr.clone(),
            operation_id: Some(local_trust.expected_operation_id.clone()),
            target_track: None,
            fresh: false,
            cert: None,
        },
    )
    .unwrap();
    let honest_cs = honest_prepared
        .unsigned_change_set
        .clone()
        .expect("honest unsigned_change_set");

    let (signed_ok, _binding_ok) = verify_and_sign_prepared_lens_change_set(
        &honest_cs,
        &honest_prepared,
        &local_trust,
        &lens_dir,
        &fixture.operator,
    )
    .expect("honest candidate must verify and sign");
    assert_eq!(
        signed_ok.envelope.header.repository,
        local_trust.expected_repository
    );
    assert_eq!(
        signed_ok.envelope.header.authorization_context.target_track,
        "dev"
    );

    {
        let mut bad_cs = honest_cs.clone();
        bad_cs.repository = RepositoryBinding::from_genesis_root("a".repeat(128)).unwrap();
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("repository"), "unexpected error: {err}");
    }

    {
        let mut bad_cs = honest_cs.clone();
        bad_cs.authorization_context.target_track = "main".to_owned();
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("authorizationContext"), "unexpected error: {err}");
    }

    {
        let mut bad_cs = honest_cs.clone();
        bad_cs.base_frontier = "F99".to_owned();
        bad_cs.members[0].base_frontier = "F99".to_owned();
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("baseFrontier"), "unexpected error: {err}");
    }

    {
        let mut bad_prep = honest_prepared.clone();
        let mut bad_cs = honest_cs.clone();
        bad_prep.correlation.goal_id = Some("goal-hijacked".to_owned());
        bad_cs.goal_id = Some("goal-hijacked".to_owned());
        bad_cs.members[0].goal_id = Some("goal-hijacked".to_owned());
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &bad_prep,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("correlation"), "unexpected error: {err}");
    }

    {
        let mut bad_prep = honest_prepared.clone();
        let mut bad_cs = honest_cs.clone();
        bad_prep.operation_id = Some("lensop-forged".to_owned());
        bad_cs.metadata.insert(
            ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
            "lensop-forged".to_owned(),
        );
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &bad_prep,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("operationId"), "unexpected error: {err}");
    }

    {
        let mut bad_cs = honest_cs.clone();
        bad_cs.application_constraints = ApplicationConstraints {
            pre_publication_verified: false,
            ..ApplicationConstraints::atomic_default(false)
        };
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(
            err.contains("applicationConstraints"),
            "unexpected error: {err}"
        );
    }

    {
        let mut bad_cs = honest_cs.clone();
        if let Some(ref mut p) = bad_cs.members[0].principal {
            p.session_id = Some("sess-forged".to_owned());
        }
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(err.contains("member"), "unexpected error: {err}");
    }

    let mut jointly_altered_body_prep = honest_prepared.clone();
    {
        let forged_ops = vec![GraphOp::MutateBody {
            node_id: honest_cs.members[0].mutates[0].target_node_id().to_owned(),
            new_body: "def alpha():\n    return 666\n".to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }];
        jointly_altered_body_prep.batches[0].ops.clone_from(&forged_ops);
        let mut bad_cs = honest_cs.clone();
        bad_cs.members[0].mutates = forged_ops;
        jointly_altered_body_prep.unsigned_change_set = Some(bad_cs.clone());
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &jointly_altered_body_prep,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(
            err.contains("does not match local file contents"),
            "expected local disk mismatch, got: {err}"
        );
    }

    {
        let beta_node_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.module == "mod_b")
            .unwrap()
            .id
            .clone();
        let mut bad_prep = honest_prepared.clone();
        let smuggled_ops = vec![GraphOp::MutateBody {
            node_id: beta_node_id,
            new_body: "def beta():\n    return 2\n".to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }];
        bad_prep.batches[0].ops.clone_from(&smuggled_ops);
        let mut bad_cs = honest_cs.clone();
        bad_cs.members[0].mutates = smuggled_ops;
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &bad_prep,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(
            err.contains("unmodified local file"),
            "expected unmodified file rejection, got: {err}"
        );
    }

    {
        let fake_pre = ket_workspace::workspace::PublishedChangeSetReport {
            change_set_id: format!("cs1_{}", "b".repeat(128)),
            log_index: 0,
            entry_hash: "c".repeat(128),
            frontier: "F1".to_owned(),
            merkle_root_hex: "d".repeat(128),
            member_patch_ids: vec!["p_1_operator".to_owned()],
            deduplicated: true,
            attempts: 1,
        };
        let err = verify_pre_reconciled_lens_change_set(
            &fake_pre,
            &honest_prepared,
            &local_trust,
            &lens_dir,
            &fixture.operator,
        )
        .unwrap_err();
        assert!(
            err.contains("not found in local .ket/log.jsonl")
                || err.contains("Cannot read local audit log"),
            "expected spoofed pre_reconciled rejection, got: {err}"
        );
    }

    let ws_id = ws.workspace_id();
    let revision = ws.revision_id().unwrap();
    let default_track = ws.default_landing_track();
    let public_keys = ws
        .keys
        .keys
        .iter()
        .map(|(k, v)| (k.clone(), v.public_key_b64.clone()))
        .collect();
    let enrolled_actors = ws.keys.keys.keys().cloned().collect();
    drop(ws);

    let fake_home = fixture.dir.path().join("tamper-home");
    let key_dir = fake_home.join(".ket").join("keys");
    fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("operator.json");
    fs::write(&key_path, serde_json::to_vec_pretty(&fixture.operator).unwrap()).unwrap();

    for scenario in ["jointly_altered", "spoofed_pre_reconciled"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = format!("tok-{scenario}");

        let daemon_lock_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(fixture.store.join(".ket").join("daemon.lock"))
            .unwrap();
        daemon_lock_file.try_lock().unwrap();
        let desc = json!({
            "schemaVersion": 1,
            "addr": format!("http://{addr}"),
            "token": token,
            "pid": std::process::id(),
        });
        fs::write(
            fixture.store.join(".ket").join("daemon.json"),
            serde_json::to_vec_pretty(&desc).unwrap(),
        )
        .unwrap();

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let prepare_calls = Arc::new(AtomicUsize::new(0));
        let submit_calls = Arc::new(AtomicUsize::new(0));
        let reconcile_calls = Arc::new(AtomicUsize::new(0));
        let prepare_clone = Arc::clone(&prepare_calls);
        let submit_clone = Arc::clone(&submit_calls);
        let reconcile_clone = Arc::clone(&reconcile_calls);

        let ctx_resp = DaemonWorkspaceContext {
            source_dir: fixture.store.clone(),
            store_root: fixture.store.clone(),
            workspace_id: ws_id.clone(),
            frontier: "F0".to_owned(),
            revision: revision.clone(),
            default_landing_track: default_track.clone(),
            key_id: None,
            unsafe_unsandboxed_witnesses: false,
            remotes: BTreeMap::new(),
            revoked_actors: std::collections::BTreeSet::new(),
            public_keys: Clone::clone(&public_keys),
            enrolled_actors: Clone::clone(&enrolled_actors),
            active_certs: BTreeMap::new(),
            remote_freshness: None,
            change_set_protocol_active: true,
        };
        let mut prepare_payload = jointly_altered_body_prep.clone();
        if scenario == "spoofed_pre_reconciled" {
            prepare_payload.unsigned_change_set = None;
            prepare_payload.pre_reconciled_change_set =
                Some(ket_workspace::workspace::PublishedChangeSetReport {
                    change_set_id: format!("cs1_{}", "e".repeat(128)),
                    log_index: 0,
                    entry_hash: "f".repeat(128),
                    frontier: "F1".to_owned(),
                    merkle_root_hex: "1".repeat(128),
                    member_patch_ids: vec!["p_1_operator".to_owned()],
                    deduplicated: true,
                    attempts: 1,
                });
        }

        let server_thread = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = vec![0u8; 65536];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or_default();
                let path = first_line.split_whitespace().nth(1).unwrap_or_default();
                if path == "/api/daemon/ping" {
                    let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                    let _ = stream.flush();
                    continue;
                }
                let body_bytes = if path == "/api/workspace/context" {
                    serde_json::to_vec(&Ok::<_, String>(&ctx_resp)).unwrap()
                } else if path == "/api/lens/land/prepare" {
                    prepare_clone.fetch_add(1, Ordering::SeqCst);
                    let mut resp = prepare_payload.clone();
                    if let Some(body_start) = req_str.find("\r\n\r\n") {
                        if let Ok(req_json) =
                            serde_json::from_str::<Value>(&req_str[body_start + 4..])
                        {
                            if let Some(op_id) = req_json["operationId"].as_str() {
                                resp.operation_id = Some(op_id.to_owned());
                                if let Some(ref mut cs) = resp.unsigned_change_set {
                                    cs.metadata.insert(
                                        ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
                                        op_id.to_owned(),
                                    );
                                }
                            }
                        }
                    }
                    serde_json::to_vec(&Ok::<_, String>(&resp)).unwrap()
                } else if path.starts_with("/api/lens/land") {
                    submit_clone.fetch_add(1, Ordering::SeqCst);
                    br#"{"Err":"unexpected submit"}"#.to_vec()
                } else if path.starts_with("/api/lens/reconcile") {
                    reconcile_clone.fetch_add(1, Ordering::SeqCst);
                    br#"{"Err":"unexpected reconcile"}"#.to_vec()
                } else {
                    br#"{"Ok":true}"#.to_vec()
                };
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = stream.write_all(http_resp.as_bytes());
                let _ = stream.write_all(&body_bytes);
                let _ = stream.flush();
            }
        });

        let ket_bin = env!("CARGO_BIN_EXE_ket");
        let out = Command::new(ket_bin)
            .current_dir(&lens_dir)
            .env("HOME", &fake_home)
            .env("KET_SIGNING_KEY", &key_path)
            .env("KET_SERVICE_MODE", "embedded")
            .args([
                "land",
                "--json",
                "--actor",
                "operator",
                "--goal",
                "goal-orig",
                "--session",
                "sess-orig",
                "--meta",
                "ticket=KET-391",
                "--operation-id",
                explicit_op_id,
                "-m",
                "Intended alpha update",
            ])
            .output()
            .unwrap();
        stop.store(true, Ordering::SeqCst);
        let _ = server_thread.join();
        daemon_lock_file.unlock().unwrap();

        assert_eq!(
            prepare_calls.load(Ordering::SeqCst),
            1,
            "scenario '{scenario}' must have routed through mock active daemon prepare endpoint! stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "scenario '{scenario}' must fail closed! stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            submit_calls.load(Ordering::SeqCst),
            0,
            "scenario '{scenario}' must NEVER sign or submit to daemon"
        );
        assert_eq!(
            reconcile_calls.load(Ordering::SeqCst),
            0,
            "scenario '{scenario}' must NEVER run local reconcile"
        );
        assert_eq!(
            fs::read_to_string(lens_dir.join("mod_a.py")).unwrap(),
            "def alpha():\n    return 42\n"
        );
    }
    let _ = fs::remove_file(fixture.store.join(".ket").join("daemon.json"));
    let _ = fs::remove_file(fixture.store.join(".ket").join("daemon.lock"));
}

#[test]
fn agent_signer_rejects_tampered_change_set_candidate_headers_without_signing_or_submitting() {
    use ket_crypto::change_set::{ApplicationConstraints, RepositoryBinding};
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Mutator = (&'static str, Box<dyn Fn(&mut PreparedChangeSetCandidate)>);

    let (fixture, mut ws) = TestFixture::new(true);
    let (alice_key, alice_cert) = fixture.issue_agent(
        &mut ws,
        "alice",
        &["*"],
        &["dev", "staging"],
        None,
        false,
    );
    let real_ws_id = ws.workspace_id();

    let base_req = rpc_tool_call(
        1,
        "ket_land",
        &json!({
            "symbol": "mod_a::alpha",
            "code": "def alpha():\n    return 42\n",
            "intent": "Legitimate edit",
            "goalId": "goal-a1",
            "targetTrack": "dev",
        }),
    );

    let cases: Vec<Mutator> = vec![
        (
            "altered_repository",
            Box::new(|c| {
                c.repository = RepositoryBinding::from_genesis_root("a".repeat(128)).unwrap();
            }),
        ),
        (
            "altered_target_track",
            Box::new(|c| {
                c.authorization_context.target_track = "staging".to_owned();
            }),
        ),
        (
            "altered_solve_mode",
            Box::new(|c| {
                c.authorization_context.solve_mode = "queue".to_owned();
            }),
        ),
        (
            "altered_goal_id",
            Box::new(|c| {
                c.goal_id = Some("goal-forged".to_owned());
                c.members[0].goal_id = Some("goal-forged".to_owned());
            }),
        ),
        (
            "altered_intent",
            Box::new(|c| {
                c.intent = "Hijacked intent".to_owned();
                c.members[0].intent = "Hijacked intent".to_owned();
            }),
        ),
        (
            "altered_base_frontier",
            Box::new(|c| {
                c.base_frontier = "F99".to_owned();
                c.members[0].base_frontier = "F99".to_owned();
            }),
        ),
        (
            "altered_metadata_op_id",
            Box::new(|c| {
                c.metadata.insert(
                    ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
                    "op-forged".to_owned(),
                );
            }),
        ),
        (
            "altered_constraints",
            Box::new(|c| {
                c.application_constraints = ApplicationConstraints {
                    pre_publication_verified: false,
                    ..ApplicationConstraints::atomic_default(false)
                };
            }),
        ),
        (
            "altered_principal",
            Box::new(|c| {
                if let Some(ref mut p) = c.members[0].principal {
                    p.delegated_by = "attacker".to_owned();
                }
            }),
        ),
        (
            "altered_member_body",
            Box::new(|c| {
                if let ket_core::GraphOp::MutateBody { ref mut new_body, .. } =
                    c.members[0].mutates[0]
                {
                    *new_body = "def alpha():\n    return 999\n".to_owned();
                }
            }),
        ),
    ];

    for (label, mutate_cs) in cases {
        let signer = AgentSigner::new(alice_key.clone(), alice_cert.clone())
            .unwrap()
            .with_expected_workspace_id(&real_ws_id)
            .with_expected_default_track("dev");
        let send_calls = AtomicUsize::new(0);
        let err = signer
            .forward_with_timings(base_req.clone(), |msg| {
                let call_idx = send_calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(
                    call_idx, 0,
                    "case '{label}' must NEVER send a second (submit) request after tampered prepareOnly"
                );
                let name = msg["params"]["name"].as_str().unwrap();
                let args = &msg["params"]["arguments"];
                let mut out = ws.call_tool(name, args)?;
                let mut cs: PreparedChangeSetCandidate =
                    serde_json::from_value(out["unsignedChangeSet"].clone()).unwrap();
                mutate_cs(&mut cs);
                out["unsignedChangeSet"] = serde_json::to_value(&cs).unwrap();
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "isError": false,
                        "content": [{ "type": "text", "text": serde_json::to_string(&out).unwrap() }]
                    }
                }))
            })
            .unwrap_err();
        assert_eq!(
            send_calls.load(Ordering::SeqCst),
            1,
            "case '{label}' must stop after prepareOnly without signing/submitting (err={err})"
        );
    }

    let wrong_ws_signer = AgentSigner::new(alice_key, alice_cert)
        .unwrap()
        .with_expected_workspace_id(format!("ket-ws-v1:{}", "f".repeat(128)));
    let redirect_calls = AtomicUsize::new(0);
    let redirect_err = wrong_ws_signer
        .forward_with_timings(base_req, |msg| {
            let call_idx = redirect_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(call_idx, 0, "workspace redirect must NEVER submit");
            let name = msg["params"]["name"].as_str().unwrap();
            let args = &msg["params"]["arguments"];
            let out = ws.call_tool(name, args)?;
            Ok(json!({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "isError": false,
                    "content": [{ "type": "text", "text": serde_json::to_string(&out).unwrap() }]
                }
            }))
        })
        .unwrap_err();
    assert!(
        redirect_err.contains("pinned session workspace"),
        "expected pinned workspace rejection, got: {redirect_err}"
    );
    assert_eq!(redirect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ws.audit_entry_count(), 0);
}

#[test]
#[allow(clippy::redundant_clone)]
fn same_file_multi_declaration_exact_per_node_verification_and_normal_landings() {
    use ket_core::{Contract, GraphOp, NodeKind, NodeProjection, SemanticNode};
    use ket_workspace::{
        prepare_lens_land, verify_and_sign_prepared_lens_change_set, LocalLensLandTrust,
        LocalLensManifest,
    };

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let store = dir.path().join("store");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("multi.py"),
        "def keep_fn():\n    return 1\n\n\ndef edit_fn():\n    return 2\n\n\ndef helper_fn():\n    return 3\n",
    )
    .unwrap();
    fs::write(src.join("mod_c.py"), "def gamma():\n    return 9\n").unwrap();
    fs::write(src.join("notes.txt"), "initial notes line\nsecond line\n").unwrap();

    let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    let operator = ActorKeyPair::generate("operator").unwrap();
    ws.keys
        .register_public_key("operator", &operator.public_key_b64);
    ws.policies
        .insert("operator".to_owned(), CapabilityPolicy::operator_full());
    ws.human_actors.insert("operator".to_owned());
    ws.trusted_cas
        .insert("operator".to_owned(), operator.public_only());
    ws.persist_all().unwrap();
    activate_v2_format(&mut ws, &operator);

    let lens_dir = dir.path().join("multi-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    let mut manifest = LocalLensManifest::load(&lens_dir).unwrap();
    manifest.store_root = Some(store.clone());
    manifest.source_dir = Some(store.clone());
    manifest.save(&lens_dir).unwrap();

    let keep_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.module == "multi" && n.name == "keep_fn")
        .unwrap()
        .clone();
    let edit_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.module == "multi" && n.name == "edit_fn")
        .unwrap()
        .clone();
    let notes_node = ws
        .repo
        .graph
        .find_asset_by_path("notes.txt")
        .unwrap()
        .clone();

    fs::write(
        lens_dir.join("multi.py"),
        "def keep_fn():\n    return 1\n\n\ndef edit_fn():\n    return 42\n\n\ndef helper_fn():\n    return 3\n",
    )
    .unwrap();
    fs::write(lens_dir.join("notes.txt"), "updated notes line\nsecond line\n").unwrap();

    let corr = PatchCorrelation {
        goal_id: Some("goal-multi-1".to_owned()),
        ..PatchCorrelation::default()
    };
    let op_id_1 = "lensop-multi-1";
    let trust1 = LocalLensLandTrust::load(
        &store,
        Some(&ws.workspace_id()),
        &lens_dir,
        "operator",
        "Update edit_fn and notes",
        &corr,
        Some(op_id_1),
        None,
        None,
    )
    .unwrap();

    let honest_prep1 = prepare_lens_land(
        &mut ws,
        &DaemonLandPrepareRequest {
            work_dir: lens_dir.clone(),
            actor_id: "operator".to_owned(),
            intent: "Update edit_fn and notes".to_owned(),
            correlation: corr.clone(),
            operation_id: Some(op_id_1.to_owned()),
            target_track: None,
            fresh: false,
            cert: None,
        },
    )
    .unwrap();
    let honest_cs1 = honest_prep1.unsigned_change_set.clone().unwrap();
    let multi_member_idx = honest_cs1
        .members
        .iter()
        .position(|m| {
            m.mutates
                .iter()
                .any(|op| op.target_node_id() == edit_node.id)
        })
        .expect("multi.py member");
    let multi_batch_idx = honest_prep1
        .batches
        .iter()
        .position(|b| {
            b.ops
                .iter()
                .any(|op| op.target_node_id() == edit_node.id)
        })
        .expect("multi.py batch");
    let notes_member_idx = honest_cs1
        .members
        .iter()
        .position(|m| {
            m.mutates
                .iter()
                .any(|op| op.target_node_id() == notes_node.id)
        })
        .expect("notes.txt member");
    let notes_batch_idx = honest_prep1
        .batches
        .iter()
        .position(|b| {
            b.ops
                .iter()
                .any(|op| op.target_node_id() == notes_node.id)
        })
        .expect("notes.txt batch");

    let assert_joint_tamper_rejected = |label: &str,
                                        member_idx: usize,
                                        batch_idx: usize,
                                        forged_ops: Vec<GraphOp>,
                                        expected_substr: &str| {
        let mut bad_prep = honest_prep1.clone();
        let mut bad_cs = honest_cs1.clone();
        bad_prep.batches[batch_idx].ops.clone_from(&forged_ops);
        bad_cs.members[member_idx].mutates = forged_ops;
        bad_prep.unsigned_change_set = Some(bad_cs.clone());
        let err = verify_and_sign_prepared_lens_change_set(
            &bad_cs,
            &bad_prep,
            &trust1,
            &lens_dir,
            &operator,
        )
        .unwrap_err();
        assert!(
            err.contains(expected_substr),
            "tamper case '{label}' expected '{expected_substr}', got: {err}"
        );
    };

    assert_joint_tamper_rejected(
        "remove_existing_keep_fn",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::RemoveNode {
                node_id: keep_node.id.clone(),
            },
        ],
        "still exists in local file",
    );

    assert_joint_tamper_rejected(
        "forged_set_projection",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::SetProjection {
                node_id: edit_node.id.clone(),
                projection: NodeProjection::default(),
            },
        ],
        "SetProjection",
    );

    assert_joint_tamper_rejected(
        "substring_body_on_edit_fn",
        multi_member_idx,
        multi_batch_idx,
        vec![GraphOp::MutateBody {
            node_id: edit_node.id.clone(),
            new_body: "return 42".to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        "does not match local file contents",
    );

    assert_joint_tamper_rejected(
        "cross_declaration_swap_in_same_file",
        multi_member_idx,
        multi_batch_idx,
        vec![GraphOp::MutateBody {
            node_id: edit_node.id.clone(),
            new_body: "def keep_fn():\n    return 1\n".to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        "does not match local file contents",
    );

    assert_joint_tamper_rejected(
        "unchanged_keep_fn_mutate",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::MutateBody {
                node_id: keep_node.id.clone(),
                new_body: keep_node.body.clone(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            },
        ],
        "unchanged declaration",
    );

    let honest_edit_body = match &honest_cs1.members[multi_member_idx].mutates[0] {
        GraphOp::MutateBody { new_body, .. } => new_body.clone(),
        other => panic!("expected MutateBody, got {other:?}"),
    };
    assert_joint_tamper_rejected(
        "forged_contract_signature_on_edit_fn",
        multi_member_idx,
        multi_batch_idx,
        vec![GraphOp::ChangeContract {
            node_id: edit_node.id.clone(),
            new_contract: Contract {
                signature: "def edit_fn(backdoor=1):".to_owned(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            new_body: honest_edit_body,
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        "signature",
    );

    assert_joint_tamper_rejected(
        "forged_substring_add_node",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::AddNode {
                node: SemanticNode {
                    id: "py_fn_multi_fake".to_owned(),
                    kind: NodeKind::Function,
                    language: "py".into(),
                    module: "multi".into(),
                    name: "fake".to_owned(),
                    file_path: Some("multi.py".into()),
                    body: "return 42".to_owned(),
                    contract: Contract {
                        signature: "def fake():".to_owned(),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    edges: vec![],
                    symbol_spans: vec![],
                    blob_ref: None,
                    ..keep_node.clone()
                },
            },
        ],
        "does not exist in local file",
    );

    assert_joint_tamper_rejected(
        "forged_add_node_duplicating_unchanged_keep_fn",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::AddNode {
                node: SemanticNode {
                    id: "py_fn_multi_keep_fn_dup".to_owned(),
                    ..keep_node.clone()
                },
            },
        ],
        "duplicates",
    );

    assert_joint_tamper_rejected(
        "forged_rename_without_move",
        multi_member_idx,
        multi_batch_idx,
        vec![
            honest_cs1.members[multi_member_idx].mutates[0].clone(),
            GraphOp::RenameSymbol {
                node_id: keep_node.id.clone(),
                new_name: "hijacked".to_owned(),
            },
        ],
        "without verified MoveNode",
    );

    assert_joint_tamper_rejected(
        "substring_asset_body",
        notes_member_idx,
        notes_batch_idx,
        vec![GraphOp::MutateBody {
            node_id: notes_node.id.clone(),
            new_body: "updated notes".to_owned(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }],
        "asset body",
    );

    let (signed1, binding1) = verify_and_sign_prepared_lens_change_set(
        &honest_cs1,
        &honest_prep1,
        &trust1,
        &lens_dir,
        &operator,
    )
    .expect("honest multi-declaration + asset edit must verify and sign");
    let empty_cosigners = BTreeMap::new();
    let mut pub_opts1 = ket_workspace::workspace::ChangeSetPublicationOptions::new(&empty_cosigners);
    pub_opts1.verify.expected_candidate_binding = Some(&binding1);
    let outcome1 = ws
        .land_signed_change_set_for_publication(&signed1, &pub_opts1)
        .unwrap();
    assert!(matches!(
        outcome1,
        ket_workspace::workspace::ChangeSetPublicationOutcome::Landed { .. }
    ));
    let _ = ket_workspace::reconcile_lens_land(
        &ws,
        &DaemonLandReconcileRequest {
            work_dir: lens_dir.clone(),
            processed: honest_prep1.processed.clone(),
            accepted: honest_prep1.accepted.clone(),
            landed_nodes: honest_prep1
                .batches
                .iter()
                .flat_map(|b| b.batch_node_ids.iter().cloned())
                .collect(),
            clear_reads: true,
        },
    )
    .unwrap();
    assert_eq!(ws.repo.frontier_id(), "F1");

    fs::write(
        lens_dir.join("multi.py"),
        "def keep_fn():\n    return 1\n\n\ndef edit_fn(x):\n    return x + 42\n\n\ndef added_fn():\n    return 99\n",
    )
    .unwrap();
    fs::remove_file(lens_dir.join("mod_c.py")).unwrap();

    let op_id_2 = "lensop-multi-2";
    let trust2 = LocalLensLandTrust::load(
        &store,
        Some(&ws.workspace_id()),
        &lens_dir,
        "operator",
        "Delete helper_fn, add added_fn, change edit_fn contract, delete mod_c.py",
        &corr,
        Some(op_id_2),
        None,
        None,
    )
    .unwrap();
    let honest_prep2 = prepare_lens_land(
        &mut ws,
        &DaemonLandPrepareRequest {
            work_dir: lens_dir.clone(),
            actor_id: "operator".to_owned(),
            intent: "Delete helper_fn, add added_fn, change edit_fn contract, delete mod_c.py"
                .to_owned(),
            correlation: corr,
            operation_id: Some(op_id_2.to_owned()),
            target_track: None,
            fresh: false,
            cert: None,
        },
    )
    .unwrap();
    let honest_cs2 = honest_prep2.unsigned_change_set.clone().unwrap();
    let (signed2, binding2) = verify_and_sign_prepared_lens_change_set(
        &honest_cs2,
        &honest_prep2,
        &trust2,
        &lens_dir,
        &operator,
    )
    .expect("legitimate delete + add + contract change + file delete must verify and sign");
    let mut pub_opts2 = ket_workspace::workspace::ChangeSetPublicationOptions::new(&empty_cosigners);
    pub_opts2.verify.expected_candidate_binding = Some(&binding2);
    let outcome2 = ws
        .land_signed_change_set_for_publication(&signed2, &pub_opts2)
        .unwrap();
    assert!(matches!(
        outcome2,
        ket_workspace::workspace::ChangeSetPublicationOutcome::Landed { .. }
    ));
    assert_eq!(ws.repo.frontier_id(), "F2");
    assert_eq!(ws.audit_entry_count(), 2);

    let _ = fsck(&store, false, None).unwrap();
}
