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
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::workspace::private_lens::PrivateDraft;
use ket_daemon::{
    dry_check_human_lens_with_options, land_human_lens_with_transport, open_human_lens,
    sync_human_lens, CandidateScopeMode, DaemonLandPrepareRequest, DaemonLandReconcileRequest,
    KetWorkspaceServer, LensCheckOptions, LensLandOptions, LensLandStatus, ManualClock,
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
                .map_err(ket_daemon::WorkspaceError::into_message)?;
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

    // 1. Default writes stay strictly gated on ket-patch-v1:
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

    // 2. CLI rejects --dry-run on `ket land` (no dry-run alias exists).
    let ket_bin = env!("CARGO_BIN_EXE_ket");
    let dry_run_out = Command::new(ket_bin)
        .args(["land", "--dry-run", "-m", "nope"])
        .output()
        .unwrap();
    assert!(
        !dry_run_out.status.success(),
        "ket land must never accept a --dry-run alias"
    );

    // 3. Default MCP land uses legacy ket-patch-v1: (no changeSetId, V1 audit entry).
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

    // 4. Submitting a SignedChangeSet to a non-activated repo fails closed with WRITE_GATED.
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

    // 5. After explicit signed FormatActivationRecord, legacy v1 clientSignature fails closed
    // with PROTOCOL_DOWNGRADE_FORBIDDEN.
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

    // Mixed v1 + v2 repo passes fsck.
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

    // 1. Tracked read pins frontier and read deps.
    let read_res = forward_to_workspace(
        &signer,
        &mut ws,
        rpc_tool_call(1, "ket_read", &json!({ "symbol": "mod_a::alpha" })),
    );
    assert_eq!(read_res["ok"], true, "{read_res}");
    assert_eq!(read_res["frontier"], "F0");

    // 2. Dry-run ket_check previews candidate without mutating frontier or audit log.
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

    // 3. Single-symbol MCP ket_land (foreground standalone) -> one signed change set.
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

    // 4. Atomic multi-symbol `changes` batch via per-user service MCP -> preserves single atomic member.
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

    // 1. Intermediate saves stay strictly private (zero audit entries, live frontier untouched).
    fs::write(lens_dir.join("mod_a.py"), "def alpha():\n    return 11\n").unwrap();
    fs::write(lens_dir.join("mod_b.py"), "def beta():\n    return 22\n").unwrap();
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(ws.repo.frontier_id(), "F0");

    // 2. ket check previews exact reconciled candidate without publishing.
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

    // 3. Standalone lens land emits ONE signed change set with 2 independent member patch IDs.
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

    // 4. Verify ZERO false causal dependencies between independent siblings!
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

    // 5. Per-user service lens land emits ONE signed change set with 2 independent member patch IDs
    // signed strictly client-side!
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

    // 1. Both agents read at F0.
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

    // 2. Compatible concurrent edits from F0 both land as distinct single-author change sets.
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

    // 3. Incompatible concurrent edits to mod_c::gamma from F2 -> Superposition, then ket_resolve.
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

    // Resolve the superposition via an independent resolver (signed as one authenticated change set).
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

    // 4. Cross-mode handoff: MCP -> Human Lens -> MCP.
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

    // 1. ket check detects the denied member (mod_b) and rejects cleanly.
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

    // 2. Standalone lens land rejects ENTIRE change set atomically (not even mod_a commits!).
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

    // 1. Failing witness blocks MCP publication, keeps frontier F0, writes private recovery only.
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

    // 2. Cancellation blocks lens landing immediately with zero state mutation and preserved files.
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

    // Clear cancel flag for explicit checkpoint sealing test.
    ws = ws.with_verification_cancel_flag(ket_lang::CancelFlag::new());

    // 3. Private lens intermediate checkpoints stay private; explicit declassification seals a
    // signed ket-change-set-v1 change set with independent member patches.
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
    // Intermediate private checkpoint never touches public history.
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

    // Explicit declassification seals ONE signed change set with 2 independent member patches.
    let released_ids = ws
        .declassify_private_lens(tenant, &private_lens, &fixture.operator, &op_kem, None, false)
        .unwrap();
    assert_eq!(released_ids.len(), 2);
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.audit_entry_count(), 1);
    let entries = ws.audit_entries().unwrap();
    assert!(matches!(entries[0], AuditLogEntry::V2(ref v2) if v2.members.len() == 2));

    // Re-releasing the same private lens fails closed.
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
fn stale_preparation_and_idempotent_lost_response_reconciliation() {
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

    // 1. Stale preparation retry: Alice prepares unsignedChangeSet (p_1_alice), then Bob lands
    // p_1_bob (advancing patch_counter), then Alice submits stale candidate -> retryPreparation
    // or clean landing when patch_id doesn't collide; test exact colliding patchId stale prep!
    let prep_alice = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 12\n",
                "intent": "alice stale prep",
                "operationId": "op-alice-stale",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(prep_alice["ok"], true, "{prep_alice}");
    let cand_stale: PreparedChangeSetCandidate =
        serde_json::from_value(prep_alice["unsignedChangeSet"].clone()).unwrap();

    // Alice lands another edit first, taking p_1_alice!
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
                "intent": "alice takes p_1_alice first",
                "operationId": "op-alice-first"
            }),
        ),
    );
    assert_eq!(first_land["ok"], true, "{first_land}");
    let first_cs_id = first_land["changeSetId"].as_str().unwrap().to_owned();
    let first_member_ids = first_land["memberPatchIds"].clone();

    // Submitting stale signed candidate with already-committed p_1_alice returns retryPreparation=true.
    let cs_signer_alice =
        ClientChangeSetSigner::from_key_and_cert(alice_key, alice_cert.clone()).unwrap();
    let intended_stale: Vec<IntendedMemberOperation> = cand_stale
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (signed_stale, binding_stale) = cs_signer_alice
        .review_and_sign_candidate(
            &cand_stale.repository,
            &cand_stale.authorization_context.target_track,
            &intended_stale,
            &cand_stale,
            now_unix(),
        )
        .unwrap();
    let stale_resp = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "cert": alice_cert,
                "symbol": "mod_a::alpha",
                "code": "def alpha():\n    return 12\n",
                "intent": "alice stale prep",
                "operationId": "op-alice-stale",
                "signedChangeSet": signed_stale,
                "expectedChangeSetId": signed_stale.envelope.change_set_id,
                "expectedCandidateBinding": binding_stale,
                "prepareOnly": false
            }),
        )
        .unwrap();
    assert_eq!(stale_resp["ok"], false, "{stale_resp}");
    assert_eq!(stale_resp["retryPreparation"], true);

    // 2. Idempotent lost-response reconciliation on MCP (reconcileOnly: true).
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
    assert_eq!(ws.audit_entry_count(), 1);

    // 3. Conflicting operationId reuse fails closed.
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

    // 4. Signer/certificate rotation: issue cert-bob-2, rotate, and land via AgentSigner!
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

    // 5. Per-user service restart + lost-response receipt reconciliation for change-set lens land.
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

    // Stop server1 and start server2 (new epoch), then reconcile the mutation!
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

    // 1. Queued solveMode preserves single-author isolation: two distinct authors queue
    // separately, fsck passes while queued, and ket_solve publishes two distinct LogEntryV2s.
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

    // 2. End-to-end CLI binary `ket check --json` and `ket land --json` (standalone mode)
    // on an activated v2 repo using an operator key file in KET_HOME.
    let lens_dir = fixture.dir.path().join("cli-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id()).unwrap();
    drop(ws);

    // Point lens manifest at store & write operator key into isolated HOME/.ket/keys.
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
