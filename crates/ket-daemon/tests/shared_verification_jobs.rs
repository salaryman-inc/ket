//! End-to-end deterministic integration tests for Issue #413:
//!
//! - Concurrent duplicate verification requests (`ket_check`, `dry_check`, `ket_check` + `ket_land`,
//!   and `mcp.rpc`) coalesce into a single execution when exact evidence inputs and trust scopes match.
//! - Near-match requests (different edit, `--fresh`, different target track, different on-demand
//!   mode, different `TestPolicy`) do not coalesce.
//! - Independent subscriber cancellation over real HTTP disconnect and explicit signals wakes only
//!   the cancelled subscriber while preserving other subscribers; cancelling all subscribers cancels
//!   the underlying job and releases its worker slot and lease.
//! - Verification worker caps, interactive priority over background jobs, anti-starvation aging,
//!   and bounded queue overflow (`ResourceLimit`) work without stalling interactive reads.
//! - Frontier or verification policy invalidation during execution invalidates stale in-flight
//!   jobs, prevents premature frontier advance, and forces exact re-verification.
//! - Worker panics and verification failures release worker slots and leases, never advance the
//!   frontier, and keep the service healthy for subsequent jobs.
//! - Simultaneous requests from actors with disjoint permissions never coalesce, isolate sensitive
//!   outputs/secrets, and deny restricted clients without leaking job status via diagnostics.
//! - Revocation, certificate invalidation, key rotation, and policy narrowing during a shared job
//!   or before a `.ket/cache/` hit fail closed at delivery with zero output leakage.
//! - Untrusted evidence (tampered `.ket/cache/` entries, untrusted project runners) fails closed.
//! - Graceful stop/restart and abrupt crash/restart release verification leases cleanly, recover
//!   stale leases on startup, preserve frontier integrity, and handle interrupted jobs safely.
//! - Production v2 write gate remains fail-closed by default, and activated v2 change-set landings
//!   execute detached verification through the shared coordinator.

use ket_core::{
    CausalPatch, PatchCorrelation, SemanticGraph, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::change_set::{
    sign_change_set, sign_format_activation, ChangeSetBuildParams, ChangeSetWriteGate,
    FormatActivationPayload, PreparedChangeSetCandidate, MIN_WRITE_PROTOCOL_VERSION_V2,
    PROTOCOL_VERSION,
};
use ket_crypto::persistence::WorkspaceLock;
use ket_crypto::{sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::{LifecycleClock, ManualClock};
use ket_daemon::service_ipc::{
    AuthenticatedDispatchEnvelope, BoundedWaitPolicy, BoundServiceRequest, CallerBinding,
    CanonicalStoreIdentity, NegotiationOffer, ServiceIpcClient, ServiceModePolicy,
    StoreRequestBinding,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, AggregateBudgetConfig,
    CallerSigner, DryCheckRequest, LandChangeSetSubmitRequest, SharedVerificationConfig,
    SharedVerificationCoordinator, SharedVerificationError, SubscriberCancelSignal,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    VerificationPriority, OP_MCP_TOOL_CALL, SERVICE_VERIFICATION_LEASES_FILE,
};
use ket_daemon::workspace::{
    DaemonLandPrepareRequest, SharedVerificationKey, SharedVerificationKeyInput,
    VerificationSubscriberContext,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile, WorkspaceErrorCode,
};
use ket_lang::{CancelFlag, WorkerIsolationScope};
use ket_workspace_host::{CanonicalStoreId, LeaseKind, LocalOpenOptions};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_760_000_000, |d| d.as_secs())
}

fn ok_verification() -> VerificationResult {
    VerificationResult {
        ok: true,
        type_errors: Vec::new(),
        witness_results: Vec::new(),
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

fn setup_py_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
) -> (ActorKeyPair, CanonicalStoreIdentity) {
    fs::create_dir_all(root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def price(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 99\n",
    )
    .unwrap();
    let (_, _, key) = init_ket_workspace_in(root, actor, Some(key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
    let store_id = resolve_local_store_identity(root).unwrap();
    drop(ws);
    (key, store_id)
}

#[allow(clippy::too_many_arguments)]
fn enroll_scoped_agent(
    root: &Path,
    key_home: &Path,
    issuer: &ActorKeyPair,
    agent_id: &str,
    allowed_read_modules: Vec<String>,
    allowed_modules: Vec<String>,
    allowed_nodes: Vec<String>,
    now_unix: u64,
) -> (ActorKeyPair, ShortLivedCert) {
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    let repo_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo")
        .to_owned();
    let agent_key = ActorKeyPair::generate(agent_id).unwrap();
    let cert = sign_cert(
        issuer,
        ShortLivedCert {
            cert_id: format!("cert-{agent_id}"),
            actor_id: agent_id.to_owned(),
            issuer_id: issuer.actor_id.clone(),
            not_before: now_unix.saturating_sub(60),
            not_after: now_unix.saturating_add(3600),
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: allowed_nodes.clone(),
            scope: Some(CertScope {
                allowed_repos: vec![repo_name],
                allowed_modules,
                allowed_read_modules: allowed_read_modules.clone(),
                allowed_tracks: vec!["*".to_owned()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let mut policy = CapabilityPolicy::operator_full();
    policy.allowed_read_modules = allowed_read_modules;
    policy.allowed_nodes = allowed_nodes;
    ws.add_trusted_ca(&issuer.public_only());
    ws.register_public_key_agent(agent_id, &agent_key.public_key_b64, policy);
    ws.persist_all().unwrap();
    drop(ws);
    (agent_key, cert)
}

fn start_service(
    state_dir: &Path,
    key_home: &Path,
    clock: Arc<ManualClock>,
    aggregate_budget: AggregateBudgetConfig,
    verification_config: SharedVerificationConfig,
) -> UserServiceServer {
    let mut cfg = UserServiceConfig::new(state_dir);
    cfg.clock = clock;
    cfg.auto_stop_legacy_daemons = false;
    cfg.aggregate_budget = aggregate_budget;
    cfg.verification_config = Some(verification_config);
    cfg.open_options = LocalOpenOptions {
        profile: McpProfile::Full,
        key_home_override: Some(key_home.to_path_buf()),
        ..LocalOpenOptions::default()
    };
    UserServiceServer::start(cfg).unwrap()
}

fn connect_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &ManualClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    }
}

fn with_resident_workspace<F, T>(
    server: &UserServiceServer,
    store_id: &CanonicalStoreIdentity,
    key_home: &Path,
    op: F,
) -> T
where
    F: FnOnce(&mut KetWorkspaceServer) -> T,
{
    let canonical = CanonicalStoreId::local(store_id.canonical_store_root.clone());
    let leased = server
        .host()
        .acquire_lease(
            &canonical,
            &LocalOpenOptions {
                profile: McpProfile::Full,
                key_home_override: Some(key_home.to_path_buf()),
                ..LocalOpenOptions::default()
            },
            LeaseKind::WriteOperation,
            "test-workspace-hook",
        )
        .unwrap();
    let out = leased
        .runtime()
        .with_workspace(|ws| Ok(op(ws)))
        .unwrap();
    leased.release();
    out
}

fn find_price_node_id(
    server: &UserServiceServer,
    store_id: &CanonicalStoreIdentity,
    key_home: &Path,
) -> String {
    with_resident_workspace(server, store_id, key_home, |ws| {
        ws.repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "price")
            .expect("price node")
            .id
            .clone()
    })
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    cond()
}

fn sign_candidate(
    key: &ActorKeyPair,
    cand: &PreparedChangeSetCandidate,
) -> (
    ket_crypto::change_set::SignedChangeSet,
    ket_crypto::change_set::CandidateContentBinding,
) {
    let params = ChangeSetBuildParams {
        repository: cand.repository.clone(),
        author: key.actor_id.clone(),
        principal: cand.members.first().and_then(|m| m.principal.clone()),
        base_frontier: cand.base_frontier.clone(),
        parents: cand.parents.clone(),
        intent: cand.intent.clone(),
        goal_id: cand.goal_id.clone(),
        metadata: cand.metadata.clone(),
        authorization_context: cand.authorization_context.clone(),
        application_constraints: cand.application_constraints.clone(),
    };
    let signed = sign_change_set(key, &params, cand.members.clone()).unwrap();
    (signed, cand.candidate_binding.clone())
}

#[test]
fn concurrent_duplicate_requests_coalesce_and_near_matches_do_not() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let lens_a = tmp.path().join("lens-a");
    let lens_b = tmp.path().join("lens-b");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(1, 1),
        SharedVerificationConfig::default().with_worker_caps(1, 1),
    );

    let alice_signer = CallerSigner::human(alice_key.clone()).unwrap();
    let c1 = connect_client(&state_dir, "cli-dup-1", "alice", &clock);
    let c2 = connect_client(&state_dir, "cli-dup-2", "alice", &clock);
    let _ = c1.workspace_context(&store_id, &alice_signer, &*clock).unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel::<usize>();
    let release_gate = Arc::new(Mutex::new(None::<mpsc::Receiver<()>>));

    let calls_c = Arc::clone(&verify_calls);
    let gate_c = Arc::clone(&release_gate);
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        let mut manifest_a =
            open_human_lens(&ws.registry, &ws.repo.graph, &lens_a, &ws.repo.frontier_id()).unwrap();
        manifest_a.store_root = Some(ws.store_root.clone());
        manifest_a.source_dir = Some(ws.source_dir.clone());
        manifest_a.save(&lens_a).unwrap();

        let mut manifest_b =
            open_human_lens(&ws.registry, &ws.repo.graph, &lens_b, &ws.repo.frontier_id()).unwrap();
        manifest_b.store_root = Some(ws.store_root.clone());
        manifest_b.source_dir = Some(ws.source_dir.clone());
        manifest_b.save(&lens_b).unwrap();

        ws.set_custom_verifier_fingerprint("coalesce-test-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = entered_tx.send(n);
                if let Some(rx) = gate_c.lock().unwrap().as_ref() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                ok_verification()
            },
        )));
    });

    let (rel_tx, rel_rx) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(rel_rx);

    let args_edit_10 = json!({
        "actorId": "alice",
        "nodeId": price_id,
        "code": "def price(x):\n    return x + 10\n",
        "intent": "price +10",
    });

    let s1 = store_id.clone();
    let sig1 = alice_signer.clone();
    let clk1 = Arc::clone(&clock);
    let a1 = args_edit_10.clone();
    let t1 = thread::spawn(move || c1.call_tool(&s1, &sig1, None, "ket_check", a1, &*clk1));

    assert_eq!(entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 1);

    let s2 = store_id.clone();
    let sig2 = alice_signer.clone();
    let clk2 = Arc::clone(&clock);
    let a2 = args_edit_10;
    let t2 = thread::spawn(move || c2.call_tool(&s2, &sig2, None, "ket_check", a2, &*clk2));

    assert!(
        wait_until(Duration::from_secs(5), || {
            server.verification_coordinator().telemetry_report().coalesced_hits_total >= 1
        }),
        "duplicate ket_check should coalesce onto active job even with max_workers=1"
    );
    assert_eq!(verify_calls.load(Ordering::SeqCst), 1);

    rel_tx.send(()).unwrap();
    let r1 = t1.join().unwrap().unwrap();
    let r2 = t2.join().unwrap().unwrap();
    assert_eq!(r1["ok"], true, "first check failed: {r1}");
    assert_eq!(r2["ok"], true, "coalesced check failed: {r2}");
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        1,
        "identical concurrent ket_check requests must run verifier exactly once"
    );

    let prep = {
        let c = connect_client(&state_dir, "cli-prep", "alice", &clock);
        c.call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 20\n",
                "intent": "price +20",
                "prepareOnly": true,
            }),
            &*clock,
        )
        .unwrap()
    };
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
    let mut unsigned: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let patch_sig = sign_patch(&mut unsigned, &alice_key).unwrap();

    let (gate_2_send, gate_2_recv) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(gate_2_recv);
    let calls_before_check_land = verify_calls.load(Ordering::SeqCst);
    let hits_before_check_land = server
        .verification_coordinator()
        .telemetry_report()
        .coalesced_hits_total;

    let c_chk = connect_client(&state_dir, "cli-check-20", "alice", &clock);
    let c_lnd = connect_client(&state_dir, "cli-land-20", "alice", &clock);
    let s_chk = store_id.clone();
    let sig_chk = alice_signer.clone();
    let clk_chk = Arc::clone(&clock);
    let pid_chk = price_id.clone();
    let h_chk = thread::spawn(move || {
        c_chk.call_tool(
            &s_chk,
            &sig_chk,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid_chk,
                "code": "def price(x):\n    return x + 20\n",
                "intent": "price +20",
            }),
            &*clk_chk,
        )
    });

    assert_eq!(
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        calls_before_check_land + 1
    );

    let s_lnd = store_id.clone();
    let sig_lnd = alice_signer.clone();
    let clk_lnd = Arc::clone(&clock);
    let pid_lnd = price_id.clone();
    let h_lnd = thread::spawn(move || {
        c_lnd.call_tool(
            &s_lnd,
            &sig_lnd,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": pid_lnd,
                "code": "def price(x):\n    return x + 20\n",
                "intent": "price +20",
                "clientSignature": patch_sig,
            }),
            &*clk_lnd,
        )
    });

    assert!(
        wait_until(Duration::from_secs(5), || {
            server.verification_coordinator().telemetry_report().coalesced_hits_total
                > hits_before_check_land
        }),
        "concurrent ket_land for identical candidate must coalesce onto running ket_check"
    );
    gate_2_send.send(()).unwrap();
    let chk_out = h_chk.join().unwrap().unwrap();
    let lnd_out = h_lnd.join().unwrap().unwrap();
    assert_eq!(chk_out["ok"], true, "check +20 failed: {chk_out}");
    assert_eq!(lnd_out["ok"], true, "land +20 failed: {lnd_out}");
    assert_eq!(lnd_out["frontier"], "F1");
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        calls_before_check_land + 1,
        "ket_check + ket_land on identical candidate must execute verifier once"
    );

    *release_gate.lock().unwrap() = None;
    let c_nm1 = connect_client(&state_dir, "cli-nm-1", "alice", &clock);
    let c_nm2 = connect_client(&state_dir, "cli-nm-2", "alice", &clock);
    let calls_before_nm = verify_calls.load(Ordering::SeqCst);
    let hits_before_nm = server
        .verification_coordinator()
        .telemetry_report()
        .coalesced_hits_total;

    let (gate_3_send, gate_3_recv) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(gate_3_recv);

    let s_nm1 = store_id.clone();
    let sig_nm1 = alice_signer.clone();
    let clk_nm1 = Arc::clone(&clock);
    let pid_nm1 = price_id.clone();
    let t_nm1 = thread::spawn(move || {
        c_nm1.call_tool(
            &s_nm1,
            &sig_nm1,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid_nm1,
                "code": "def price(x):\n    return x + 31\n",
            }),
            &*clk_nm1,
        )
    });
    assert_eq!(
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        calls_before_nm + 1
    );

    let s_nm2 = store_id.clone();
    let sig_nm2 = alice_signer.clone();
    let clk_nm2 = Arc::clone(&clock);
    let pid_nm2 = price_id.clone();
    let t_nm2 = thread::spawn(move || {
        c_nm2.call_tool(
            &s_nm2,
            &sig_nm2,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid_nm2,
                "code": "def price(x):\n    return x + 32\n",
            }),
            &*clk_nm2,
        )
    });

    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs >= 1
    }));
    assert_eq!(
        server.verification_coordinator().telemetry_report().coalesced_hits_total,
        hits_before_nm,
        "near-match edit (+32 vs +31) must NOT coalesce"
    );
    gate_3_send.send(()).unwrap();
    *release_gate.lock().unwrap() = None;
    let nm1_out = t_nm1.join().unwrap().unwrap();
    let nm2_out = t_nm2.join().unwrap().unwrap();
    assert_eq!(nm1_out["ok"], true);
    assert_eq!(nm2_out["ok"], true);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        calls_before_nm + 2,
        "near-match edits must execute verifier separately"
    );

    let calls_before_fresh = verify_calls.load(Ordering::SeqCst);
    let fresh_c = connect_client(&state_dir, "cli-fresh", "alice", &clock);
    let fresh_out = fresh_c
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 31\n",
                "fresh": true,
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(fresh_out["ok"], true);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        calls_before_fresh + 1,
        "fresh: true must bypass reuse and execute verifier"
    );

    fs::write(
        lens_a.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 144\n",
    )
    .unwrap();
    fs::write(
        lens_b.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 144\n",
    )
    .unwrap();
    while entered_rx.try_recv().is_ok() {}
    let (gate_4_send, gate_4_recv) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(gate_4_recv);
    let calls_before_dry = verify_calls.load(Ordering::SeqCst);
    let hits_before_dry = server
        .verification_coordinator()
        .telemetry_report()
        .coalesced_hits_total;
    let c_dry1 = connect_client(&state_dir, "cli-dry-1", "alice", &clock);
    let c_dry2 = connect_client(&state_dir, "cli-dry-2", "alice", &clock);
    let dry_store_1 = store_id.clone();
    let dry_signer_1 = alice_signer.clone();
    let dry_clock_1 = Arc::clone(&clock);
    let dry_lens_1 = lens_a;
    let h_dry1 = thread::spawn(move || {
        c_dry1.dry_check(
            &dry_store_1,
            &dry_signer_1,
            &DryCheckRequest {
                lens_dir: dry_lens_1,
                against_frontier: true,
                fresh: false,
                actor_id: Some("alice".to_owned()),
                cert: None,
                goal_id: None,
                session_id: None,
                metadata: BTreeMap::new(),
                target_track: None,
                priority: None,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            &*dry_clock_1,
        )
    });
    assert_eq!(
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        calls_before_dry + 1
    );
    let dry_store_2 = store_id;
    let dry_signer_2 = alice_signer;
    let dry_clock_2 = Arc::clone(&clock);
    let dry_lens_2 = lens_b;
    let h_dry2 = thread::spawn(move || {
        c_dry2.dry_check(
            &dry_store_2,
            &dry_signer_2,
            &DryCheckRequest {
                lens_dir: dry_lens_2,
                against_frontier: true,
                fresh: false,
                actor_id: Some("alice".to_owned()),
                cert: None,
                goal_id: None,
                session_id: None,
                metadata: BTreeMap::new(),
                target_track: None,
                priority: None,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            &*dry_clock_2,
        )
    });
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().coalesced_hits_total > hits_before_dry
    }));
    gate_4_send.send(()).unwrap();
    *release_gate.lock().unwrap() = None;
    let d1 = h_dry1.join().unwrap().unwrap();
    let d2 = h_dry2.join().unwrap().unwrap();
    assert!(d1.ok && d2.ok);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        calls_before_dry + 1,
        "identical concurrent dry_check requests across two lenses must coalesce"
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn independent_subscriber_cancellation_preserves_other_subscribers_and_cancels_when_all_leave() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(2, 2),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let c_keep = connect_client(&state_dir, "cli-keep", "alice", &clock);
    let _ = c_keep.workspace_context(&store_id, &alice_signer, &*clock).unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&verify_calls);
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("cancel-http-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                calls_c.fetch_add(1, Ordering::SeqCst);
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
                ok_verification()
            },
        )));
    });

    let short_ipc = ServiceIpcClient::connect(
        server.descriptor(),
        "cli-cancel-short",
        "alice",
        NegotiationOffer::default_v1(),
        &*clock,
        Some(Duration::from_millis(800)),
    )
    .unwrap();

    let s_keep = store_id.clone();
    let sig_keep = alice_signer.clone();
    let clk_keep = Arc::clone(&clock);
    let pid_keep = price_id.clone();
    let h_keep = thread::spawn(move || {
        c_keep.call_tool(
            &s_keep,
            &sig_keep,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid_keep,
                "code": "def price(x):\n    return x + 77\n",
            }),
            &*clk_keep,
        )
    });

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let payload = json!({
        "name": "ket_check",
        "arguments": {
            "actorId": "alice",
            "nodeId": price_id,
            "code": "def price(x):\n    return x + 77\n",
        }
    });
    let req_short = BoundServiceRequest {
        protocol_version: 1,
        service_epoch: server.descriptor().service_epoch,
        request_id: "req-cancel-short-1".to_owned(),
        operation: OP_MCP_TOOL_CALL.to_owned(),
        store: StoreRequestBinding {
            workspace_id: store_id.workspace_id.clone(),
            store_root: Some(store_id.canonical_store_root.clone()),
            store_fingerprint: Some(store_id.store_fingerprint.clone()),
        },
        caller: CallerBinding {
            client_id: "cli-cancel-short".to_owned(),
            caller_id: "alice".to_owned(),
        },
        expected_frontier: None,
        payload,
    };
    let cred_short = alice_signer
        .sign_dispatch(&store_id, &req_short, &*clock)
        .unwrap();
    let env_short = AuthenticatedDispatchEnvelope {
        request: req_short,
        credential: cred_short,
    };
    let clk_short = Arc::clone(&clock);
    let h_short = thread::spawn(move || short_ipc.dispatch(&env_short, &*clk_short));

    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().active_subscribers >= 2
    }));

    let short_res = h_short.join().unwrap();
    assert!(
        short_res.is_err(),
        "short-timeout client should disconnect with transport error"
    );

    assert!(
        wait_until(Duration::from_secs(5), || {
            server
                .verification_coordinator()
                .telemetry_report()
                .cancelled_subscribers_total
                >= 1
        }),
        "disconnected HTTP subscriber must be cancelled immediately"
    );
    assert_eq!(
        server.verification_coordinator().telemetry_report().cancelled_jobs_total,
        0,
        "cancelling one subscriber must NOT cancel the shared job while subscriber 2 remains"
    );

    release_tx.send(()).unwrap();
    let keep_out = h_keep.join().unwrap().unwrap();
    assert_eq!(keep_out["ok"], true, "surviving subscriber must still succeed");
    assert_eq!(verify_calls.load(Ordering::SeqCst), 1);

    let coord = SharedVerificationCoordinator::start(
        SharedVerificationConfig::default().with_worker_caps(1, 1),
        "svc-cancel-all",
        1,
    );
    let cancel_a = SubscriberCancelSignal::new();
    let cancel_b = SubscriberCancelSignal::new();
    let job_saw_cancel = Arc::new(AtomicBool::new(false));
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let key = SharedVerificationKey::compute(&SharedVerificationKeyInput {
        store_key: "store-cancel",
        workspace_id: "ws-cancel",
        trust_scope_digest: "scope-alice",
        mode_tag: "candidate_for_track",
        scope: "repo",
        base_merkle_root: "m0",
        candidate_merkle_root: "m1",
        red_base_merkle_roots: &[],
        patches: &[],
        witnesses: &[],
        target_track: Some("main"),
        selected_suite_ids: None,
        run_suites: false,
        run_static_witnesses: true,
        tests_only: false,
        custom_verifier_fp: Some("unit-v1"),
        tests_policy_fingerprint: "tp0",
        deps_policy_fingerprint: "dp0",
        sandbox_policy_fingerprint: "sp0",
        config_and_asset_digest: "cfg0",
        environment_fingerprint: "env0",
        adapter_fingerprints: &BTreeMap::new(),
    });
    let make_ctx = |sig: SubscriberCancelSignal| VerificationSubscriberContext {
        coordinator: Arc::clone(&coord),
        store_key: "store-cancel".to_owned(),
        workspace_id: "ws-cancel".to_owned(),
        actor_id: "alice".to_owned(),
        worker_scope: WorkerIsolationScope::new(
            "store-cancel",
            "ws-cancel",
            "alice",
            "human",
            "pf",
            "cd",
        ),
        priority: VerificationPriority::Interactive,
        cancel: sig,
        delivery_authorizer: Arc::new(|| Ok(())),
        resource_acquirer: None,
        terminal_error: Arc::new(Mutex::new(None)),
    };
    let ctx_a = make_ctx(cancel_a.clone());
    let ctx_b = make_ctx(cancel_b.clone());
    let coord_a = Arc::clone(&coord);
    let key_a = key.clone();
    let saw_c = Arc::clone(&job_saw_cancel);
    let ta = thread::spawn(move || {
        coord_a.execute_or_join(&ctx_a, Some(key_a), move |job_cancel: CancelFlag| {
            let _ = started_tx.send(());
            while !job_cancel.is_cancelled() {
                thread::sleep(Duration::from_millis(5));
            }
            saw_c.store(true, Ordering::SeqCst);
            ok_verification()
        })
    });
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let coord_b = Arc::clone(&coord);
    let tb = thread::spawn(move || {
        coord_b.execute_or_join(&ctx_b, Some(key), |_| ok_verification())
    });
    assert!(wait_until(Duration::from_secs(5), || {
        coord.telemetry_report().active_subscribers == 2
    }));

    cancel_a.cancel();
    assert!(matches!(
        ta.join().unwrap(),
        Err(SharedVerificationError::Cancelled(_))
    ));
    assert!(
        !job_saw_cancel.load(Ordering::SeqCst),
        "underlying job must stay running while subscriber B is active"
    );

    cancel_b.cancel();
    assert!(matches!(
        tb.join().unwrap(),
        Err(SharedVerificationError::Cancelled(_))
    ));
    assert!(
        wait_until(Duration::from_secs(5), || {
            job_saw_cancel.load(Ordering::SeqCst) && coord.telemetry_report().active_workers == 0
        }),
        "cancelling final subscriber must cancel underlying worker and reclaim slot"
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn worker_cap_interactive_priority_fairness_and_queue_bounds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let mut ver_cfg = SharedVerificationConfig::default()
        .with_worker_caps(1, 1)
        .with_queue_bounds(2, 2, 2, 30_000);
    ver_cfg.starvation_aging_rounds = 2;
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(8, 8),
        ver_cfg,
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let c_status = connect_client(&state_dir, "cli-status", "alice", &clock);
    let _ = c_status
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let execution_order = Arc::new(Mutex::new(Vec::<String>::new()));
    let (j0_entered_tx, j0_entered_rx) = mpsc::channel::<()>();
    let (j0_release_tx, j0_release_rx) = mpsc::channel::<()>();
    let j0_release_rx = Arc::new(Mutex::new(j0_release_rx));
    let order_c = Arc::clone(&execution_order);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("priority-fairness-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |graph: &SemanticGraph, _witnesses: &[Witness]| {
                let body = graph
                    .nodes
                    .values()
                    .find(|n| n.name == "price")
                    .map_or_default(|n| n.body.clone());
                let tag = if body.contains("100") {
                    "bg-0"
                } else if body.contains("101") {
                    "bg-1"
                } else if body.contains("102") {
                    "interactive-2"
                } else {
                    "other"
                };
                order_c.lock().unwrap().push(tag.to_owned());
                if tag == "bg-0" {
                    let _ = j0_entered_tx.send(());
                    let _ = j0_release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                }
                ok_verification()
            },
        )));
    });

    let spawn_check = |cid: &str, delta: i64, priority: &str| {
        let c = connect_client(&state_dir, cid, "alice", &clock);
        let s = store_id.clone();
        let sg = alice_signer.clone();
        let cl = Arc::clone(&clock);
        let pid = price_id.clone();
        let prio = priority.to_owned();
        thread::spawn(move || {
            c.call_tool(
                &s,
                &sg,
                None,
                "ket_check",
                json!({
                    "actorId": "alice",
                    "nodeId": pid,
                    "code": format!("def price(x):\n    return x + {delta}\n"),
                    "priority": prio,
                }),
                &*cl,
            )
        })
    };

    let h0 = spawn_check("cli-bg-0", 100, "background");
    j0_entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let t_status = Instant::now();
    let st = c_status
        .workspace_status(&store_id, &alice_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(st["frontier"], "F0");
    assert!(
        t_status.elapsed() < Duration::from_secs(2),
        "interactive workspace_status must not block on saturated verification workers"
    );

    let h1 = spawn_check("cli-bg-1", 101, "background");
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs == 1
    }));

    let h2 = spawn_check("cli-int-2", 102, "interactive");
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs == 2
    }));

    let overflow_client = connect_client(&state_dir, "cli-overflow", "alice", &clock);
    let overflow_err = overflow_client
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 103\n",
                "priority": "background",
            }),
            &*clock,
        )
        .expect_err("queue beyond max_queued_jobs must fail closed with ResourceLimit");
    assert_eq!(overflow_err.code, WorkspaceErrorCode::ResourceLimit);

    j0_release_tx.send(()).unwrap();
    assert_eq!(h0.join().unwrap().unwrap()["ok"], true);
    assert_eq!(h1.join().unwrap().unwrap()["ok"], true);
    assert_eq!(h2.join().unwrap().unwrap()["ok"], true);

    let order = execution_order.lock().unwrap().clone();
    assert_eq!(
        order,
        vec!["bg-0", "interactive-2", "bg-1"],
        "interactive verification request must be scheduled ahead of queued background job"
    );
    assert!(
        server
            .verification_coordinator()
            .telemetry_report()
            .interactive_prioritized_total
            >= 1
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn invalidation_during_execution_and_no_premature_frontier_advance() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let alice_signer = CallerSigner::human(alice_key.clone()).unwrap();
    let c1 = connect_client(&state_dir, "cli-inv-1", "alice", &clock);
    let c2 = connect_client(&state_dir, "cli-inv-2", "alice", &clock);
    let _ = c1.workspace_context(&store_id, &alice_signer, &*clock).unwrap();

    let (price_id, secret_id) = with_resident_workspace(&server, &store_id, &key_home, |ws| {
        let p = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "price")
            .unwrap()
            .id
            .clone();
        let s = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "secret_fn")
            .unwrap()
            .id
            .clone();
        (p, s)
    });

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let fail_after_mutation = Arc::new(AtomicBool::new(false));
    let fail_c = Arc::clone(&fail_after_mutation);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("inv-test-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |graph: &SemanticGraph, _witnesses: &[Witness]| {
                let price_body = graph
                    .nodes
                    .values()
                    .find(|n| n.name == "price")
                    .map_or_default(|n| n.body.clone());
                if price_body.contains("500") && !fail_c.load(Ordering::SeqCst) {
                    let _ = entered_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                    return ok_verification();
                }
                if price_body.contains("500") && fail_c.load(Ordering::SeqCst) {
                    return VerificationResult {
                        ok: false,
                        type_errors: vec!["invalidated candidate failed on F1".to_owned()],
                        witness_results: Vec::new(),
                        timings: VerificationTimings::default(),
                        sandbox: None,
                    };
                }
                ok_verification()
            },
        )));
    });

    let prep_500 = c1
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 500\n",
                "intent": "land +500",
                "prepareOnly": true,
            }),
            &*clock,
        )
        .unwrap();
    let mut patch_500: CausalPatch =
        serde_json::from_value(prep_500["unsignedPatch"].clone()).unwrap();
    let sig_500 = sign_patch(&mut patch_500, &alice_key).unwrap();

    let s1 = store_id.clone();
    let sg1 = alice_signer.clone();
    let cl1 = Arc::clone(&clock);
    let pid1 = price_id;
    let h_land_500 = thread::spawn(move || {
        c1.call_tool(
            &s1,
            &sg1,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": pid1,
                "code": "def price(x):\n    return x + 500\n",
                "intent": "land +500",
                "clientSignature": sig_500,
            }),
            &*cl1,
        )
    });

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let mid_status = c2
        .workspace_status(&store_id, &alice_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(
        mid_status["frontier"], "F0",
        "frontier must NEVER advance prematurely while candidate verification is in flight"
    );

    fail_after_mutation.store(true, Ordering::SeqCst);
    let prep_other = c2
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": secret_id,
                "code": "def secret_fn(x):\n    return x + 101\n",
                "intent": "advance frontier",
                "prepareOnly": true,
            }),
            &*clock,
        )
        .unwrap();
    let mut patch_other: CausalPatch =
        serde_json::from_value(prep_other["unsignedPatch"].clone()).unwrap();
    let sig_other = sign_patch(&mut patch_other, &alice_key).unwrap();
    let other_landed = c2
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "nodeId": secret_id,
                "code": "def secret_fn(x):\n    return x + 101\n",
                "intent": "advance frontier",
                "clientSignature": sig_other,
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(other_landed["ok"], true);
    assert_eq!(other_landed["frontier"], "F1");

    let _ = release_tx.send(());
    let land_500_res = h_land_500.join().unwrap();
    match land_500_res {
        Ok(val) => {
            assert_eq!(
                val["ok"], false,
                "invalidated landing must NOT succeed using stale F0 verification: {val}"
            );
        }
        Err(err) => {
            assert!(
                matches!(
                    err.code,
                    WorkspaceErrorCode::StaleState
                        | WorkspaceErrorCode::Conflict
                        | WorkspaceErrorCode::VerificationFailed
                ),
                "unexpected error for invalidated land: {err}"
            );
        }
    }

    let final_status = c2
        .workspace_status(&store_id, &alice_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(
        final_status["frontier"], "F1",
        "stale candidate must never advance frontier past F1"
    );
    assert!(
        server
            .verification_coordinator()
            .telemetry_report()
            .invalidated_jobs_total
            >= 1
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn worker_failure_and_panic_release_resources_and_never_advance_frontier() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(1, 1),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let c1 = connect_client(&state_dir, "cli-panic-1", "alice", &clock);
    let c2 = connect_client(&state_dir, "cli-panic-2", "alice", &clock);
    let _ = c1.workspace_context(&store_id, &alice_signer, &*clock).unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("panic-test-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |graph: &SemanticGraph, _witnesses: &[Witness]| {
                let body = graph
                    .nodes
                    .values()
                    .find(|n| n.name == "price")
                    .map_or_default(|n| n.body.clone());
                if body.contains("999") {
                    let _ = entered_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                    panic!("simulated verification worker crash");
                }
                ok_verification()
            },
        )));
    });

    let args_panic = json!({
        "actorId": "alice",
        "nodeId": price_id,
        "code": "def price(x):\n    return x + 999\n",
    });
    let s1 = store_id.clone();
    let sg1 = alice_signer.clone();
    let cl1 = Arc::clone(&clock);
    let a1 = args_panic.clone();
    let t1 = thread::spawn(move || c1.call_tool(&s1, &sg1, None, "ket_check", a1, &*cl1));
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let s2 = store_id.clone();
    let sg2 = alice_signer.clone();
    let cl2 = Arc::clone(&clock);
    let t2 = thread::spawn(move || c2.call_tool(&s2, &sg2, None, "ket_check", args_panic, &*cl2));
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().active_subscribers >= 2
    }));

    release_tx.send(()).unwrap();
    let e1 = t1.join().unwrap().expect_err("panicking worker must fail subscriber 1");
    let e2 = t2.join().unwrap().expect_err("panicking worker must fail subscriber 2");
    assert_eq!(e1.code, WorkspaceErrorCode::VerificationFailed);
    assert_eq!(e2.code, WorkspaceErrorCode::VerificationFailed);

    let telem = server.verification_coordinator().telemetry_report();
    assert_eq!(telem.worker_failures_total, 1);
    assert_eq!(telem.active_workers, 0);
    assert_eq!(telem.active_durable_leases, 0);

    let c3 = connect_client(&state_dir, "cli-after-panic", "alice", &clock);
    let healthy = c3
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 5\n",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(healthy["ok"], true, "service must remain healthy after worker panic");
    let status = c3
        .workspace_status(&store_id, &alice_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(status["frontier"], "F0");

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn disjoint_permissions_isolation_and_denied_client_non_inference() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let now = clock.now_unix_secs();

    let (secret_key, secret_cert) = enroll_scoped_agent(
        &root,
        &key_home,
        &alice_key,
        "agent-secret",
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        now,
    );
    let (public_key, public_cert) = enroll_scoped_agent(
        &root,
        &key_home,
        &alice_key,
        "agent-public",
        vec!["pricing".to_owned()],
        vec!["pricing".to_owned()],
        vec!["*".to_owned()],
        now,
    );

    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let secret_signer = CallerSigner::agent(secret_key, secret_cert).unwrap();
    let public_signer = CallerSigner::agent(public_key, public_cert).unwrap();
    let c_secret = connect_client(&state_dir, "cli-secret", "agent-secret", &clock);
    let c_public = connect_client(&state_dir, "cli-public", "agent-public", &clock);
    let _ = c_secret
        .workspace_context(&store_id, &secret_signer, &*clock)
        .unwrap();

    let (price_id, secret_id) = with_resident_workspace(&server, &store_id, &key_home, |ws| {
        let p = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "price")
            .unwrap()
            .id
            .clone();
        let s = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "secret_fn")
            .unwrap()
            .id
            .clone();
        (p, s)
    });

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let calls_c = Arc::clone(&verify_calls);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("disjoint-iso-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |graph: &SemanticGraph, _witnesses: &[Witness]| {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = entered_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                }
                let has_secret_edit = graph
                    .nodes
                    .values()
                    .any(|nd| nd.name == "secret_fn" && nd.body.contains("777"));
                if has_secret_edit {
                    return VerificationResult {
                        ok: false,
                        type_errors: vec!["RESTRICTED_SECRET_MOD_FAIL".to_owned()],
                        witness_results: Vec::new(),
                        timings: VerificationTimings::default(),
                        sandbox: None,
                    };
                }
                ok_verification()
            },
        )));
    });

    let secret_store = store_id.clone();
    let secret_call_signer = secret_signer;
    let secret_clock = Arc::clone(&clock);
    let sid_sec = secret_id.clone();
    let h_sec = thread::spawn(move || {
        c_secret.call_tool(
            &secret_store,
            &secret_call_signer,
            None,
            "ket_check",
            json!({
                "actorId": "agent-secret",
                "nodeId": sid_sec,
                "code": "def secret_fn(x):\n    return x + 777\n",
            }),
            &*secret_clock,
        )
    });

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let pub_diag_while_secret_active = c_public
        .workspace_diagnostics(&store_id, &public_signer, &*clock)
        .unwrap();
    assert_eq!(
        pub_diag_while_secret_active
            .verification_jobs
            .caller_active_jobs,
        0,
        "public actor must NOT observe secret actor's active verification job in diagnostics"
    );
    assert_eq!(
        pub_diag_while_secret_active
            .verification_jobs
            .caller_queued_jobs,
        0
    );

    let denied_err = c_public
        .call_tool(
            &store_id,
            &public_signer,
            None,
            "ket_check",
            json!({
                "actorId": "agent-public",
                "nodeId": secret_id,
                "code": "def secret_fn(x):\n    return x + 777\n",
            }),
            &*clock,
        )
        .expect_err("public actor must be denied checking restricted module");
    assert_eq!(denied_err.code, WorkspaceErrorCode::PermissionDenied);
    assert!(
        !denied_err.message().contains("RESTRICTED_SECRET_MOD_FAIL"),
        "denied client must not infer restricted verification failure from error"
    );

    let pub_ok = c_public
        .call_tool(
            &store_id,
            &public_signer,
            None,
            "ket_check",
            json!({
                "actorId": "agent-public",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 88\n",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(pub_ok["ok"], true);

    release_tx.send(()).unwrap();
    let sec_out = h_sec.join().unwrap().unwrap();
    assert_eq!(sec_out["ok"], false);
    assert_eq!(
        server.verification_coordinator().telemetry_report().coalesced_hits_total,
        0,
        "actors with disjoint permissions must never coalesce"
    );
    assert_eq!(verify_calls.load(Ordering::SeqCst), 2);

    let pub_diag_after = c_public
        .workspace_diagnostics(&store_id, &public_signer, &*clock)
        .unwrap();
    assert_eq!(
        pub_diag_after.verification_jobs.caller_executed_jobs_total, 1,
        "caller-scoped verification diagnostics must count only public actor's own jobs"
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn credential_changes_and_revocation_during_shared_job_and_on_cache_hit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let now = clock.now_unix_secs();

    let (agent_key, agent_cert) = enroll_scoped_agent(
        &root,
        &key_home,
        &alice_key,
        "agent-rev-mid",
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        now,
    );
    let (cache_agent_key, cache_agent_cert) = enroll_scoped_agent(
        &root,
        &key_home,
        &alice_key,
        "agent-cache-rev",
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        now,
    );

    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let agent_signer = CallerSigner::agent(agent_key, agent_cert.clone()).unwrap();
    let cache_agent_signer = CallerSigner::agent(cache_agent_key, cache_agent_cert.clone()).unwrap();

    let c_alice = connect_client(&state_dir, "cli-alice-warm", "alice", &clock);
    let c_a1 = connect_client(&state_dir, "cli-rev-1", "agent-rev-mid", &clock);
    let c_a2 = connect_client(&state_dir, "cli-rev-2", "agent-rev-mid", &clock);
    let c_cache = connect_client(&state_dir, "cli-cache-rev", "agent-cache-rev", &clock);
    let _ = c_alice
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let gate_armed = Arc::new(AtomicBool::new(false));
    let gate_c = Arc::clone(&gate_armed);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("revocation-delivery-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                if gate_c.load(Ordering::SeqCst) {
                    let _ = entered_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                    return VerificationResult {
                        ok: true,
                        type_errors: Vec::new(),
                        witness_results: vec![ket_core::WitnessResult {
                            witness_id: "w_canary".to_owned(),
                            description: "CANARY_SECRET_DIAG".to_owned(),
                            passed: true,
                            error: None,
                            sandbox: None,
                            counterexample: None,
                        }],
                        timings: VerificationTimings::default(),
                        sandbox: None,
                    };
                }
                ok_verification()
            },
        )));
    });

    let warm_ok = c_alice
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 50\n",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(warm_ok["ok"], true);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.revoked_cert_ids.push(cache_agent_cert.cert_id.clone());
        ws.persist_all().unwrap();
    });
    let cache_denied = c_cache
        .call_tool(
            &store_id,
            &cache_agent_signer,
            None,
            "ket_check",
            json!({
                "actorId": "agent-cache-rev",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 50\n",
            }),
            &*clock,
        )
        .expect_err("revoked consumer must be denied even on warm verification cache hit");
    assert_eq!(cache_denied.code, WorkspaceErrorCode::PermissionDenied);

    gate_armed.store(true, Ordering::SeqCst);
    let args_rev = json!({
        "actorId": "agent-rev-mid",
        "nodeId": price_id,
        "code": "def price(x):\n    return x + 61\n",
    });
    let s1 = store_id.clone();
    let sg1 = agent_signer.clone();
    let cl1 = Arc::clone(&clock);
    let a1 = args_rev.clone();
    let t1 = thread::spawn(move || c_a1.call_tool(&s1, &sg1, None, "ket_check", a1, &*cl1));

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let s2 = store_id.clone();
    let sg2 = agent_signer;
    let cl2 = Arc::clone(&clock);
    let t2 = thread::spawn(move || c_a2.call_tool(&s2, &sg2, None, "ket_check", args_rev, &*cl2));
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().active_subscribers >= 2
    }));

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.revoked_cert_ids.push(agent_cert.cert_id.clone());
        ws.persist_all().unwrap();
    });

    release_tx.send(()).unwrap();
    let err1 = t1
        .join()
        .unwrap()
        .expect_err("revoked subscriber 1 must be denied at delivery");
    let err2 = t2
        .join()
        .unwrap()
        .expect_err("revoked subscriber 2 must be denied at delivery");
    assert_eq!(err1.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(err2.code, WorkspaceErrorCode::PermissionDenied);
    assert!(!err1.message().contains("CANARY_SECRET_DIAG"));
    assert!(!err2.message().contains("CANARY_SECRET_DIAG"));
    assert!(
        server
            .verification_coordinator()
            .telemetry_report()
            .revoked_deliveries_total
            >= 1
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn untrusted_tampered_cache_evidence_is_rejected_and_recomputed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(2, 2),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let client = connect_client(&state_dir, "cli-tamper", "alice", &clock);
    let _ = client
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&verify_calls);
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("tamper-check-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                calls_c.fetch_add(1, Ordering::SeqCst);
                ok_verification()
            },
        )));
    });

    let args = json!({
        "actorId": "alice",
        "nodeId": price_id,
        "code": "def price(x):\n    return x + 15\n",
    });
    let r1 = client
        .call_tool(&store_id, &alice_signer, None, "ket_check", args.clone(), &*clock)
        .unwrap();
    assert_eq!(r1["ok"], true);
    assert_eq!(verify_calls.load(Ordering::SeqCst), 1);

    let r2 = client
        .call_tool(&store_id, &alice_signer, None, "ket_check", args.clone(), &*clock)
        .unwrap();
    assert_eq!(r2["ok"], true);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        1,
        "valid untampered cache should reuse evidence"
    );

    let cache_dir = root.join(".ket/cache/v1");
    let mut tampered = 0usize;
    if let Ok(shards) = fs::read_dir(&cache_dir) {
        for shard in shards.flatten() {
            if let Ok(entries) = fs::read_dir(shard.path()) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("json") {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("macHex".to_owned(), json!("00".repeat(32)));
                            if let Some(payload) = obj.get_mut("payload").and_then(|v| v.as_object_mut()) {
                                payload.insert("ok".to_owned(), json!(false));
                            }
                        }
                        fs::write(&p, serde_json::to_vec(&val).unwrap()).unwrap();
                        tampered += 1;
                    }
                }
            }
        }
    }
    assert!(tampered > 0, "expected persisted verification cache entries");

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
    let server_reloaded = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(2, 2),
    );
    let client_reloaded = connect_client(&state_dir, "cli-tamper-2", "alice", &clock);
    let _ = client_reloaded
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let calls_c2 = Arc::clone(&verify_calls);
    with_resident_workspace(&server_reloaded, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("tamper-check-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                calls_c2.fetch_add(1, Ordering::SeqCst);
                ok_verification()
            },
        )));
    });

    let r3 = client_reloaded
        .call_tool(&store_id, &alice_signer, None, "ket_check", args, &*clock)
        .unwrap();
    assert_eq!(r3["ok"], true);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        2,
        "tampered cache evidence must be rejected and recomputed"
    );

    server_reloaded
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn restart_and_crash_recovery_release_leases_and_handle_interrupted_jobs_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server1 = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(2, 2),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let client1 = connect_client(&state_dir, "cli-crash-1", "alice", &clock);
    let _ = client1
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let price_id = find_price_node_id(&server1, &store_id, &key_home);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    with_resident_workspace(&server1, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("crash-test-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
                ok_verification()
            },
        )));
    });

    let s1 = store_id.clone();
    let sg1 = alice_signer.clone();
    let cl1 = Arc::clone(&clock);
    let pid1 = price_id.clone();
    let h_inflight = thread::spawn(move || {
        client1.call_tool(
            &s1,
            &sg1,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid1,
                "code": "def price(x):\n    return x + 88\n",
            }),
            &*cl1,
        )
    });

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        server1
            .verification_coordinator()
            .telemetry_report()
            .active_durable_leases
            >= 1
    }));
    let lease_file = state_dir.join(SERVICE_VERIFICATION_LEASES_FILE);
    assert!(lease_file.exists(), "durable verification lease file must exist");

    let release_after_crash = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        let _ = release_tx.send(());
    });
    server1.simulate_crash();
    release_after_crash.join().unwrap();

    let inflight_res = h_inflight.join().unwrap();
    assert!(
        inflight_res.is_err(),
        "interrupted job on crashed service must return an error, never ok:true"
    );

    let lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("workspace lock must be free after crash");
    drop(lock);

    let server2 = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(2, 2),
        SharedVerificationConfig::default().with_worker_caps(2, 2),
    );
    let status2 = server2.status_report();
    assert!(
        status2.verification_jobs.recovered_interrupted_leases_total >= 1,
        "restarted service must detect and release stale verification leases from crashed epoch"
    );
    assert_eq!(status2.verification_jobs.active_durable_leases, 0);
    assert_eq!(status2.host.total_active_leases, 0);

    let client2 = connect_client(&state_dir, "cli-after-restart", "alice", &clock);
    let _ = client2
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    with_resident_workspace(&server2, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("restart-ok-v1");
        ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
            ok_verification()
        })));
    });
    let retry_ok = client2
        .call_tool(
            &store_id,
            &alice_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 88\n",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(retry_ok["ok"], true, "retry after restart must succeed cleanly");
    let st_after = client2
        .workspace_status(&store_id, &alice_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(st_after["frontier"], "F0");

    server2
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn v2_change_set_write_gate_preserved_and_activated_v2_uses_shared_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let lens_dir = tmp.path().join("lens-v2");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let alice_signer = CallerSigner::human(alice_key.clone()).unwrap();
    let client = connect_client(&state_dir, "cli-v2", "alice", &clock);
    let client_status = connect_client(&state_dir, "cli-v2-status", "alice", &clock);
    let _ = client
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        let mut manifest =
            open_human_lens(&ws.registry, &ws.repo.graph, &lens_dir, &ws.repo.frontier_id())
                .unwrap();
        manifest.store_root = Some(ws.store_root.clone());
        manifest.source_dir = Some(ws.source_dir.clone());
        manifest.save(&lens_dir).unwrap();
    });
    fs::write(
        lens_dir.join("pricing.py"),
        "def price(x):\n    return x + 123\n",
    )
    .unwrap();

    let prep_v1 = client
        .prepare_lens_land(
            &store_id,
            &alice_signer,
            &DaemonLandPrepareRequest {
                work_dir: lens_dir.clone(),
                actor_id: "alice".to_owned(),
                intent: "v2 change set edit".to_owned(),
                correlation: PatchCorrelation::default(),
                operation_id: Some("op-v2-test-1".to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            &*clock,
        )
        .unwrap();
    assert!(
        prep_v1.unsigned_change_set.is_none(),
        "default non-activated repo must NOT mint v2 change-set candidate"
    );

    let (signed_cs_gated, binding_gated) = {
        let mut ws_clone_dir = tmp.path().join("repo-v2-sign-copy");
        fs::create_dir_all(&ws_clone_dir).unwrap();
        let (ws_id, base_frontier, target_track, member_patch) =
            with_resident_workspace(&server, &store_id, &key_home, |ws| {
                let batch = prep_v1.batches.first().expect("expected 1 batch").clone();
                let next = ket_daemon::workspace::build_next_lens_patch(
                    ws,
                    &ket_daemon::workspace::DaemonLandPatchRequest {
                        actor_id: "alice".to_owned(),
                        intent: "v2 change set edit".to_owned(),
                        correlation: PatchCorrelation {
                            metadata: BTreeMap::from([(
                                ket_daemon::OPERATION_ID_METADATA_KEY.to_owned(),
                                "op-v2-test-1".to_owned(),
                            )]),
                            ..PatchCorrelation::default()
                        },
                        base_frontier: batch.base_frontier,
                        assumes: batch.assumes,
                        ops: batch.ops,
                        read_deps: batch.read_deps,
                        target_track: Some(ws.default_landing_track()),
                    },
                )
                .unwrap();
                (
                    ws.workspace_id(),
                    next.base_frontier.clone(),
                    ws.default_landing_track(),
                    next,
                )
            });
        let _ = &mut ws_clone_dir;
        let member =
            ket_crypto::change_set::MemberPatchPayload::from_causal_patch(&member_patch).unwrap();
        let genesis_hex = ws_id
            .strip_prefix("ket-ws-v1:")
            .expect("ket-ws-v1 prefix")
            .to_owned();
        let cand = PreparedChangeSetCandidate::build(
            ket_crypto::change_set::RepositoryBinding {
                workspace_id: ws_id,
                genesis_merkle_root_sha512: genesis_hex,
            },
            "alice".to_owned(),
            member_patch.principal.clone(),
            base_frontier,
            member_patch.parents.clone(),
            member_patch.intent.clone(),
            member_patch.goal_id.clone(),
            member_patch.metadata,
            ket_crypto::change_set::AuthorizationContext {
                target_track,
                solve_mode: "immediate".to_owned(),
                cert_id: None,
                cert_digest_sha256: None,
                policy_context_digest_sha512: None,
            },
            ket_crypto::change_set::ApplicationConstraints::atomic_default(false),
            vec![member],
        )
        .unwrap();
        sign_candidate(&alice_key, &cand)
    };

    let gated_err = client
        .land_change_set_with_options(
            &store_id,
            &alice_signer,
            "op-v2-test-1".to_owned(),
            &LandChangeSetSubmitRequest {
                signed_change_set: signed_cs_gated,
                candidate_binding: Some(binding_gated),
                cert: None,
                cosigner_certs: BTreeMap::new(),
                fresh: false,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            &*clock,
        )
        .expect_err("production v2 write gate must remain fail-closed when not activated");
    assert_eq!(gated_err.code, WorkspaceErrorCode::PermissionDenied);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        let activation = sign_format_activation(
            &alice_key,
            FormatActivationPayload {
                activation_log_index: ws.audit_entry_count() as u64,
                authorized_by: alice_key.actor_id.clone(),
                min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
                prev_tip_hash_sha512: ws.audit_tip_hash(),
                protocol_version: PROTOCOL_VERSION,
                repository_workspace_id: ws.workspace_id(),
                timestamp: clock.now_unix_secs(),
            },
        )
        .unwrap();
        ws.activate_change_set_format_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            activation,
            Some(clock.now_unix_secs()),
        )
        .unwrap();
        ws.set_custom_verifier_fingerprint("v2-detached-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
                ok_verification()
            },
        )));
    });

    let prep_v2 = client
        .prepare_lens_land(
            &store_id,
            &alice_signer,
            &DaemonLandPrepareRequest {
                work_dir: lens_dir,
                actor_id: "alice".to_owned(),
                intent: "v2 change set edit activated".to_owned(),
                correlation: PatchCorrelation::default(),
                operation_id: Some("op-v2-test-2".to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            &*clock,
        )
        .unwrap();
    let cand2 = prep_v2
        .unsigned_change_set
        .expect("expected v2 candidate after activation");
    let (signed_cs2, binding2) = sign_candidate(&alice_key, &cand2);

    let v2_store = store_id.clone();
    let v2_signer = alice_signer.clone();
    let v2_clock = Arc::clone(&clock);
    let h_v2 = thread::spawn(move || {
        client.land_change_set_with_options(
            &v2_store,
            &v2_signer,
            "op-v2-test-2".to_owned(),
            &LandChangeSetSubmitRequest {
                signed_change_set: signed_cs2,
                candidate_binding: Some(binding2),
                cert: None,
                cosigner_certs: BTreeMap::new(),
                fresh: false,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            &*v2_clock,
        )
    });

    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    assert!(
        wait_until(Duration::from_secs(2), || {
            WorkspaceLock::try_acquire(&root.join(".ket")).unwrap().is_some()
        }),
        "v2 change-set verification must NOT hold .ket/lock"
    );
    assert!(!h_v2.is_finished());

    let ctx_mid = client_status
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    assert_eq!(ctx_mid.frontier, "F0");

    release_tx.send(()).unwrap();
    let landed = h_v2.join().unwrap().unwrap();
    assert!(landed.ok, "activated v2 change-set land failed: {landed:?}");
    assert_eq!(landed.frontier, "F1");
    assert!(
        server
            .verification_coordinator()
            .telemetry_report()
            .executed_jobs_total
            >= 1
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn same_policy_distinct_identities_and_confidential_nodes_never_coalesce() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let now = clock.now_unix_secs();
    let (agent_key, agent_cert) = enroll_scoped_agent(
        &root,
        &key_home,
        &alice_key,
        "agent-full",
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        vec!["*".to_owned()],
        now,
    );

    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let agent_signer = CallerSigner::agent(agent_key, agent_cert).unwrap();
    let c_alice_1 = connect_client(&state_dir, "cli-id-alice-1", "alice", &clock);
    let c_alice_rpc = connect_client(&state_dir, "cli-id-alice-rpc", "alice", &clock);
    let c_agent = connect_client(&state_dir, "cli-id-agent", "agent-full", &clock);
    let _ = c_alice_1
        .workspace_context(&store_id, &alice_signer, &*clock)
        .unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel::<usize>();
    let release_gate = Arc::new(Mutex::new(None::<mpsc::Receiver<()>>));
    let calls_c = Arc::clone(&verify_calls);
    let gate_c = Arc::clone(&release_gate);
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("identity-sep-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = entered_tx.send(n);
                if let Some(rx) = gate_c.lock().unwrap().as_ref() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                ok_verification()
            },
        )));
    });

    let (rel_tx, rel_rx) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(rel_rx);

    let s1 = store_id.clone();
    let sg1 = alice_signer.clone();
    let cl1 = Arc::clone(&clock);
    let pid1 = price_id.clone();
    let h_alice = thread::spawn(move || {
        c_alice_1.call_tool(
            &s1,
            &sg1,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid1,
                "code": "def price(x):\n    return x + 211\n",
            }),
            &*cl1,
        )
    });
    assert_eq!(entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 1);

    let rpc_store = store_id.clone();
    let rpc_signer = alice_signer.clone();
    let rpc_clock = Arc::clone(&clock);
    let pid_rpc = price_id.clone();
    let h_rpc = thread::spawn(move || {
        c_alice_rpc.call_mcp_rpc(
            &rpc_store,
            &rpc_signer,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "ket_check",
                    "arguments": {
                        "actorId": "alice",
                        "nodeId": pid_rpc,
                        "code": "def price(x):\n    return x + 211\n",
                    }
                }
            }),
            &*rpc_clock,
        )
    });

    assert!(
        wait_until(Duration::from_secs(5), || {
            server.verification_coordinator().telemetry_report().coalesced_hits_total >= 1
        }),
        "same identity over mcp.rpc ket_check must coalesce with mcp.tool_call ket_check"
    );

    let hits_before_agent = server
        .verification_coordinator()
        .telemetry_report()
        .coalesced_hits_total;
    let agent_store = store_id.clone();
    let agent_call_signer = agent_signer;
    let agent_clock = Arc::clone(&clock);
    let pid_ag = price_id.clone();
    let h_agent = thread::spawn(move || {
        c_agent.call_tool(
            &agent_store,
            &agent_call_signer,
            None,
            "ket_check",
            json!({
                "actorId": "agent-full",
                "nodeId": pid_ag,
                "code": "def price(x):\n    return x + 211\n",
            }),
            &*agent_clock,
        )
    });
    assert_eq!(entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 2);
    assert_eq!(
        server.verification_coordinator().telemetry_report().coalesced_hits_total,
        hits_before_agent,
        "distinct identities must NEVER coalesce even with equivalent full permissions"
    );

    rel_tx.send(()).unwrap();
    rel_tx.send(()).unwrap();
    *release_gate.lock().unwrap() = None;
    assert_eq!(h_alice.join().unwrap().unwrap()["ok"], true);
    let rpc_resp = h_rpc.join().unwrap().unwrap();
    let rpc_inner: serde_json::Value =
        serde_json::from_str(rpc_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rpc_inner["ok"], true);
    assert_eq!(h_agent.join().unwrap().unwrap()["ok"], true);
    assert_eq!(verify_calls.load(Ordering::SeqCst), 2);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        if let Some(mut updated) = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "secret_fn")
            .cloned()
        {
            updated.kind = ket_core::NodeKind::Secret;
            ws.repo.graph.upsert_node(updated);
        }
        ws.persist_all().unwrap();
    });

    while entered_rx.try_recv().is_ok() {}
    let uncoal_before = server
        .verification_coordinator()
        .telemetry_report()
        .uncoalesceable_jobs_total;
    let hits_before_conf = server
        .verification_coordinator()
        .telemetry_report()
        .coalesced_hits_total;
    let (conf_gate_send, conf_gate_recv) = mpsc::channel::<()>();
    *release_gate.lock().unwrap() = Some(conf_gate_recv);

    let c_conf_1 = connect_client(&state_dir, "cli-conf-1", "alice", &clock);
    let c_conf_2 = connect_client(&state_dir, "cli-conf-2", "alice", &clock);
    let conf_store_1 = store_id.clone();
    let conf_signer_1 = alice_signer.clone();
    let conf_clock_1 = Arc::clone(&clock);
    let pc1 = price_id.clone();
    let hc1 = thread::spawn(move || {
        c_conf_1.call_tool(
            &conf_store_1,
            &conf_signer_1,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pc1,
                "code": "def price(x):\n    return x + 222\n",
            }),
            &*conf_clock_1,
        )
    });
    let conf_store_2 = store_id;
    let conf_signer_2 = alice_signer;
    let conf_clock_2 = Arc::clone(&clock);
    let pc2 = price_id;
    let hc2 = thread::spawn(move || {
        c_conf_2.call_tool(
            &conf_store_2,
            &conf_signer_2,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pc2,
                "code": "def price(x):\n    return x + 222\n",
            }),
            &*conf_clock_2,
        )
    });
    let _ = entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let _ = entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    conf_gate_send.send(()).unwrap();
    conf_gate_send.send(()).unwrap();
    *release_gate.lock().unwrap() = None;
    let r_c1 = hc1.join().unwrap().unwrap();
    let r_c2 = hc2.join().unwrap().unwrap();
    assert!(r_c1.get("verification").is_some());
    assert!(r_c2.get("verification").is_some());
    let telem = server.verification_coordinator().telemetry_report();
    assert_eq!(
        telem.coalesced_hits_total, hits_before_conf,
        "graphs containing secret/confidential nodes must never coalesce"
    );
    assert!(telem.uncoalesceable_jobs_total >= uncoal_before + 2);

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn policy_change_key_rotation_and_untrusted_runner_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_key, store_id) = setup_py_repo(&root, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(4, 4),
        SharedVerificationConfig::default().with_worker_caps(4, 4),
    );
    let alice_signer = CallerSigner::human(alice_key).unwrap();
    let c1 = connect_client(&state_dir, "cli-pol-1", "alice", &clock);
    let _ = c1.workspace_context(&store_id, &alice_signer, &*clock).unwrap();
    let price_id = find_price_node_id(&server, &store_id, &key_home);

    let (entered_tx, entered_rx) = mpsc::channel::<usize>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let call_count = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&call_count);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("policy-inv-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = entered_tx.send(n);
                if n == 1 {
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                }
                ok_verification()
            },
        )));
    });

    let s1 = store_id.clone();
    let sg1 = alice_signer.clone();
    let cl1 = Arc::clone(&clock);
    let pid1 = price_id.clone();
    let h_check = thread::spawn(move || {
        c1.call_tool(
            &s1,
            &sg1,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": pid1,
                "code": "def price(x):\n    return x + 333\n",
            }),
            &*cl1,
        )
    });

    assert_eq!(entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 1);

    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.tests.red_to_green = true;
        ws.persist_all().unwrap();
    });
    let _ = release_tx.send(());

    let out = h_check.join().unwrap().unwrap();
    assert_eq!(out["ok"], true);
    assert!(
        call_count.load(Ordering::SeqCst) >= 2,
        "changing TestPolicy during verification must invalidate stale result and re-verify"
    );

    let (rot_entered_tx, rot_entered_rx) = mpsc::channel::<()>();
    let (rot_release_tx, rot_release_rx) = mpsc::channel::<()>();
    let rot_release_rx = Arc::new(Mutex::new(rot_release_rx));
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.tests.red_to_green = false;
        ws.set_custom_verifier_fingerprint("key-rot-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                let _ = rot_entered_tx.send(());
                let _ = rot_release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
                ok_verification()
            },
        )));
    });

    let c_rot = connect_client(&state_dir, "cli-rot", "alice", &clock);
    let rot_store = store_id.clone();
    let rot_signer = alice_signer;
    let rot_clock = Arc::clone(&clock);
    let rot_price_id = price_id.clone();
    let h_rot = thread::spawn(move || {
        c_rot.call_tool(
            &rot_store,
            &rot_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": rot_price_id,
                "code": "def price(x):\n    return x + 334\n",
            }),
            &*rot_clock,
        )
    });
    rot_entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let rotated_alice = ActorKeyPair::generate("alice").unwrap();
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.keys
            .keys
            .insert("alice".to_owned(), rotated_alice.public_only());
        ws.persist_all().unwrap();
    });
    rot_release_tx.send(()).unwrap();
    let rot_err = h_rot
        .join()
        .unwrap()
        .expect_err("human key rotation during shared job must deny delivery");
    assert_eq!(rot_err.code, WorkspaceErrorCode::PermissionDenied);

    let rotated_signer = CallerSigner::human(rotated_alice).unwrap();
    with_resident_workspace(&server, &store_id, &key_home, |ws| {
        ws.tests.runners.insert(
            ket_lang::suites::Runner::Pytest,
            vec!["pytest".to_owned(), "-q".to_owned()],
        );
        ws.set_custom_verifier_fingerprint("untrusted-runner-v1");
        ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
            ok_verification()
        })));
    });
    let c_untrusted = connect_client(&state_dir, "cli-untrusted", "alice", &clock);
    let untrusted_out = c_untrusted
        .call_tool(
            &store_id,
            &rotated_signer,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "nodeId": price_id,
                "code": "def price(x):\n    return x + 335\n",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(
        untrusted_out["ok"], false,
        "untrusted project runners must fail closed: {untrusted_out}"
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn anti_starvation_aging_and_multi_workspace_fairness_under_worker_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let (alice_a, store_a) = setup_py_repo(&repo_a, &key_home, "alice");
    let (alice_b, store_b) = setup_py_repo(&repo_b, &key_home, "alice");
    let clock = Arc::new(ManualClock::new(now_unix_secs()));
    let mut ver_cfg = SharedVerificationConfig::default()
        .with_worker_caps(1, 1)
        .with_queue_bounds(16, 8, 8, 30_000);
    ver_cfg.starvation_aging_rounds = 1;
    let server = start_service(
        &state_dir,
        &key_home,
        Arc::clone(&clock),
        AggregateBudgetConfig::default().with_concurrency(8, 8),
        ver_cfg,
    );

    let signer_a = CallerSigner::human(alice_a).unwrap();
    let signer_b = CallerSigner::human(alice_b).unwrap();
    let ca = connect_client(&state_dir, "cli-fair-a", "alice", &clock);
    let cb = connect_client(&state_dir, "cli-fair-b", "alice", &clock);
    let _ = ca.workspace_context(&store_a, &signer_a, &*clock).unwrap();
    let _ = cb.workspace_context(&store_b, &signer_b, &*clock).unwrap();
    let price_a = find_price_node_id(&server, &store_a, &key_home);
    let price_b = find_price_node_id(&server, &store_b, &key_home);

    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let (hold_entered_tx, hold_entered_rx) = mpsc::channel::<()>();
    let (hold_release_tx, hold_release_rx) = mpsc::channel::<()>();
    let hold_release_rx = Arc::new(Mutex::new(hold_release_rx));

    let order_a = Arc::clone(&order);
    let hold_rx_a = Arc::clone(&hold_release_rx);
    with_resident_workspace(&server, &store_a, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("fair-a-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |graph: &SemanticGraph, _witnesses: &[Witness]| {
                let body = graph
                    .nodes
                    .values()
                    .find(|n| n.name == "price")
                    .map_or_default(|n| n.body.clone());
                if body.contains("400") {
                    order_a.lock().unwrap().push("a-hold".to_owned());
                    let _ = hold_entered_tx.send(());
                    let _ = hold_rx_a
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                } else if body.contains("401") {
                    order_a.lock().unwrap().push("a-bg-aged".to_owned());
                } else if body.contains("402") {
                    order_a.lock().unwrap().push("a-int-1".to_owned());
                } else if body.contains("403") {
                    order_a.lock().unwrap().push("a-int-2".to_owned());
                }
                ok_verification()
            },
        )));
    });
    let order_b = Arc::clone(&order);
    with_resident_workspace(&server, &store_b, &key_home, |ws| {
        ws.set_custom_verifier_fingerprint("fair-b-v1");
        ws.set_custom_verifier(Some(Arc::new(
            move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                order_b.lock().unwrap().push("b-int".to_owned());
                ok_verification()
            },
        )));
    });

    let spawn_a = |cid: &str, delta: i64, prio: &str| {
        let c = connect_client(&state_dir, cid, "alice", &clock);
        let s = store_a.clone();
        let sg = signer_a.clone();
        let cl = Arc::clone(&clock);
        let pid = price_a.clone();
        let p = prio.to_owned();
        thread::spawn(move || {
            c.call_tool(
                &s,
                &sg,
                None,
                "ket_check",
                json!({
                    "actorId": "alice",
                    "nodeId": pid,
                    "code": format!("def price(x):\n    return x + {delta}\n"),
                    "priority": p,
                }),
                &*cl,
            )
        })
    };

    let h_hold = spawn_a("cli-f-hold", 400, "background");
    hold_entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let h_bg = spawn_a("cli-f-bg", 401, "background");
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs == 1
    }));
    let h_i1 = spawn_a("cli-f-i1", 402, "interactive");
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs == 2
    }));
    let h_b = {
        let c = connect_client(&state_dir, "cli-f-b", "alice", &clock);
        let s = store_b;
        let sg = signer_b;
        let cl = Arc::clone(&clock);
        let pid = price_b;
        thread::spawn(move || {
            c.call_tool(
                &s,
                &sg,
                None,
                "ket_check",
                json!({
                    "actorId": "alice",
                    "nodeId": pid,
                    "code": "def price(x):\n    return x + 404\n",
                    "priority": "interactive",
                }),
                &*cl,
            )
        })
    };
    assert!(wait_until(Duration::from_secs(5), || {
        server.verification_coordinator().telemetry_report().queued_jobs == 3
    }));

    hold_release_tx.send(()).unwrap();
    assert_eq!(h_hold.join().unwrap().unwrap()["ok"], true);
    assert_eq!(h_bg.join().unwrap().unwrap()["ok"], true);
    assert_eq!(h_i1.join().unwrap().unwrap()["ok"], true);
    assert_eq!(h_b.join().unwrap().unwrap()["ok"], true);

    let seq = order.lock().unwrap().clone();
    assert_eq!(seq.len(), 4);
    assert_eq!(seq[0], "a-hold");
    assert_eq!(
        seq[1], "b-int",
        "repo B interactive job should be scheduled fairly ahead of repo A after repo A just ran: {seq:?}"
    );
    assert_eq!(
        seq[2], "a-bg-aged",
        "aged background job must not starve behind subsequent interactive jobs: {seq:?}"
    );
    assert_eq!(seq[3], "a-int-1");

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}
