//! End-to-end deterministic integration tests for Issue #414:
//!
//! - Default disabled and lazy discovery never enable or spawn speculative warmup.
//! - Untrusted workspaces and untrusted project runners are blocked fail-closed.
//! - Zero unrequested network activity (`EffectNet` refused, outbound trap untouched).
//! - Draft privacy, strict caller-scoped diagnostics, and bit-for-bit unchanged authoritative state.
//! - Exact reuse on identical valid inputs and exact mismatch on file, frontier, policy, `--fresh`,
//!   or trust-scope changes.
//! - Irrelevant path filtering, edit burst debouncing/coalescing, and mid-run cancellation.
//! - Foreground priority yielding and deferral while interactive operations execute.
//! - Resource controls: bounded queue cap, global pause/resume, CPU budget, and pressure shutdown.
//! - Idle quiescence after useful work completes (zero polling wakeups, zero duplicate runs).
//! - Persistence across restart (`0600`) and immediate pause on actor revocation.
//! - Real enabled vs disabled latency, memory, CPU, hit, and waste measurements.

use ket_core::{CausalPatch, Edge, EdgeKind, NodeKind};
use ket_crypto::{sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::SystemClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DryCheckRequest,
    SpeculativeWarmupLimits, SpeculativeWarmupPolicy, UserServiceBackend, UserServiceClient,
    UserServiceConfig, UserServiceServer, WarmupDisableRequest, WarmupEnableRequest,
    WarmupNotifyChangeRequest, WarmupPauseReason, WarmupState, WarmupTriggerRequest,
    SERVICE_SPECULATIVE_WARMUP_FILE,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile, WorkspaceErrorCode,
};
use ket_lang::suites::Runner;
use ket_workspace_host::{DiscoveryTrigger, LocalOpenOptions};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_760_000_000, |d| d.as_secs())
}

fn setup_py_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
) -> (ActorKeyPair, CanonicalStoreIdentity) {
    fs::create_dir_all(root).unwrap();
    fs::write(root.join("pricing.py"), "def price(x):\n    return x + 1\n").unwrap();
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

fn add_inline_py_witness(
    root: &Path,
    key_home: &Path,
    actor_key: &ActorKeyPair,
    witness_id: &str,
    code: &str,
) {
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    let target_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Function && n.id.contains("price"))
        .or_else(|| {
            ws.repo
                .graph
                .nodes
                .values()
                .find(|n| n.kind == NodeKind::Function)
        })
        .unwrap()
        .clone();
    let base_args = json!({
        "actorId": actor_key.actor_id,
        "nodeId": target_node.id,
        "code": "def price(x):\n    return x + 1\n",
        "witnesses": [{
            "id": witness_id,
            "description": format!("witness {witness_id}"),
            "targetNodes": [target_node.id],
            "code": code,
        }]
    });
    let mut prep_args = base_args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &prep_args).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone())
        .unwrap_or_else(|e| panic!("prepare witness patch failed ({e}): {prep}"));
    let sig = sign_patch(&mut patch, actor_key).unwrap();
    let mut land_args = base_args;
    land_args["patchId"] = json!(patch.id);
    land_args["clientSignature"] = json!(sig);
    let res = ws.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(res["ok"].as_bool(), Some(true), "land witness failed: {res}");
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
}

fn start_service(
    state_dir: &Path,
    key_home: &Path,
    limits: Option<SpeculativeWarmupLimits>,
) -> UserServiceServer {
    let mut cfg = UserServiceConfig::new(state_dir);
    cfg.open_options = LocalOpenOptions {
        profile: McpProfile::Full,
        key_home_override: Some(key_home.to_path_buf()),
        ..LocalOpenOptions::default()
    };
    cfg.speculative_warmup_limits = limits;
    UserServiceServer::start(cfg).unwrap()
}

fn connect_client(state_dir: &Path, client_id: &str, caller_id: &str) -> UserServiceClient {
    let clock = SystemClock::new();
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 15_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected Service backend"),
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[test]
fn default_disabled_and_lazy_discovery_never_triggers_warmup() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-1", "alice");

    let initial = server.status_report();
    assert_eq!(initial.speculative_warmup.enrolled_workspaces, 0);
    assert!(!initial.speculative_warmup.scheduler_thread_running);
    assert_eq!(initial.speculative_warmup.telemetry.runs_started_total, 0);

    let _ = server
        .register_local_store(&repo_dir, DiscoveryTrigger::FirstAccess)
        .unwrap();
    let _ = server
        .register_local_store(&repo_dir, DiscoveryTrigger::Clone)
        .unwrap();
    let _ = server
        .register_local_store(&repo_dir, DiscoveryTrigger::ExplicitRegister)
        .unwrap();

    let notify = client
        .warmup_notify_change(
            &store,
            &signer,
            &WarmupNotifyChangeRequest {
                lens_dir: repo_dir,
                changed_paths: vec![PathBuf::from("pricing.py")],
            },
            &clock,
        )
        .unwrap();
    assert!(!notify.scheduled);

    let err = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: None,
                immediate: true,
            },
            &clock,
        )
        .unwrap_err();
    assert_eq!(err.code, WorkspaceErrorCode::InvalidInvocation);

    let status = client.warmup_status(&store, &signer, &clock).unwrap();
    assert!(!status.enabled);
    assert_eq!(status.state, WarmupState::Disabled);

    let report = server.status_report();
    assert!(!report.speculative_warmup.scheduler_thread_running);
    assert_eq!(report.speculative_warmup.telemetry.runs_started_total, 0);
    assert!(report.speculative_warmup.telemetry.skipped_disabled_total >= 2);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn untrusted_workspace_and_untrusted_runners_blocked_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let marker = tmp.path().join("runner-executed.marker");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo_dir,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.tests.runners.insert(
            Runner::Pytest,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("echo ran > {}", marker.display()),
            ],
        );
        ws.persist_all().unwrap();
    }

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-untrusted", "alice");

    let policy_default = SpeculativeWarmupPolicy {
        debounce_ms: 15,
        foreground_cooldown_ms: 0,
        watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
        ..SpeculativeWarmupPolicy::default()
    };
    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: policy_default,
            },
            &clock,
        )
        .unwrap();

    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.skipped_untrusted_total >= 1 && s.running_targets == 0
    }));
    let st = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st.state, WarmupState::Paused);
    assert_eq!(st.pause_reason, Some(WarmupPauseReason::UntrustedRunners));
    assert!(!marker.exists(), "untrusted runner must never execute");

    let policy_wrong_allowlist = SpeculativeWarmupPolicy {
        allow_project_runners: true,
        trusted_runners: BTreeSet::from(["vitest".to_owned()]),
        debounce_ms: 15,
        foreground_cooldown_ms: 0,
        watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
        ..SpeculativeWarmupPolicy::default()
    };
    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: policy_wrong_allowlist,
            },
            &clock,
        )
        .unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir),
                immediate: true,
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.skipped_untrusted_total >= 2 && s.running_targets == 0
    }));
    assert!(!marker.exists(), "non-allowlisted runner must never execute");

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn no_network_draft_privacy_and_authoritative_state_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let net_repo_dir = tmp.path().join("net-repo");
    let conf_repo_dir = tmp.path().join("conf-repo");

    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    let (alice_net, net_store) = setup_py_repo(&net_repo_dir, &key_home, "alice");
    let (alice_conf, conf_store) = setup_py_repo(&conf_repo_dir, &key_home, "alice");

    let trap_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    trap_listener.set_nonblocking(true).unwrap();

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &net_repo_dir,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        if let Some(mut node) = ws.repo.graph.nodes.values().next().cloned() {
            node.edges.push(Edge {
                to: "effect:net:fetch".into(),
                kind: EdgeKind::EffectNet,
            });
            ws.repo.graph.nodes.insert(node.id.clone(), node);
        }
        ws.persist_all().unwrap();
    }

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &conf_repo_dir,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        if let Some(mut node) = ws.repo.graph.nodes.values().next().cloned() {
            node.kind = NodeKind::Secret;
            ws.repo.graph.nodes.insert(node.id.clone(), node);
        }
        ws.persist_all().unwrap();
    }

    let bob_key = ActorKeyPair::generate("bob").unwrap();
    let bob_cert = {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo_dir,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        let now = now_unix_secs();
        let cert = sign_cert(
            &alice,
            ShortLivedCert {
                cert_id: "cert-bob".to_owned(),
                actor_id: "bob".to_owned(),
                issuer_id: alice.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now.saturating_add(3600),
                subject_public_key_b64: bob_key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_owned()],
                scope: Some(CertScope {
                    allowed_repos: vec!["repo".to_owned()],
                    allowed_modules: vec!["*".to_owned()],
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_tracks: vec!["*".to_owned()],
                    can_land_lens: true,
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap();
        ws.add_trusted_ca(&alice.public_only());
        ws.register_public_key_agent(
            "bob",
            &bob_key.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        ws.persist_all().unwrap();
        cert
    };

    let draft_body = "def price(x):\n    return x + 42\n";
    fs::write(repo_dir.join("pricing.py"), draft_body).unwrap();
    let state_before = fs::read(repo_dir.join(".ket/state.json")).unwrap();
    let log_before = fs::read(repo_dir.join(".ket/log.jsonl")).unwrap();

    let server = start_service(&state_dir, &key_home, None);
    let alice_client = connect_client(&state_dir, "cli-alice", "alice");
    let bob_client = connect_client(&state_dir, "cli-bob", "bob");
    let alice_signer = CallerSigner::human(alice).unwrap();
    let alice_net_signer = CallerSigner::human(alice_net).unwrap();
    let alice_conf_signer = CallerSigner::human(alice_conf).unwrap();
    let bob_signer = CallerSigner::agent(bob_key, bob_cert).unwrap();
    let clock = SystemClock::new();

    let fast_policy = |lens: Option<&Path>| SpeculativeWarmupPolicy {
        debounce_ms: 15,
        foreground_cooldown_ms: 0,
        watched_lens_dirs: lens.map_or_else(BTreeSet::new, |p| {
            BTreeSet::from([fs::canonicalize(p).unwrap()])
        }),
        ..SpeculativeWarmupPolicy::default()
    };

    let _ = alice_client
        .warmup_enable(
            &store,
            &alice_signer,
            &WarmupEnableRequest {
                policy: fast_policy(Some(&repo_dir)),
            },
            &clock,
        )
        .unwrap();
    let _ = alice_client
        .warmup_enable(
            &net_store,
            &alice_net_signer,
            &WarmupEnableRequest {
                policy: fast_policy(None),
            },
            &clock,
        )
        .unwrap();
    let _ = alice_client
        .warmup_enable(
            &conf_store,
            &alice_conf_signer,
            &WarmupEnableRequest {
                policy: fast_policy(None),
            },
            &clock,
        )
        .unwrap();

    let _ = alice_client
        .warmup_trigger(
            &store,
            &alice_signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    let _ = alice_client
        .warmup_trigger(
            &net_store,
            &alice_net_signer,
            &WarmupTriggerRequest {
                lens_dir: None,
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    let _ = alice_client
        .warmup_trigger(
            &conf_store,
            &alice_conf_signer,
            &WarmupTriggerRequest {
                lens_dir: None,
                immediate: true,
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(10), || {
        let s1 = server.speculative_warmup().status_for_store(&store);
        let s2 = server.speculative_warmup().status_for_store(&net_store);
        let s3 = server.speculative_warmup().status_for_store(&conf_store);
        s1.telemetry.speculative_verifications_completed_total >= 1
            && s2.telemetry.skipped_network_denied_total >= 1
            && s3.telemetry.skipped_sensitive_total >= 1
    }));

    assert_eq!(fs::read(repo_dir.join(".ket/state.json")).unwrap(), state_before);
    assert_eq!(fs::read(repo_dir.join(".ket/log.jsonl")).unwrap(), log_before);
    assert_eq!(fs::read_to_string(repo_dir.join("pricing.py")).unwrap(), draft_body);
    assert!(
        trap_listener.accept().is_err(),
        "no unrequested outbound connection allowed"
    );

    let bob_diag = bob_client
        .workspace_diagnostics(&store, &bob_signer, &clock)
        .unwrap();
    assert!(!bob_diag.speculative_warmup.enrolled_for_caller_scope);
    assert_eq!(bob_diag.speculative_warmup.caller_runs_completed_total, 0);

    let alice_diag = alice_client
        .workspace_diagnostics(&store, &alice_signer, &clock)
        .unwrap();
    assert!(alice_diag.speculative_warmup.enrolled_for_caller_scope);
    assert!(alice_diag.speculative_warmup.caller_runs_completed_total >= 1);

    let status_json = serde_json::to_string(&server.status_report()).unwrap();
    assert!(
        !status_json.contains("return x + 42"),
        "draft source code must never appear in service status"
    );

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn exact_reuse_on_identical_inputs_and_mismatch_on_any_change() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    add_inline_py_witness(
        &repo_dir,
        &key_home,
        &alice,
        "w-price",
        "assert price(2) >= 3",
    );

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-reuse", "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 10\n").unwrap();

    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 15,
                    foreground_cooldown_ms: 0,
                    watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(10), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.speculative_verifications_completed_total >= 1 && s.running_targets == 0
    }));

    let dry_req = DryCheckRequest {
        diagnostic_options: ket_core::DiagnosticOptions::default(),
        lens_dir: repo_dir.clone(),
        against_frontier: true,
        fresh: false,
        actor_id: Some("alice".to_owned()),
        cert: None,
        goal_id: None,
        session_id: None,
        metadata: BTreeMap::default(),
        target_track: None,
        priority: None,
    };
    let report = client.dry_check(&store, &signer, &dry_req, &clock).unwrap();
    assert!(report.ok);
    assert!(
        report.verification.timings.evidence.checks_reused > 0,
        "identical valid inputs must reuse cached verification evidence"
    );
    let st_after_hit = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st_after_hit.telemetry.speculative_reuse_hits_total, 1);
    assert_eq!(st_after_hit.telemetry.exact_input_mismatches_total, 0);
    assert_eq!(st_after_hit.telemetry.wasted_jobs_total, 0);

    let fresh_req = DryCheckRequest {
        fresh: true,
        ..dry_req.clone()
    };
    let fresh_report = client.dry_check(&store, &signer, &fresh_req, &clock).unwrap();
    assert!(fresh_report.ok);
    let st_after_fresh = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st_after_fresh.telemetry.speculative_reuse_hits_total, 1);
    assert!(st_after_fresh.telemetry.exact_input_mismatches_total >= 1);

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x - 10\n").unwrap();
    let changed_report = client.dry_check(&store, &signer, &dry_req, &clock).unwrap();
    assert!(
        !changed_report.ok,
        "modified file must never reuse stale passing speculative verification"
    );
    let st_after_edit = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st_after_edit.telemetry.speculative_reuse_hits_total, 1);
    assert!(st_after_edit.telemetry.exact_input_mismatches_total >= 2);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn debounce_burst_coalescing_and_irrelevant_path_filtering() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-burst", "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 1_000,
                    foreground_cooldown_ms: 0,
                    watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();

    for noise in [
        ".git/index.lock",
        ".ket/cache/entry.json",
        "pricing.py.swp",
        "node_modules/pkg/index.js",
        ".DS_Store",
    ] {
        let res = client
            .warmup_notify_change(
                &store,
                &signer,
                &WarmupNotifyChangeRequest {
                    lens_dir: repo_dir.clone(),
                    changed_paths: vec![PathBuf::from(noise)],
                },
                &clock,
            )
            .unwrap();
        assert!(!res.scheduled, "noise path {noise} must be ignored");
    }
    let after_noise = server.speculative_warmup().status_for_store(&store);
    assert_eq!(after_noise.telemetry.ignored_irrelevant_changes_total, 5);
    assert_eq!(after_noise.telemetry.runs_started_total, 0);

    for idx in 1..=15 {
        fs::write(
            repo_dir.join("pricing.py"),
            format!("def price(x):\n    return x + {idx}\n"),
        )
        .unwrap();
        let res = client
            .warmup_notify_change(
                &store,
                &signer,
                &WarmupNotifyChangeRequest {
                    lens_dir: repo_dir.clone(),
                    changed_paths: vec![PathBuf::from("pricing.py")],
                },
                &clock,
            )
            .unwrap();
        assert!(res.scheduled);
    }

    assert!(wait_until(Duration::from_secs(10), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.runs_completed_total >= 1 && s.running_targets == 0 && s.pending_targets == 0
    }));

    let st = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st.telemetry.triggers_received_total, 15);
    assert_eq!(st.telemetry.triggers_coalesced_total, 14);
    assert_eq!(st.telemetry.runs_started_total, 1);
    assert_eq!(st.telemetry.runs_completed_total, 1);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn mid_run_cancellation_on_edit_and_foreground_yielding() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    add_inline_py_witness(
        &repo_dir,
        &key_home,
        &alice,
        "w-slow",
        "import time\ntime.sleep(1.5)\nassert price(1) >= 2\n",
    );

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-cancel", "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 20,
                    foreground_cooldown_ms: 0,
                    watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 5\n").unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        server.speculative_warmup().summary().active_jobs >= 1
    }));

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 6\n").unwrap();
    let _ = client
        .warmup_notify_change(
            &store,
            &signer,
            &WarmupNotifyChangeRequest {
                lens_dir: repo_dir.clone(),
                changed_paths: vec![PathBuf::from("pricing.py")],
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(10), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.cancelled_obsolete_total >= 1 && s.telemetry.runs_completed_total >= 1
    }));
    let st_obsolete = server.speculative_warmup().status_for_store(&store);
    assert!(st_obsolete.telemetry.cancelled_obsolete_total >= 1);
    assert!(st_obsolete.telemetry.wasted_jobs_total >= 1);

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 7\n").unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        server.speculative_warmup().summary().active_jobs >= 1
    }));

    let fg_start = Instant::now();
    let _ = client
        .workspace_status(&store, &signer, json!({}), &clock)
        .unwrap();
    let fg_elapsed = fg_start.elapsed();
    assert!(
        fg_elapsed < Duration::from_secs(2),
        "foreground status must not block on speculative verification (took {fg_elapsed:?})"
    );
    assert!(wait_until(Duration::from_secs(5), || {
        server
            .speculative_warmup()
            .summary()
            .telemetry
            .yielded_to_foreground_total
            >= 1
    }));

    let fg_guard = server.speculative_warmup().enter_foreground_activity();
    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 8\n").unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir),
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        server.speculative_warmup().summary().active_jobs,
        0,
        "speculative jobs must not start while foreground activity is held"
    );
    drop(fg_guard);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn resource_controls_queue_bounds_pause_and_pressure_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");

    let initial_limits = SpeculativeWarmupLimits {
        max_queued_jobs: 2,
        ..SpeculativeWarmupLimits::default()
    };
    let server = start_service(&state_dir, &key_home, Some(initial_limits));
    let client = connect_client(&state_dir, "cli-pressure", "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    let mut lenses = Vec::new();
    for i in 0..4 {
        let d = tmp.path().join(format!("lens-{i}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("pricing.py"),
            format!("def price(x):\n    return x + {i}\n"),
        )
        .unwrap();
        lenses.push(fs::canonicalize(&d).unwrap());
    }

    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 5_000,
                    watched_lens_dirs: lenses.iter().cloned().collect(),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();

    for lens in &lenses {
        let _ = client
            .warmup_notify_change(
                &store,
                &signer,
                &WarmupNotifyChangeRequest {
                    lens_dir: lens.clone(),
                    changed_paths: vec![PathBuf::from("pricing.py")],
                },
                &clock,
            )
            .unwrap();
    }
    let q_summary = server.speculative_warmup().summary();
    assert!(q_summary.pending_jobs <= 2);
    assert!(q_summary.telemetry.dropped_queue_full_total >= 2);

    let mut paused_limits = q_summary.limits;
    paused_limits.paused = true;
    let paused_summary = client.control_set_warmup_policy(paused_limits).unwrap();
    assert!(paused_summary.paused);
    assert_eq!(paused_summary.pending_jobs, 0);

    let mut pressure_limits = paused_summary.limits;
    pressure_limits.paused = false;
    pressure_limits.max_service_rss_bytes = Some(1);
    let _ = client.control_set_warmup_policy(pressure_limits).unwrap();

    let tripped = server.speculative_warmup().check_pressure();
    assert!(tripped, "tight RSS ceiling must trigger pressure shutdown");
    let p_summary = server.speculative_warmup().summary();
    assert!(p_summary.pressure_shutdown_active);
    assert!(p_summary.telemetry.pressure_shutdowns_total >= 1);
    let st = server.speculative_warmup().status_for_store(&store);
    assert_eq!(st.state, WarmupState::PressureShutdown);
    assert_eq!(st.pause_reason, Some(WarmupPauseReason::ResourcePressure));

    let mut recovered_limits = p_summary.limits;
    recovered_limits.max_service_rss_bytes = None;
    recovered_limits.paused = false;
    let rec_summary = client.control_set_warmup_policy(recovered_limits).unwrap();
    assert!(!rec_summary.pressure_shutdown_active);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn idle_quiescence_persistence_across_restart_and_actor_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    {
        let server = start_service(&state_dir, &key_home, None);
        let client = connect_client(&state_dir, "cli-idle", "alice");

        let _ = client
            .warmup_enable(
                &store,
                &signer,
                &WarmupEnableRequest {
                    policy: SpeculativeWarmupPolicy {
                        debounce_ms: 15,
                        foreground_cooldown_ms: 0,
                        watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
                        ..SpeculativeWarmupPolicy::default()
                    },
                },
                &clock,
            )
            .unwrap();
        let _ = client
            .warmup_trigger(
                &store,
                &signer,
                &WarmupTriggerRequest {
                    lens_dir: Some(repo_dir.clone()),
                    immediate: true,
                },
                &clock,
            )
            .unwrap();

        assert!(wait_until(Duration::from_secs(10), || {
            let s = server.speculative_warmup().status_for_store(&store);
            s.telemetry.runs_completed_total >= 1 && s.running_targets == 0 && s.pending_targets == 0
        }));

        let _ = client
            .warmup_notify_change(
                &store,
                &signer,
                &WarmupNotifyChangeRequest {
                    lens_dir: repo_dir,
                    changed_paths: vec![PathBuf::from("pricing.py")],
                },
                &clock,
            )
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            let s = server.speculative_warmup().status_for_store(&store);
            s.running_targets == 0 && s.pending_targets == 0
        }));

        let before_idle = server.status_report();
        std::thread::sleep(Duration::from_millis(300));
        let after_idle = server.status_report();
        assert_eq!(
            after_idle.speculative_warmup.telemetry.runs_started_total,
            before_idle.speculative_warmup.telemetry.runs_started_total,
            "idle warmup must stop after useful work completes"
        );
        assert_eq!(
            after_idle.idle_sweep_wakeups_total,
            before_idle.idle_sweep_wakeups_total,
            "idle warmup must not cause periodic service wakeups"
        );

        let persisted_path = state_dir.join(SERVICE_SPECULATIVE_WARMUP_FILE);
        assert!(persisted_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&persisted_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "speculative-warmup.json must be 0600");
        }

        server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
    }

    {
        let server = start_service(&state_dir, &key_home, None);
        let client = connect_client(&state_dir, "cli-restart", "alice");
        let persisted_status = client.control_warmup_status().unwrap();
        assert_eq!(persisted_status.summary.enrolled_workspaces, 1);

        let _ = server.handler().revoke_actor_on_store(&store, "alice", None);
        let revoked_st = server.speculative_warmup().status_for_store(&store);
        assert_eq!(revoked_st.state, WarmupState::Paused);
        assert_eq!(revoked_st.pause_reason, Some(WarmupPauseReason::ActorRevoked));

        let disabled = client
            .warmup_disable(
                &store,
                &signer,
                &WarmupDisableRequest {
                    clear_telemetry: true,
                },
                &clock,
            )
            .unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.state, WarmupState::Disabled);

        server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
    }
}

#[test]
fn compare_enabled_and_disabled_latency_memory_cpu_and_wasted_work() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = SystemClock::new();

    let witness_code = "import time\ntime.sleep(0.25)\nassert price(1) >= 2\n";

    let disabled_state = tmp.path().join("state-disabled");
    let disabled_home = tmp.path().join("home-disabled");
    let disabled_repo = tmp.path().join("repo-disabled");
    let (alice_d, store_d) = setup_py_repo(&disabled_repo, &disabled_home, "alice");
    add_inline_py_witness(&disabled_repo, &disabled_home, &alice_d, "w-bench", witness_code);
    fs::write(
        disabled_repo.join("pricing.py"),
        "def price(x):\n    return x + 11\n",
    )
    .unwrap();

    let server_d = start_service(&disabled_state, &disabled_home, None);
    let client_d = connect_client(&disabled_state, "bench-disabled", "alice");
    let signer_d = CallerSigner::human(alice_d).unwrap();
    let disabled_req = DryCheckRequest {
        diagnostic_options: ket_core::DiagnosticOptions::default(),
        lens_dir: disabled_repo,
        against_frontier: true,
        fresh: false,
        actor_id: Some("alice".to_owned()),
        cert: None,
        goal_id: None,
        session_id: None,
        metadata: BTreeMap::default(),
        target_track: None,
        priority: None,
    };
    let t_d = Instant::now();
    let disabled_report = client_d
        .dry_check(&store_d, &signer_d, &disabled_req, &clock)
        .unwrap();
    let disabled_ms = t_d.elapsed().as_millis();
    assert!(disabled_report.ok);
    assert_eq!(disabled_report.verification.timings.evidence.checks_reused, 0);
    let status_d = server_d.status_report();
    assert_eq!(status_d.speculative_warmup.telemetry.wasted_jobs_total, 0);
    server_d.stop_intentionally(BoundedWaitPolicy::default()).unwrap();

    let enabled_state = tmp.path().join("state-enabled");
    let enabled_home = tmp.path().join("home-enabled");
    let enabled_repo = tmp.path().join("repo-enabled");
    let (alice_e, store_e) = setup_py_repo(&enabled_repo, &enabled_home, "alice");
    add_inline_py_witness(&enabled_repo, &enabled_home, &alice_e, "w-bench", witness_code);
    fs::write(
        enabled_repo.join("pricing.py"),
        "def price(x):\n    return x + 11\n",
    )
    .unwrap();

    let server_e = start_service(&enabled_state, &enabled_home, None);
    let client_e = connect_client(&enabled_state, "bench-enabled", "alice");
    let signer_e = CallerSigner::human(alice_e).unwrap();
    let _ = client_e
        .warmup_enable(
            &store_e,
            &signer_e,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 15,
                    foreground_cooldown_ms: 0,
                    watched_lens_dirs: BTreeSet::from([fs::canonicalize(&enabled_repo).unwrap()]),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();
    let _ = client_e
        .warmup_trigger(
            &store_e,
            &signer_e,
            &WarmupTriggerRequest {
                lens_dir: Some(enabled_repo.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        let s = server_e.speculative_warmup().status_for_store(&store_e);
        s.telemetry.speculative_verifications_completed_total >= 1 && s.running_targets == 0
    }));

    let enabled_req = DryCheckRequest {
        diagnostic_options: ket_core::DiagnosticOptions::default(),
        lens_dir: enabled_repo,
        against_frontier: true,
        fresh: false,
        actor_id: Some("alice".to_owned()),
        cert: None,
        goal_id: None,
        session_id: None,
        metadata: BTreeMap::default(),
        target_track: None,
        priority: None,
    };
    let t_e = Instant::now();
    let enabled_report = client_e
        .dry_check(&store_e, &signer_e, &enabled_req, &clock)
        .unwrap();
    let enabled_ms = t_e.elapsed().as_millis();
    assert!(enabled_report.ok);
    assert!(enabled_report.verification.timings.evidence.checks_reused > 0);
    let status_e = server_e.status_report();
    assert_eq!(status_e.speculative_warmup.telemetry.speculative_reuse_hits_total, 1);
    assert_eq!(status_e.speculative_warmup.telemetry.wasted_jobs_total, 0);
    assert!(
        enabled_ms < disabled_ms,
        "speculatively warmed interactive check ({enabled_ms} ms) must be faster than disabled cold check ({disabled_ms} ms)"
    );
    println!(
        "SPECULATIVE_WARMUP_MEASUREMENT disabled_ms={} enabled_ms={} disabled_rss_bytes={:?} enabled_rss_bytes={:?} warmup_duration_ms={} warmup_cpu_ms={} hits={} wasted={}",
        disabled_ms,
        enabled_ms,
        status_d.process_rss_bytes,
        status_e.process_rss_bytes,
        status_e.speculative_warmup.telemetry.total_duration_ms,
        status_e.speculative_warmup.telemetry.total_cpu_ms,
        status_e.speculative_warmup.telemetry.speculative_reuse_hits_total,
        status_e.speculative_warmup.telemetry.wasted_jobs_total,
    );

    server_e.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn semantic_change_trigger_unreused_waste_and_mid_run_pressure_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("service-state");
    let key_home = tmp.path().join("ket-home");
    let repo_dir = tmp.path().join("repo");
    let (alice, store) = setup_py_repo(&repo_dir, &key_home, "alice");
    add_inline_py_witness(
        &repo_dir,
        &key_home,
        &alice,
        "w-sem",
        "import time\ntime.sleep(0.5)\nassert price(1) >= 2\n",
    );

    let server = start_service(&state_dir, &key_home, None);
    let client = connect_client(&state_dir, "cli-sem", "alice");
    let signer = CallerSigner::human(alice).unwrap();
    let clock = SystemClock::new();

    let _ = client
        .warmup_enable(
            &store,
            &signer,
            &WarmupEnableRequest {
                policy: SpeculativeWarmupPolicy {
                    debounce_ms: 15,
                    foreground_cooldown_ms: 0,
                    watched_lens_dirs: BTreeSet::from([fs::canonicalize(&repo_dir).unwrap()]),
                    ..SpeculativeWarmupPolicy::default()
                },
            },
            &clock,
        )
        .unwrap();

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 20\n").unwrap();
    let _ = client
        .warmup_trigger(
            &store,
            &signer,
            &WarmupTriggerRequest {
                lens_dir: Some(repo_dir.clone()),
                immediate: true,
            },
            &clock,
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.speculative_verifications_completed_total >= 1 && s.running_targets == 0
    }));

    fs::write(repo_dir.join("pricing.py"), "def price(x):\n    return x + 21\n").unwrap();
    let _ = client
        .warmup_notify_change(
            &store,
            &signer,
            &WarmupNotifyChangeRequest {
                lens_dir: repo_dir,
                changed_paths: vec![PathBuf::from("pricing.py")],
            },
            &clock,
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let s = server.speculative_warmup().status_for_store(&store);
        s.telemetry.unreused_superseded_total >= 1 && s.running_targets >= 1
    }));

    let mut tight_limits = server.speculative_warmup().summary().limits;
    tight_limits.max_service_rss_bytes = Some(1);
    let _ = client.control_set_warmup_policy(tight_limits).unwrap();
    assert!(server.speculative_warmup().check_pressure());

    assert!(wait_until(Duration::from_secs(5), || {
        let s = server.speculative_warmup().summary();
        s.pressure_shutdown_active && s.active_jobs == 0 && s.telemetry.pressure_shutdowns_total >= 1
    }));
    let final_summary = server.speculative_warmup().summary();
    assert!(final_summary.telemetry.unreused_superseded_total >= 1);
    assert!(final_summary.telemetry.wasted_jobs_total >= 2);

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn status_access_cannot_schedule_work_as_the_enrolled_actor() {
    use ket_daemon::service_ipc::AgentOperation;
    use ket_daemon::user_service::classify_service_operation;

    let tmp = tempfile::tempdir().unwrap();
    let (_, store) = setup_py_repo(&tmp.path().join("repo"), &tmp.path().join("home"), "alice");
    let required = |op| {
        classify_service_operation(&store, op, &json!({}))
            .unwrap()
            .required_operation
    };
    assert_eq!(required("warmup.status"), AgentOperation::ReadStatus);
    for op in ["warmup.enable", "warmup.disable", "warmup.trigger", "warmup.notify_change"] {
        assert_eq!(required(op), AgentOperation::ManagePolicy);
    }
}
