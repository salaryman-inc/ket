//! Deterministic integration tests for `#506`: forwarding actual
//! [`ket_core::VerificationEvidenceSummary`] through daemon and per-user service landing
//! transports into [`ket_workspace::LensLandReport::evidence`] while keeping missing evidence
//! strictly `None`.

use ket_core::{
    CausalPatch, CheckDeterminismClass, EvidenceDecision, EvidenceOutcome, EvidenceReason,
    PatchCorrelation, VerificationEvidenceSummary,
};
use ket_crypto::{sign_patch, ShortLivedCert};
use ket_daemon::server::{DaemonClient, KetHttpDaemon, ManualClock};
use ket_daemon::service_ipc::{BoundedWaitPolicy, NegotiationOffer, ServiceModePolicy};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DiscoveryTrigger,
    DryCheckRequest, UserServiceBackend, UserServiceConfig, UserServiceServer,
};
use ket_daemon::workspace::land_human_lens_with_daemon;
use ket_workspace::{
    dry_check_human_lens, init_ket_workspace_in, land_human_lens_with_transport, open_human_lens,
    DaemonLandPrepareRequest, KetWorkspaceServer, LensLandOptions, LensPatchOutcome,
    LensPatchSubmission, McpProfile, WorkspaceSubmissionTransport,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

struct DaemonStopGuard {
    ket_bin: PathBuf,
    repo_root: PathBuf,
    home: PathBuf,
}

impl Drop for DaemonStopGuard {
    fn drop(&mut self) {
        let _ = ket_cmd(&self.ket_bin, &self.repo_root, &self.home)
            .args(["daemon", "stop"])
            .output();
    }
}

fn ket_cmd(ket_bin: &Path, cwd: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(ket_bin);
    cmd.current_dir(cwd)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_SERVICE_MODE")
        .env_remove("KET_PROXY_SERIALIZED");
    cmd
}

fn run_ket_ok(ket_bin: &Path, cwd: &Path, home: &Path, args: &[&str]) -> String {
    let output = ket_cmd(ket_bin, cwd, home).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ket {args:?} failed (status {:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run_ket_json(ket_bin: &Path, cwd: &Path, home: &Path, args: &[&str]) -> Value {
    let stdout = run_ket_ok(ket_bin, cwd, home, args);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("Invalid JSON from ket {args:?}: {e}; raw={stdout}"))
}

fn write_rust_fixture(root: &Path, revision: usize) {
    for i in 0..3 {
        let code = format!(
            "pub fn daemon_ev_fn_{i}(x: i32) -> i32 {{\n    x + {}\n}}\n",
            revision * 10 + i
        );
        fs::write(root.join(format!("m{i}.rs")), code).unwrap();
    }
}

#[test]
fn daemon_check_then_land_forwards_reused_verification_evidence() {
    let ket_bin = PathBuf::from(env!("CARGO_BIN_EXE_ket"));
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    write_rust_fixture(&repo, 0);

    run_ket_ok(&ket_bin, &repo, &home, &["init", "--actor", "daemon-dev"]);
    run_ket_ok(&ket_bin, &repo, &home, &["daemon", "start"]);
    let _guard = DaemonStopGuard {
        ket_bin: ket_bin.clone(),
        repo_root: repo.clone(),
        home: home.clone(),
    };
    assert!(
        repo.join(".ket/daemon.json").exists(),
        "ket daemon start must publish .ket/daemon.json"
    );

    write_rust_fixture(&repo, 1);
    let check_json = run_ket_json(&ket_bin, &repo, &home, &["--json", "check"]);
    assert_eq!(check_json["ok"], true, "{check_json}");
    assert!(
        check_json["verification"]["timings"]["evidence"]["checksExecuted"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "ket check must execute real verification checks: {check_json}"
    );

    let land_json = run_ket_json(
        &ket_bin,
        &repo,
        &home,
        &["--json", "land", "-m", "Daemon check->land evidence reuse"],
    );
    assert_eq!(land_json["ok"], true, "{land_json}");
    let evidence = &land_json["evidence"];
    assert!(
        evidence.is_object(),
        "daemon-backed ket land must forward VerificationEvidenceSummary: {land_json}"
    );
    assert!(
        evidence["checksReused"].as_u64().unwrap_or(0) > 0,
        "daemon-backed ket check -> ket land must report checksReused > 0: {land_json}"
    );
    assert_eq!(
        evidence["checksExecuted"].as_u64().unwrap_or(u64::MAX),
        0,
        "daemon-backed ket check -> ket land must not recompute already-verified checks: {land_json}"
    );
    let decisions = evidence["decisions"].as_array().unwrap();
    assert!(
        decisions.iter().any(|d| d["outcome"] == "reused"),
        "expected at least one reused evidence decision: {land_json}"
    );

    write_rust_fixture(&repo, 2);
    let fresh_land_json = run_ket_json(
        &ket_bin,
        &repo,
        &home,
        &["--json", "land", "--fresh", "-m", "Daemon fresh land"],
    );
    assert_eq!(fresh_land_json["ok"], true, "{fresh_land_json}");
    let fresh_ev = &fresh_land_json["evidence"];
    assert!(
        fresh_ev["checksExecuted"].as_u64().unwrap_or(0) > 0,
        "daemon-backed ket land --fresh must report checksExecuted > 0: {fresh_land_json}"
    );
    assert_eq!(
        fresh_ev["checksReused"].as_u64().unwrap_or(u64::MAX),
        0,
        "daemon-backed ket land --fresh must report checksReused == 0: {fresh_land_json}"
    );

    let noop_json = run_ket_json(
        &ket_bin,
        &repo,
        &home,
        &["--json", "land", "-m", "Daemon no-op land"],
    );
    assert_eq!(noop_json["ok"], true, "{noop_json}");
    assert!(
        noop_json["evidence"].is_null(),
        "no-op daemon land must omit evidence rather than inventing synthetic telemetry: {noop_json}"
    );
}

struct LegacyNoEvidenceTransport<'a> {
    inner: &'a DaemonClient,
}

impl WorkspaceSubmissionTransport for LegacyNoEvidenceTransport<'_> {
    fn land_signed_patch(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.inner.land_with_cert(patch, cert)
    }

    fn land_signed_patch_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.inner.land_with_options(patch, cert, fresh)
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        self.inner.call_tool(name, args)
    }
}

#[test]
fn daemon_transport_forwards_evidence_and_keeps_missing_evidence_honest() {
    let mut sample_ev = VerificationEvidenceSummary::default();
    sample_ev.record(EvidenceDecision {
        check_id: "typecheck:rs".to_owned(),
        class: CheckDeterminismClass::EnvironmentDependent,
        outcome: EvidenceOutcome::Reused,
        reason: EvidenceReason::CacheHitFull,
        actual_executed: false,
        detail: None,
    });

    let with_ev = LensPatchSubmission::new(
        LensPatchOutcome::Landed {
            patch_id: "p_1_dev".to_owned(),
            frontier: "F1".to_owned(),
        },
        Some(sample_ev.clone()),
    );
    let with_ev_json = serde_json::to_value(&with_ev).unwrap();
    assert_eq!(with_ev_json["outcome"], "landed");
    assert_eq!(with_ev_json["patchId"], "p_1_dev");
    assert_eq!(with_ev_json["evidence"]["checksReused"], 1);
    let back_to_outcome: LensPatchOutcome = serde_json::from_value(with_ev_json.clone()).unwrap();
    assert_eq!(back_to_outcome, with_ev.outcome);
    let roundtrip: LensPatchSubmission = serde_json::from_value(with_ev_json).unwrap();
    assert_eq!(roundtrip, with_ev);

    let empty_normalized = LensPatchSubmission::new(
        LensPatchOutcome::Landed {
            patch_id: "p_2_dev".to_owned(),
            frontier: "F2".to_owned(),
        },
        Some(VerificationEvidenceSummary::default()),
    );
    assert!(empty_normalized.evidence.is_none());
    let without_ev_json = serde_json::to_value(&empty_normalized).unwrap();
    assert!(without_ev_json.get("evidence").is_none());

    let legacy_wire: LensPatchSubmission = serde_json::from_value(json!({
        "outcome": "landed",
        "patchId": "p_legacy",
        "frontier": "F3",
    }))
    .unwrap();
    assert!(legacy_wire.evidence.is_none());

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    write_rust_fixture(&repo, 0);
    init_ket_workspace_in(&repo, "dev", Some(&home)).unwrap();

    let daemon_ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    let _daemon = KetHttpDaemon::start(Arc::new(Mutex::new(daemon_ws)), 0).unwrap();
    let client = DaemonClient::discover(&repo).unwrap().unwrap();

    let lens = tmp.path().join("lens");
    let mut local_ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    open_human_lens(&local_ws.registry, &local_ws.repo.graph, &lens, "F0").unwrap();
    write_rust_fixture(&lens, 1);
    let dry = dry_check_human_lens(&lens, &local_ws, Some("dev"), true).unwrap();
    assert!(dry.ok, "{dry:?}");

    let report = land_human_lens_with_daemon(
        &lens,
        &mut local_ws,
        "dev",
        "DaemonClient transport reuse",
        Some(&client),
    )
    .unwrap();
    assert!(report.ok, "{report:?}");
    let ev = report
        .evidence
        .as_ref()
        .expect("DaemonClient transport must forward VerificationEvidenceSummary");
    assert!(ev.checks_reused > 0, "expected reused checks: {ev:?}");
    assert_eq!(ev.checks_executed, 0, "expected zero recomputed checks: {ev:?}");

    write_rust_fixture(&lens, 2);
    let legacy_transport = LegacyNoEvidenceTransport { inner: &client };
    let legacy_report = land_human_lens_with_transport(
        &lens,
        &mut local_ws,
        "dev",
        "Legacy transport without evidence",
        Some(&legacy_transport),
        &LensLandOptions::default(),
    )
    .unwrap();
    assert!(legacy_report.ok, "{legacy_report:?}");
    assert!(
        legacy_report.evidence.is_none(),
        "transport omitting evidence must leave LensLandReport.evidence as None: {legacy_report:?}"
    );
}

#[test]
fn user_service_check_then_land_forwards_reused_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("key-home");
    let state_dir = tmp.path().join("user-state");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("single.rs"),
        "pub fn svc_fn(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .unwrap();
    let (_, _, human_key) = init_ket_workspace_in(&repo, "svc-dev", Some(&key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, &repo, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
    let store_id = resolve_local_store_identity(&repo).unwrap();
    drop(ws);

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let _server = UserServiceServer::start(cfg).unwrap();

    let client = match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        "cli-ev-test",
        "svc-dev",
        &NegotiationOffer::default_v1(),
        &*clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected user service backend"),
    };
    client
        .register_local_store(&repo, DiscoveryTrigger::Clone)
        .unwrap();
    let signer = CallerSigner::human(human_key.clone()).unwrap();

    fs::write(
        repo.join("single.rs"),
        "pub fn svc_fn(x: i32) -> i32 {\n    x + 2\n}\n",
    )
    .unwrap();
    let check_report = client
        .dry_check(
            &store_id,
            &signer,
            &DryCheckRequest {
                lens_dir: repo.clone(),
                against_frontier: true,
                fresh: false,
                actor_id: Some("svc-dev".to_owned()),
                cert: None,
                goal_id: None,
                session_id: None,
                metadata: BTreeMap::new(),
                target_track: None,
                priority: None,
                diagnostic_options: ket_core::DiagnosticOptions::default(),
            },
            &*clock,
        )
        .unwrap();
    assert!(check_report.ok, "{check_report:?}");

    let op_id = "op-svc-reuse-1";
    let prepared = client
        .prepare_lens_land(
            &store_id,
            &signer,
            &DaemonLandPrepareRequest {
                work_dir: repo,
                actor_id: "svc-dev".to_owned(),
                intent: "Service check->land evidence reuse".to_owned(),
                correlation: PatchCorrelation::default(),
                operation_id: Some(op_id.to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            &*clock,
        )
        .unwrap();
    let mut patch = prepared.batches[0].unsigned_patch.clone().unwrap();
    sign_patch(&mut patch, &human_key).unwrap();
    let submission = client
        .land_with_evidence(
            &store_id,
            &signer,
            op_id.to_owned(),
            &patch,
            None,
            false,
            &*clock,
        )
        .unwrap();
    assert!(
        matches!(submission.outcome, LensPatchOutcome::Landed { .. }),
        "{submission:?}"
    );
    let ev = submission
        .evidence
        .as_ref()
        .expect("per-user service land_with_evidence must forward VerificationEvidenceSummary");
    assert!(ev.checks_reused > 0, "expected reused checks: {ev:?}");
    assert_eq!(
        ev.checks_executed, 0,
        "expected zero recomputed checks after dry_check: {ev:?}"
    );
}
