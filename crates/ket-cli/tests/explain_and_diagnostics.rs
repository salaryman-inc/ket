//! End-to-end integration tests for Issue #428:
//! - `-v`/`--verbose`, `-vv`, and `--explain` CLI semantics and concise default output
//! - Interactions with `--quiet`, `--json`, and `--jsonl`
//! - Real provenance: changed/affected nodes, test selection paths, `#402` reuse & invalidation,
//!   conflict scope, resource constraints, safe remediation, and explicit uncertainty markers
//! - CLI and MCP parity across both standalone and per-user service execution modes
//! - Actor permission boundaries and redaction of paths, secrets, restricted dependencies, and identities
//! - Unchanged semantic decisions with diagnostics enabled
//! - Disabled diagnostic overhead measurement

use ket_core::{
    Contract, DiagnosticOptions, Edge, EdgeKind, NodeKind, SemanticGraph, SemanticNode,
    SharedExternalImports,
};
use ket_crypto::{
    sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, UserServiceBackend,
    UserServiceClient, UserServiceConfig, UserServiceServer,
};
use ket_daemon::SystemClock;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TestRepo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    state_dir: PathBuf,
}

impl TestRepo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let ket_home = tmp.path().join("ket-home");
        let state_dir = tmp.path().join("svc-state");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&ket_home).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(
            root.join("base.py"),
            "def tax_rate():\n    return 2\n",
        )
        .unwrap();
        fs::write(
            root.join("pricing.py"),
            "from base import tax_rate\n\ndef compute_total(x):\n    return x * tax_rate()\n",
        )
        .unwrap();
        fs::write(
            root.join("other.py"),
            "def helper(y):\n    return y + 1\n",
        )
        .unwrap();
        let repo = Self {
            _tmp: tmp,
            root,
            ket_home,
            state_dir,
        };
        repo.ok(&repo.root, &["init", "--actor", "alice"]);
        repo
    }

    fn cmd(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env("KET_SERVICE_STATE_DIR", &self.state_dir)
            .env("KET_SERVICE_MODE", "embedded")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_SERVER_ADMIN_TOKEN")
            .env_remove("KET_OIDC_TOKEN")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_WEBHOOK_SECRET")
            .args(args);
        cmd
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        self.cmd(cwd, args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn run_service(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut cmd = self.cmd(cwd, args);
        cmd.env("KET_SERVICE_MODE", "service");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} failed (code={:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new(&self.root, None, McpProfile::Full)
            .unwrap()
            .with_key_home(self.ket_home.clone())
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn issue_scoped_cert(
    ca_key: &ActorKeyPair,
    subject: &ActorKeyPair,
    allowed_modules: Vec<String>,
    allowed_read_modules: Vec<String>,
) -> ShortLivedCert {
    let now = unix_now_secs();
    let allowed_nodes = vec!["*".to_owned()];
    let scope = CertScope {
        allowed_modules,
        allowed_read_modules,
        allowed_secret_scopes: Vec::new(),
        can_land_lens: true,
        ..CertScope::default()
    };
    sign_cert(
        ca_key,
        ShortLivedCert {
            cert_id: format!("cert-{}", subject.actor_id),
            actor_id: subject.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: subject.public_key_b64.clone(),
            allowed_nodes,
            scope: Some(scope),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap()
}

fn connect_service(state_dir: &Path, store: &Path, caller_id: &str) -> (UserServiceClient, CanonicalStoreIdentity) {
    let store_id = resolve_local_store_identity(store).unwrap();
    let clock = SystemClock::new();
    let client = match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        "test-428-client",
        caller_id,
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected live per-user service"),
    };
    (client, store_id)
}

#[test]
fn cli_flags_output_modes_and_quiet_json_jsonl_interactions() {
    let repo = TestRepo::new();

    let normal = repo.run(&repo.root, &["check"]);
    assert_eq!(normal.status.code(), Some(0));
    let normal_stdout = String::from_utf8(normal.stdout).unwrap();
    let normal_stderr = String::from_utf8(normal.stderr).unwrap();
    assert!(normal_stdout.contains("Checked"), "{normal_stdout}");
    assert!(!normal_stdout.contains("Explanation"), "{normal_stdout}");
    assert!(normal_stderr.is_empty(), "{normal_stderr}");

    let normal_json = repo.run(&repo.root, &["check", "--json"]);
    assert_eq!(normal_json.status.code(), Some(0));
    assert!(normal_json.stderr.is_empty());
    let normal_doc: Value = serde_json::from_slice(&normal_json.stdout).unwrap();
    assert!(normal_doc.get("explanation").is_none());
    assert!(normal_doc.get("diagnostics").is_none());

    let verbose = repo.run(&repo.root, &["check", "-v"]);
    assert_eq!(verbose.status.code(), Some(0));
    let v_stdout = String::from_utf8(verbose.stdout).unwrap();
    let v_stderr = String::from_utf8(verbose.stderr).unwrap();
    assert_eq!(v_stdout, normal_stdout, "-v must keep stdout identical");
    assert!(v_stderr.contains("[verbose]"), "{v_stderr}");
    assert!(v_stderr.contains("timings:"), "{v_stderr}");
    assert!(!v_stderr.contains("[diagnostic]"), "{v_stderr}");

    let verbose_json = repo.run(&repo.root, &["check", "--json", "-v"]);
    assert_eq!(verbose_json.status.code(), Some(0));
    assert!(verbose_json.stderr.is_empty());
    let vj: Value = serde_json::from_slice(&verbose_json.stdout).unwrap();
    assert_eq!(vj["diagnostics"]["level"], "verbose");
    assert!(vj["diagnostics"].get("deep").is_none());
    assert!(vj.get("explanation").is_none());

    let diag_vv = repo.run(&repo.root, &["check", "-vv"]);
    assert_eq!(diag_vv.status.code(), Some(0));
    let diag_stderr = String::from_utf8(diag_vv.stderr).unwrap();
    assert!(diag_stderr.contains("[diagnostic]"), "{diag_stderr}");

    let diag_json = repo.run(&repo.root, &["check", "--json", "-vv"]);
    assert_eq!(diag_json.status.code(), Some(0));
    assert!(diag_json.stderr.is_empty());
    let vvj: Value = serde_json::from_slice(&diag_json.stdout).unwrap();
    assert_eq!(vvj["diagnostics"]["level"], "diagnostic");
    assert_eq!(vvj["diagnostics"]["deep"]["redactionApplied"], true);
    assert!(vvj["diagnostics"]["deep"]["workspaceState"]["frontier"].is_string());

    let explain = repo.run(&repo.root, &["check", "--explain"]);
    assert_eq!(explain.status.code(), Some(0));
    let exp_stdout = String::from_utf8(explain.stdout).unwrap();
    assert!(exp_stdout.contains("Explanation (check"), "{exp_stdout}");
    assert!(explain.stderr.is_empty());

    let quiet_verbose = repo.run(&repo.root, &["check", "-q", "-v", "--json"]);
    assert_eq!(quiet_verbose.status.code(), Some(2));
    assert!(quiet_verbose.stdout.is_empty());
    let qv_err: Value = serde_json::from_slice(&quiet_verbose.stderr).unwrap();
    assert_eq!(qv_err["error"]["code"], "E_INVALID_INVOCATION");

    let quiet_explain = repo.run(&repo.root, &["check", "-q", "--explain"]);
    assert_eq!(quiet_explain.status.code(), Some(0));
    let qe_stdout = String::from_utf8(quiet_explain.stdout).unwrap();
    assert!(!qe_stdout.contains("Checked "), "quiet should suppress routine banner: {qe_stdout}");
    assert!(qe_stdout.contains("Explanation (check"), "{qe_stdout}");

    let log_jsonl = repo.run(&repo.root, &["log", "--jsonl", "-v", "--explain"]);
    assert_eq!(log_jsonl.status.code(), Some(0));
    assert!(log_jsonl.stderr.is_empty());
    let lines: Vec<Value> = String::from_utf8(log_jsonl.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("each --jsonl line must be valid JSON"))
        .collect();
    assert!(lines.iter().any(|v| v["type"] == "summary"), "{lines:?}");
    assert!(lines.iter().any(|v| v["type"] == "explanation"), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|v| v["type"] == "diagnostic" && v["level"] == "verbose"),
        "{lines:?}"
    );

    let doc_jsonl = repo.run(&repo.root, &["doctor", "--jsonl", "-vv", "--explain"]);
    assert_eq!(doc_jsonl.status.code(), Some(0));
    let doc_lines: Vec<Value> = String::from_utf8(doc_jsonl.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid doctor --jsonl line"))
        .collect();
    assert!(doc_lines.iter().any(|v| v["type"] == "explanation"));
    assert!(doc_lines
        .iter()
        .any(|v| v["type"] == "diagnostic" && v["level"] == "diagnostic"));
}

#[test]
fn real_provenance_changed_affected_test_selection_reuse_and_invalidation() {
    let repo = TestRepo::new();

    {
        let mut ws = repo.server();
        let alice_key = ws.local_signer().unwrap();
        let total_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.module == "pricing" && n.name == "compute_total")
            .unwrap()
            .id
            .clone();
        let helper_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.module == "other" && n.name == "helper")
            .unwrap()
            .id
            .clone();
        let mut land_args = json!({
            "actorId": alice_key.actor_id,
            "module": "pricing",
            "symbol": "compute_total",
            "language": "py",
            "code": "from base import tax_rate\n\ndef compute_total(x):\n    return x * tax_rate()\n",
            "intent": "Register witnesses for pricing and other",
            "witnesses": [
                {
                    "id": "w_total",
                    "description": "verify compute_total",
                    "code": "from pricing import compute_total\nassert compute_total(3) > 0\n",
                    "targetNodes": [total_id],
                },
                {
                    "id": "w_other",
                    "description": "verify helper",
                    "code": "from other import helper\nassert helper(1) == 2\n",
                    "targetNodes": [helper_id],
                }
            ],
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_land", &land_args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        land_args["prepareOnly"] = json!(false);
        land_args["clientSignature"] = json!(sign_patch(&mut patch, &alice_key).unwrap());
        let landed = ws.call_tool("ket_land", &land_args).unwrap();
        assert_eq!(landed["ok"], true, "{landed}");
        ws.persist_all().unwrap();
    }
    repo.ok(&repo.root, &["sync"]);

    fs::write(
        repo.root.join("base.py"),
        "def tax_rate():\n    return 3\n",
    )
    .unwrap();

    let first = repo.run(
        &repo.root,
        &["check", "--explain", "-vv", "--json", "--unsafe-unsandboxed-witnesses"],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&first.stderr));
    let first_doc: Value = serde_json::from_slice(&first.stdout).unwrap();
    let exp1 = &first_doc["explanation"];
    assert_eq!(exp1["operation"], "check");
    assert!(
        exp1["changedNodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["symbol"] == "base::tax_rate"),
        "expected base::tax_rate in changedNodes: {exp1}"
    );
    let affected = exp1["affectedNodes"]
        .as_array()
        .unwrap_or_else(|| panic!("expected affectedNodes in explanation: {exp1}"));
    let pricing_aff = affected
        .iter()
        .find(|n| n["symbol"] == "pricing::compute_total")
        .unwrap_or_else(|| panic!("expected pricing::compute_total in affectedNodes: {exp1}"));
    assert_eq!(pricing_aff["causedBySymbol"], "base::tax_rate");
    assert!(
        pricing_aff["viaPath"].as_array().unwrap().len() >= 2,
        "expected dependency chain in viaPath: {pricing_aff}"
    );

    let test_sel = exp1["testSelection"]
        .as_array()
        .unwrap_or_else(|| panic!("expected testSelection in explanation: {exp1}"));
    let total_sel = test_sel
        .iter()
        .find(|t| t["witnessId"] == "w_total")
        .unwrap_or_else(|| panic!("expected w_total in testSelection: {exp1}"));
    assert_eq!(total_sel["reason"], "reverse_dependency_path");
    assert_eq!(total_sel["status"], "executed_passed");
    assert!(
        total_sel["paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_array().unwrap().last().and_then(Value::as_str) == Some("w_total")),
        "expected selection path ending at w_total: {total_sel}"
    );
    let other_sel = test_sel
        .iter()
        .find(|t| t["witnessId"] == "w_other")
        .unwrap_or_else(|| panic!("expected skipped w_other in testSelection: {exp1}"));
    assert_eq!(other_sel["status"], "skipped");
    assert_eq!(other_sel["reason"], "outside_affected_cone_skipped");

    assert!(
        exp1["reuseAndInvalidation"]["checksExecuted"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "first run must execute checks: {exp1}"
    );
    assert!(first_doc["diagnostics"]["deep"]["sandbox"].is_object());

    let second = repo.run(
        &repo.root,
        &["check", "--explain", "-v", "--json", "--unsafe-unsandboxed-witnesses"],
    );
    assert_eq!(second.status.code(), Some(0));
    let second_doc: Value = serde_json::from_slice(&second.stdout).unwrap();
    let ev2 = &second_doc["explanation"]["reuseAndInvalidation"];
    assert!(
        ev2["checksReused"].as_u64().unwrap_or(0) >= 1
            || ev2["cacheHits"].as_u64().unwrap_or(0) >= 1,
        "second identical check should report reuse: {ev2}"
    );

    let fresh = repo.run(
        &repo.root,
        &[
            "check",
            "--fresh",
            "--explain",
            "-v",
            "--json",
            "--unsafe-unsandboxed-witnesses",
        ],
    );
    assert_eq!(fresh.status.code(), Some(0));
    let fresh_doc: Value = serde_json::from_slice(&fresh.stdout).unwrap();
    let ev_fresh = &fresh_doc["explanation"]["reuseAndInvalidation"];
    assert_eq!(ev_fresh["freshBypass"], true);
    assert!(
        ev_fresh["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["reason"] == "fresh_bypass"),
        "expected fresh_bypass reason: {ev_fresh}"
    );

    let land = repo.run(
        &repo.root,
        &[
            "land",
            "-m",
            "Update tax_rate",
            "--explain",
            "-v",
            "--json",
            "--unsafe-unsandboxed-witnesses",
        ],
    );
    assert_eq!(land.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&land.stderr));
    let land_doc: Value = serde_json::from_slice(&land.stdout).unwrap();
    assert_eq!(land_doc["ok"], true);
    assert!(land_doc["explanation"]["changedNodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["symbol"] == "base::tax_rate"));
    assert_eq!(land_doc["diagnostics"]["level"], "verbose");
}

#[test]
fn conflict_scope_and_explicit_uncertainties_without_inventing_causes() {
    let repo = TestRepo::new();

    {
        let mut ws = repo.server();
        let bob = ActorKeyPair::generate("bob").unwrap();
        let carol = ActorKeyPair::generate("carol").unwrap();
        for kp in [&bob, &carol] {
            ws.register_public_key_agent(
                &kp.actor_id,
                &kp.public_key_b64,
                CapabilityPolicy::default(),
            );
        }
        let base_f = ws.repo.frontier_id();
        for (kp, val) in [(&bob, 4), (&carol, 7)] {
            let mut args = json!({
                "actorId": kp.actor_id,
                "module": "base",
                "symbol": "tax_rate",
                "language": "py",
                "baseFrontier": base_f,
                "code": format!("def tax_rate():\n    return {val}\n"),
                "prepareOnly": true,
            });
            let prep = ws.call_tool("ket_land", &args).unwrap();
            assert_eq!(prep["ok"], true, "{prep}");
            let mut patch: ket_core::CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
            args["prepareOnly"] = json!(false);
            args["clientSignature"] = json!(sign_patch(&mut patch, kp).unwrap());
            let _ = ws.call_tool("ket_land", &args).unwrap();
        }
        ws.persist_all().unwrap();
    }

    let status_out = repo.run(&repo.root, &["status", "--explain", "--json"]);
    assert_eq!(status_out.status.code(), Some(0));
    let status_doc: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_doc["explanation"]["outcome"], "blocked_conflict");
    let conflicts = status_doc["explanation"]["conflictScope"].as_array().unwrap();
    assert!(
        conflicts
            .iter()
            .any(|c| c["kind"] == "superposition" && c["symbol"] == "base::tax_rate" && c["variantCount"] == 2),
        "expected superposition conflict scope: {status_doc}"
    );
    assert!(
        !status_doc["explanation"]["remediation"].as_array().unwrap().is_empty(),
        "expected safe remediation hints: {status_doc}"
    );

    let local_check = repo.run(&repo.root, &["check", "--local", "--explain", "--json"]);
    assert_eq!(local_check.status.code(), Some(0));
    let local_doc: Value = serde_json::from_slice(&local_check.stdout).unwrap();
    assert!(
        local_doc["explanation"]["uncertainties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["code"] == "local_only_scope"),
        "expected local_only_scope uncertainty: {local_doc}"
    );

    let non_ws_dir = tempfile::tempdir().unwrap();
    fs::write(non_ws_dir.path().join("solo.py"), "def ok():\n    return 1\n").unwrap();
    let non_ws_out = repo.run(non_ws_dir.path(), &["check", "--explain", "--json"]);
    assert_eq!(non_ws_out.status.code(), Some(0));
    let non_ws_doc: Value = serde_json::from_slice(&non_ws_out.stdout).unwrap();
    assert!(
        non_ws_doc["explanation"]["uncertainties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["code"] == "no_semantic_workspace"),
        "expected no_semantic_workspace uncertainty: {non_ws_doc}"
    );
}

#[test]
fn cli_and_mcp_parity_across_standalone_and_per_user_service() {
    let repo = TestRepo::new();
    let alice_key = repo.server().local_signer().unwrap();

    fs::write(
        repo.root.join("base.py"),
        "def tax_rate():\n    return 5\n",
    )
    .unwrap();

    let cli_standalone = repo.run(&repo.root, &["check", "--explain", "-vv", "--json"]);
    assert_eq!(cli_standalone.status.code(), Some(0));
    let cli_sa_doc: Value = serde_json::from_slice(&cli_standalone.stdout).unwrap();

    let mut ws_sa = repo.server();
    let mcp_sa = ws_sa
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "base",
                "symbol": "tax_rate",
                "language": "py",
                "code": "def tax_rate():\n    return 5\n",
                "explain": true,
                "verbosity": "diagnostic",
            }),
        )
        .unwrap();
    assert_eq!(mcp_sa["ok"], true, "{mcp_sa}");
    assert_eq!(mcp_sa["diagnostics"]["executionMode"], "standalone");
    assert_eq!(mcp_sa["diagnostics"]["level"], "diagnostic");
    assert!(mcp_sa["explanation"]["changedNodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["symbol"] == "base::tax_rate"));
    drop(ws_sa);

    let svc_cfg = UserServiceConfig::new(repo.state_dir.clone());
    let _service = UserServiceServer::start(svc_cfg).unwrap();

    let cli_service = repo.run_service(&repo.root, &["check", "--explain", "-vv", "--json"]);
    assert_eq!(
        cli_service.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cli_service.stderr)
    );
    let cli_svc_doc: Value = serde_json::from_slice(&cli_service.stdout).unwrap();
    assert_eq!(cli_sa_doc["ok"], cli_svc_doc["ok"]);
    assert_eq!(
        cli_sa_doc["explanation"]["changedNodes"],
        cli_svc_doc["explanation"]["changedNodes"]
    );
    assert_eq!(
        cli_sa_doc["explanation"]["affectedNodes"],
        cli_svc_doc["explanation"]["affectedNodes"]
    );
    assert_eq!(cli_svc_doc["diagnostics"]["executionMode"], "per_user_service");
    assert!(
        cli_svc_doc["diagnostics"]["deep"]["serviceDiagnostics"].is_object(),
        "expected caller-scoped serviceDiagnostics on -vv: {cli_svc_doc}"
    );

    let status_svc = repo.run_service(&repo.root, &["status", "--explain", "-vv", "--json"]);
    assert_eq!(status_svc.status.code(), Some(0));
    let status_svc_doc: Value = serde_json::from_slice(&status_svc.stdout).unwrap();
    assert_eq!(status_svc_doc["diagnostics"]["executionMode"], "per_user_service");
    assert!(status_svc_doc["diagnostics"]["deep"]["serviceDiagnostics"].is_object());

    let (svc_client, store_id) = connect_service(&repo.state_dir, &repo.root, "alice");
    let caller = CallerSigner::human(alice_key).unwrap();
    let clock = SystemClock::new();

    let mcp_svc = svc_client
        .call_tool(
            &store_id,
            &caller,
            None,
            "ket_check",
            json!({
                "actorId": "alice",
                "module": "base",
                "symbol": "tax_rate",
                "language": "py",
                "code": "def tax_rate():\n    return 5\n",
                "explain": true,
                "verbosity": "diagnostic",
            }),
            &clock,
        )
        .unwrap();
    assert_eq!(mcp_svc["ok"], mcp_sa["ok"]);
    assert_eq!(
        mcp_svc["explanation"]["changedNodes"],
        mcp_sa["explanation"]["changedNodes"]
    );
    assert_eq!(
        mcp_svc["explanation"]["affectedNodes"],
        mcp_sa["explanation"]["affectedNodes"]
    );
    assert_eq!(mcp_svc["diagnostics"]["executionMode"], "service_mcp");
    assert!(
        mcp_svc["diagnostics"]["deep"]["serviceDiagnostics"].is_object(),
        "expected serviceDiagnostics on service MCP -vv: {mcp_svc}"
    );

    let mcp_rpc_resp = svc_client
        .call_mcp_rpc(
            &store_id,
            &caller,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "ket_status",
                    "arguments": {
                        "explain": true,
                        "verbose": true
                    }
                }
            }),
            &clock,
        )
        .unwrap();
    let rpc_inner: Value = serde_json::from_str(
        mcp_rpc_resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rpc_inner["diagnostics"]["executionMode"], "service_mcp");
    assert_eq!(rpc_inner["diagnostics"]["level"], "verbose");
    assert_eq!(rpc_inner["explanation"]["operation"], "ket_status");

    let land_svc = repo.run_service(&repo.root, &["land", "-m", "Land via service", "--explain", "-vv", "--json"]);
    assert_eq!(
        land_svc.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&land_svc.stderr)
    );
    let land_svc_doc: Value = serde_json::from_slice(&land_svc.stdout).unwrap();
    assert_eq!(land_svc_doc["ok"], true);
    assert_eq!(land_svc_doc["diagnostics"]["executionMode"], "per_user_service");
    assert_eq!(land_svc_doc["explanation"]["outcome"], "landed");
}

#[test]
fn permission_boundaries_and_redaction_cli_and_mcp_both_modes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("restricted-repo");
    let ket_home = tmp.path().join("ket-home");
    let state_dir = tmp.path().join("svc-state");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&ket_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        root.join("public.py"),
        "def render(v):\n    return v + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("vault.py"),
        "from public import render\n\ndef secret_vault_calc(x):\n    return render(x) * 99\n",
    )
    .unwrap();

    let init_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&root)
        .env("KET_HOME", &ket_home)
        .env("KET_SERVICE_MODE", "embedded")
        .args(["init", "--actor", "admin"])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(ket_home.clone());
    let admin_key = ws.local_signer().unwrap();
    let public_agent = ActorKeyPair::generate("public-agent").unwrap();
    let vault_agent = ActorKeyPair::generate("vault-agent").unwrap();
    ws.register_public_key_agent(
        &public_agent.actor_id,
        &public_agent.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["public".into()],
            allowed_secret_scopes: Vec::new(),
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        &vault_agent.actor_id,
        &vault_agent.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["vault".into()],
            allowed_secret_scopes: Vec::new(),
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    let public_cert = issue_scoped_cert(
        &admin_key,
        &public_agent,
        vec!["public".into()],
        vec!["public".into()],
    );
    ws.add_trusted_ca(&admin_key.public_only());
    ws.persist_all().unwrap();

    let sa_resp = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": public_agent.actor_id,
                "cert": public_cert,
                "module": "public",
                "symbol": "render",
                "language": "py",
                "code": "def render(v):\n    return v + 2\n",
                "explain": true,
                "verbosity": "diagnostic",
            }),
        )
        .unwrap();
    assert_eq!(sa_resp["ok"], true, "{sa_resp}");
    let sa_serialized = serde_json::to_string(&sa_resp).unwrap();
    assert!(
        !sa_serialized.contains("secret_vault_calc"),
        "restricted dependent symbol leaked in standalone MCP explain: {sa_serialized}"
    );
    assert!(
        !sa_serialized.contains("vault.py"),
        "restricted file path leaked in standalone MCP explain: {sa_serialized}"
    );
    assert_eq!(sa_resp["explanation"]["restrictedScopeApplied"], true);
    assert!(
        sa_resp["explanation"]["uncertainties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["code"] == "restricted_dependency_boundary"),
        "expected restricted_dependency_boundary uncertainty: {sa_resp}"
    );

    let denied_sa = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": public_agent.actor_id,
                "cert": public_cert,
                "module": "vault",
                "explain": true,
                "verbose": true,
            }),
        )
        .unwrap();
    assert_eq!(denied_sa["ok"], false);
    assert_eq!(denied_sa["explanation"]["outcome"], "blocked_policy");
    drop(ws);

    let svc_cfg = UserServiceConfig::new(state_dir.clone());
    let _service = UserServiceServer::start(svc_cfg).unwrap();
    let (svc_client, store_id) = connect_service(&state_dir, &root, &public_agent.actor_id);
    let public_signer = CallerSigner::agent(public_agent.clone(), public_cert.clone()).unwrap();
    let clock = SystemClock::new();

    let svc_resp = svc_client
        .call_tool(
            &store_id,
            &public_signer,
            None,
            "ket_check",
            json!({
                "actorId": public_agent.actor_id,
                "cert": public_cert,
                "module": "public",
                "symbol": "render",
                "language": "py",
                "code": "def render(v):\n    return v + 2\n",
                "explain": true,
                "verbosity": "diagnostic",
            }),
            &clock,
        )
        .unwrap();
    assert_eq!(svc_resp["ok"], true, "{svc_resp}");
    let svc_serialized = serde_json::to_string(&svc_resp).unwrap();
    assert!(
        !svc_serialized.contains("secret_vault_calc"),
        "restricted dependent symbol leaked in service MCP explain: {svc_serialized}"
    );
    assert!(
        !svc_serialized.contains("vault.py"),
        "restricted file path leaked in service MCP explain: {svc_serialized}"
    );
    assert_eq!(svc_resp["explanation"]["restrictedScopeApplied"], true);
    assert_eq!(svc_resp["diagnostics"]["executionMode"], "service_mcp");

    let denied_svc = svc_client.call_tool(
        &store_id,
        &public_signer,
        None,
        "ket_check",
        json!({
            "actorId": public_agent.actor_id,
            "cert": public_cert,
            "module": "vault",
            "explain": true,
            "verbose": true,
        }),
        &clock,
    );
    assert!(denied_svc.is_err(), "expected service scope enforcement denial");

    let secret_token = "ket_tok_super_secret_428_xyz";
    let err_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&root)
        .env("KET_HOME", &ket_home)
        .env("KET_SERVICE_MODE", "embedded")
        .env("KET_REMOTE_TOKEN", secret_token)
        .args([
            "sync",
            "--remote",
            &format!("http://127.0.0.1:1/v1/repos/acme/app#token={secret_token}"),
            "--explain",
            "-vv",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(7));
    assert!(err_out.stdout.is_empty());
    let err_str = String::from_utf8(err_out.stderr).unwrap();
    assert!(!err_str.contains(secret_token), "secret leaked in --explain -vv error: {err_str}");
    assert!(err_str.contains("<REDACTED:secret>"), "{err_str}");
    let err_doc: Value = serde_json::from_str(&err_str).unwrap();
    assert!(err_doc["explanation"].is_object());
    assert!(err_doc["diagnostics"].is_object());
}

#[test]
fn unchanged_decisions_with_diagnostics_enabled() {
    let repo = TestRepo::new();

    fs::write(
        repo.root.join("base.py"),
        "def tax_rate():\n    return 9\n",
    )
    .unwrap();
    let pass_off = repo.run(&repo.root, &["check", "--json"]);
    let pass_on = repo.run(&repo.root, &["check", "--json", "-vv", "--explain"]);
    assert_eq!(pass_off.status.code(), pass_on.status.code());
    let p_off: Value = serde_json::from_slice(&pass_off.stdout).unwrap();
    let p_on: Value = serde_json::from_slice(&pass_on.stdout).unwrap();
    assert_eq!(p_off["ok"], p_on["ok"]);
    assert_eq!(p_off["status"], p_on["status"]);
    assert_eq!(p_off["frontier"], p_on["frontier"]);
    assert_eq!(p_off["verification"]["ok"], p_on["verification"]["ok"]);
    assert_eq!(p_off["verification"]["typeErrors"], p_on["verification"]["typeErrors"]);

    fs::write(
        repo.root.join("base.py"),
        "def tax_rate():\n    return (\n",
    )
    .unwrap();
    let fail_off = repo.run(&repo.root, &["check", "--json"]);
    let fail_on = repo.run(&repo.root, &["check", "--json", "-vv", "--explain"]);
    assert_eq!(fail_off.status.code(), Some(3));
    assert_eq!(fail_off.status.code(), fail_on.status.code());
    let f_off: Value = serde_json::from_slice(&fail_off.stdout).unwrap();
    let f_on: Value = serde_json::from_slice(&fail_on.stdout).unwrap();
    assert_eq!(f_off["ok"], f_on["ok"]);
    assert_eq!(f_off["errorCode"], f_on["errorCode"]);
    assert_eq!(f_off["exitCode"], f_on["exitCode"]);
    assert_eq!(f_off["verification"]["ok"], f_on["verification"]["ok"]);
    assert_eq!(f_off["verification"]["typeErrors"], f_on["verification"]["typeErrors"]);
    assert_eq!(f_on["explanation"]["outcome"], "blocked_verification");

    let mut ws = repo.server();
    let mcp_off = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "base",
                "symbol": "tax_rate",
                "language": "py",
                "code": "def tax_rate():\n    return 11\n",
            }),
        )
        .unwrap();
    let mcp_on = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "base",
                "symbol": "tax_rate",
                "language": "py",
                "code": "def tax_rate():\n    return 11\n",
                "explain": true,
                "verbosity": "diagnostic",
            }),
        )
        .unwrap();
    assert_eq!(mcp_off["ok"], mcp_on["ok"]);
    assert_eq!(mcp_off["frontier"], mcp_on["frontier"]);
    assert_eq!(mcp_off["verification"]["ok"], mcp_on["verification"]["ok"]);
    assert!(mcp_off.get("explanation").is_none());
    assert!(mcp_off.get("diagnostics").is_none());
    assert!(mcp_on.get("explanation").is_some());
    assert!(mcp_on.get("diagnostics").is_some());
}

#[test]
fn measure_disabled_diagnostic_overhead() {
    let mut graph = SemanticGraph::new(Vec::new());
    let node_count = 120usize;
    for i in 0..node_count {
        let mut edges = Vec::new();
        if i > 0 {
            edges.push(Edge {
                to: format!("n_{}", i - 1).into(),
                kind: EdgeKind::Calls,
            });
        }
        graph.upsert_node(SemanticNode {
            id: format!("n_{i}"),
            module: format!("mod_{}", i / 10).into(),
            name: format!("fn_{i}"),
            kind: NodeKind::Function,
            language: "py".into(),
            file_path: Some(format!("mod_{}.py", i / 10).into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("def fn_{i}()"),
                behavior_tags: Vec::new(),
                signature_spans: Vec::new(),
            },
            body: format!("def fn_{i}():\n    return {i}\n"),
            edges,
            external_imports: SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: false,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }
    let seeds: BTreeSet<String> = std::iter::once("n_0".to_owned()).collect();

    let iters = 300usize;
    let t_disabled = Instant::now();
    for _ in 0..iters {
        let opts = DiagnosticOptions::default();
        assert!(opts.is_disabled());
        let cone = graph.dirty_cone(&seeds);
        assert_eq!(cone.len(), node_count);
    }
    let disabled_cone_us = t_disabled.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t_enabled = Instant::now();
    for _ in 0..iters {
        let paths = graph.dirty_cone_with_paths(&seeds, 8);
        assert_eq!(paths.len(), node_count);
    }
    let enabled_cone_us = t_enabled.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let empty_args = json!({});
    let parse_iters = 50_000usize;
    let t_parse = Instant::now();
    for _ in 0..parse_iters {
        let opts = DiagnosticOptions::from_mcp_args(&empty_args).unwrap();
        assert!(opts.is_disabled());
    }
    let disabled_parse_ns = t_parse.elapsed().as_secs_f64() * 1e9 / parse_iters as f64;

    let repo = TestRepo::new();
    let mut ws = repo.server();
    let status_iters = 40usize;
    let t_status_off = Instant::now();
    for _ in 0..status_iters {
        let v = ws.call_tool("ket_status", &json!({})).unwrap();
        assert!(v.get("explanation").is_none());
        assert!(v.get("diagnostics").is_none());
    }
    let status_disabled_us = t_status_off.elapsed().as_secs_f64() * 1e6 / status_iters as f64;

    let t_status_on = Instant::now();
    for _ in 0..status_iters {
        let v = ws
            .call_tool(
                "ket_status",
                &json!({"explain": true, "verbosity": "diagnostic"}),
            )
            .unwrap();
        assert!(v.get("explanation").is_some());
        assert!(v.get("diagnostics").is_some());
    }
    let status_enabled_us = t_status_on.elapsed().as_secs_f64() * 1e6 / status_iters as f64;

    println!(
        "DISABLED_OVERHEAD_MEASUREMENT: dirty_cone_disabled_us={disabled_cone_us:.2} dirty_cone_with_paths_enabled_us={enabled_cone_us:.2} parse_empty_mcp_args_ns={disabled_parse_ns:.2} ket_status_disabled_us={status_disabled_us:.2} ket_status_enabled_us={status_enabled_us:.2}"
    );
    assert!(
        disabled_parse_ns < 5_000.0,
        "disabled MCP arg check must stay sub-5us, got {disabled_parse_ns:.2}ns"
    );
}
