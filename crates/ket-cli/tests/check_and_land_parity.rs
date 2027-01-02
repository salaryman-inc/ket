//! End-to-end CLI parity tests for Issue #401: shared candidate preparation/verification
//! between `ket check` and `ket land`, `--local` / `--fresh` / legacy flags, authority
//! preflight, stale dependencies, direct land without prior check, and no land dry-run alias.

use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct CliWorkspace {
    tmp: TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl CliWorkspace {
    fn new(files: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let home = tmp.path().join("ket-home");
        fs::create_dir_all(&root).unwrap();
        for (rel, content) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
        let ws = Self {
            tmp,
            root,
            home,
        };
        ws.ok(&ws.root, &["init", "--actor", "alice"]);
        ws
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        self.run_with_env(cwd, args, &[])
    }

    fn run_with_env(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.home)
            .env_remove("KET_SIGNING_KEY")
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} failed: status={:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn open_lens(&self, name: &str) -> PathBuf {
        let lens = self.tmp.path().join(name);
        self.ok(
            &self.root,
            &[
                "open",
                self.root.to_str().unwrap(),
                lens.to_str().unwrap(),
            ],
        );
        lens
    }
}

fn snapshot_tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, &mut map);
    map
}

fn snapshot_authoritative_ket(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    snapshot_tree(dir)
        .into_iter()
        .filter(|(rel, _)| {
            rel != "lock" && !rel.starts_with("cache/") && !rel.starts_with("daemon.")
        })
        .collect()
}

#[test]
fn cli_check_supports_local_fresh_and_legacy_flags_and_land_forbids_dry_run() {
    let ws = CliWorkspace::new(&[
        ("m.py", "def foo(x):\n    return x + 1\n\ndef bar():\n    return 2\n"),
    ]);

    let dry_run_land = ws.run(&ws.root, &["land", "--dry-run", "--json"]);
    assert_eq!(
        dry_run_land.status.code(),
        Some(2),
        "ket land must not expose a --dry-run alias: {dry_run_land:?}"
    );
    let dry_run_err: Value = serde_json::from_slice(&dry_run_land.stderr).unwrap();
    assert_eq!(dry_run_err["error"]["code"], "E_INVALID_INVOCATION");

    let conflicting_flags = ws.run(&ws.root, &["check", "--local", "--against-frontier", "--json"]);
    assert_eq!(conflicting_flags.status.code(), Some(2), "{conflicting_flags:?}");

    let lens_a = ws.open_lens("lens-a");
    let lens_b = ws.open_lens("lens-b");

    fs::write(
        lens_a.join("m.py"),
        "def foo(x):\n    return x + 10\n\ndef bar():\n    return 2\n",
    )
    .unwrap();
    let direct_land: Value = serde_json::from_str(&ws.ok(
        &lens_a,
        &["land", "-m", "Direct land without prior check", "--json"],
    ))
    .unwrap();
    assert_eq!(direct_land["ok"], true, "{direct_land}");
    assert_eq!(direct_land["frontier"], "F1");

    fs::write(
        lens_b.join("m.py"),
        "def foo(x):\n    return x + 20\n\ndef bar():\n    return 2\n",
    )
    .unwrap();

    let ket_before = snapshot_authoritative_ket(&ws.root.join(".ket"));
    let lens_before = snapshot_tree(&lens_b);

    let frontier_check = ws.run(&lens_b, &["check", "--json"]);
    assert_eq!(frontier_check.status.code(), Some(4), "{frontier_check:?}");
    let frontier_json: Value = serde_json::from_slice(&frontier_check.stdout).unwrap();
    assert_eq!(frontier_json["ok"], false);
    assert_eq!(frontier_json["checkedAgainstFrontier"], true);
    assert_eq!(frontier_json["errorCode"], "E_CONFLICT");

    let compat_frontier = ws.run(&lens_b, &["check", "--against-frontier", "--json"]);
    assert_eq!(compat_frontier.status.code(), Some(4), "{compat_frontier:?}");

    let local_check: Value =
        serde_json::from_str(&ws.ok(&lens_b, &["check", "--local", "--json"])).unwrap();
    assert_eq!(local_check["ok"], true, "{local_check}");
    assert_eq!(local_check["checkedAgainstFrontier"], false);

    let legacy_local: Value =
        serde_json::from_str(&ws.ok(&lens_b, &["check", "--no-against-frontier", "--json"]))
            .unwrap();
    assert_eq!(legacy_local["ok"], true, "{legacy_local}");
    assert_eq!(legacy_local["checkedAgainstFrontier"], false);

    let fresh_local: Value =
        serde_json::from_str(&ws.ok(&lens_b, &["check", "--local", "--fresh", "--json"])).unwrap();
    assert_eq!(fresh_local["ok"], true, "{fresh_local}");
    assert_eq!(fresh_local["fresh"], true);

    assert_eq!(
        snapshot_authoritative_ket(&ws.root.join(".ket")),
        ket_before,
        "ket check variants must not mutate authoritative .ket/ state"
    );
    assert_eq!(
        snapshot_tree(&lens_b),
        lens_before,
        "ket check variants must not mutate working files or .ket-lens/"
    );

    fs::write(
        lens_a.join("m.py"),
        "def foo(x):\n    return x + 10\n\ndef bar():\n    return 99\n",
    )
    .unwrap();
    let fresh_land: Value =
        serde_json::from_str(&ws.ok(&lens_a, &["land", "--fresh", "-m", "Fresh land", "--json"]))
            .unwrap();
    assert_eq!(fresh_land["ok"], true, "{fresh_land}");
    assert_eq!(fresh_land["frontier"], "F2");
}

#[test]
fn cli_check_and_land_reject_missing_authority_identically_with_permission_denied() {
    let ws = CliWorkspace::new(&[("app.py", "def run():\n    return 1\n")]);
    let lens = ws.open_lens("lens-auth");
    fs::write(lens.join("app.py"), "def run():\n    return 2\n").unwrap();

    let ket_before = snapshot_authoritative_ket(&ws.root.join(".ket"));

    let ghost_check = ws.run(&lens, &["check", "--actor", "ghost", "--json"]);
    assert_eq!(
        ghost_check.status.code(),
        Some(6),
        "unknown actor must exit with permission_denied (6): {ghost_check:?}"
    );
    let ghost_json: Value = serde_json::from_slice(&ghost_check.stdout).unwrap();
    assert_eq!(ghost_json["ok"], false);
    assert_eq!(ghost_json["status"], "security_rejected");
    assert_eq!(ghost_json["errorCode"], "E_PERMISSION_DENIED");
    assert!(ghost_json["policyDenial"]
        .as_str()
        .unwrap_or_default()
        .contains("Unknown actor ghost"));
    assert_eq!(snapshot_authoritative_ket(&ws.root.join(".ket")), ket_before);

    let mut server = KetWorkspaceServer::new_with_key_home(
        &ws.root,
        None,
        McpProfile::Full,
        Some(ws.home.clone()),
    )
    .unwrap();
    let scoped = ActorKeyPair::generate("scoped").unwrap();
    server.register_public_key_agent(
        "scoped",
        &scoped.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    let ca = server.local_signer().unwrap();
    server.add_trusted_ca(&ca);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let out_of_scope_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-cli-out-of-scope".to_string(),
            actor_id: "scoped".to_string(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: scoped.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["other_module".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    server.persist_all().unwrap();
    drop(server);

    let ket_after_setup = snapshot_authoritative_ket(&ws.root.join(".ket"));

    let cert_path = ws.tmp.path().join("scoped.cert.json");
    let key_path = ws.tmp.path().join("scoped.key.json");
    fs::write(&cert_path, serde_json::to_vec_pretty(&out_of_scope_cert).unwrap()).unwrap();
    fs::write(&key_path, ket_crypto::schema::encode(&scoped).unwrap()).unwrap();

    let cert_check = ws.run(
        &lens,
        &[
            "check",
            "--actor",
            "scoped",
            "--cert-file",
            cert_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(cert_check.status.code(), Some(6), "{cert_check:?}");
    let cert_check_json: Value = serde_json::from_slice(&cert_check.stdout).unwrap();
    assert_eq!(cert_check_json["status"], "security_rejected");
    assert_eq!(cert_check_json["errorCode"], "E_PERMISSION_DENIED");
    assert_eq!(
        snapshot_authoritative_ket(&ws.root.join(".ket")),
        ket_after_setup,
        "denied ket check must leave .ket/ untouched"
    );

    let cert_land = ws.run(
        &lens,
        &[
            "land",
            "--key-file",
            key_path.to_str().unwrap(),
            "--cert-file",
            cert_path.to_str().unwrap(),
            "-m",
            "Try out-of-scope cert",
            "--json",
        ],
    );
    assert_eq!(
        cert_land.status.code(),
        Some(6),
        "out-of-scope cert land must also exit with permission_denied (6): {cert_land:?}"
    );
    let cert_land_err = String::from_utf8_lossy(&cert_land.stderr);
    assert!(
        cert_land_err.contains("Security policy") || cert_land_err.contains("E_PERMISSION_DENIED"),
        "{cert_land_err}"
    );

    assert_eq!(
        snapshot_authoritative_ket(&ws.root.join(".ket")).get("log.jsonl"),
        ket_after_setup.get("log.jsonl"),
        "denied check/land must leave audit log untouched"
    );
}

#[cfg(unix)]
#[test]
fn cli_check_catches_concurrent_compatible_edits_failing_combined_test_while_local_passes() {
    let ws = CliWorkspace::new(&[
        ("a.py", "def base_val():\n    return 1\n"),
        ("b.py", "def extra_val():\n    return 2\n"),
        (
            "test_combined.py",
            "from a import base_val\nfrom b import extra_val\n\ndef test_sum_bound():\n    assert base_val() + extra_val() <= 5\n",
        ),
    ]);

    let cfg_path = ws.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"] = serde_json::json!({
        "runners": {
            "pytest": [
                "python3",
                "-c",
                "import importlib.util, sys; spec = importlib.util.spec_from_file_location('t', sys.argv[1]); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); mod.test_sum_bound()"
            ]
        },
        "redToGreen": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let trust_env = [("KET_TRUST_PROJECT_RUNNERS", "1")];
    let lens_a = ws.open_lens("lens-a");
    let lens_b = ws.open_lens("lens-b");

    fs::write(lens_a.join("a.py"), "def base_val():\n    return 3\n").unwrap();
    let land_a = ws.run_with_env(
        &lens_a,
        &["land", "-m", "Raise base_val to 3", "--json"],
        &trust_env,
    );
    assert!(
        land_a.status.success(),
        "lens A land failed: stdout={} stderr={}",
        String::from_utf8_lossy(&land_a.stdout),
        String::from_utf8_lossy(&land_a.stderr)
    );

    fs::write(lens_b.join("b.py"), "def extra_val():\n    return 3\n").unwrap();

    let local_ok = ws.run_with_env(&lens_b, &["check", "--local", "--json"], &trust_env);
    assert!(
        local_ok.status.success(),
        "local check (1 + 3 <= 5) must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&local_ok.stdout),
        String::from_utf8_lossy(&local_ok.stderr)
    );

    let ket_before = snapshot_authoritative_ket(&ws.root.join(".ket"));
    let frontier_fail = ws.run_with_env(&lens_b, &["check", "--json"], &trust_env);
    assert_eq!(
        frontier_fail.status.code(),
        Some(3),
        "reconciled check (4 + 3 > 5) must fail verification: stdout={} stderr={}",
        String::from_utf8_lossy(&frontier_fail.stdout),
        String::from_utf8_lossy(&frontier_fail.stderr)
    );
    let fail_json: Value = serde_json::from_slice(&frontier_fail.stdout).unwrap();
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["errorCode"], "E_VERIFICATION_FAILED");
    assert_eq!(snapshot_authoritative_ket(&ws.root.join(".ket")), ket_before);

    let land_fail = ws.run_with_env(
        &lens_b,
        &["land", "-m", "Raise extra_val to 3", "--json"],
        &trust_env,
    );
    assert_eq!(
        land_fail.status.code(),
        Some(3),
        "land must fail identically with verification_failed: stdout={} stderr={}",
        String::from_utf8_lossy(&land_fail.stdout),
        String::from_utf8_lossy(&land_fail.stderr)
    );
}

#[test]
fn cli_check_and_land_report_stale_dependencies_identically() {
    let ws = CliWorkspace::new(&[
        ("package.json", r#"{"name":"demo","version":"1.0.0"}"#),
        ("app.py", "def run():\n    return 1\n"),
    ]);
    let lens = ws.open_lens("lens-deps");
    fs::write(
        lens.join("package.json"),
        r#"{"name":"demo","version":"2.0.0"}"#,
    )
    .unwrap();

    for cmd in ["check", "land"] {
        let out = ws.run(&lens, &[cmd, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(8),
            "ket {cmd} must exit with missing_dependency (8) on stale deps: {out:?}"
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["status"], "deps_changed");
        assert_eq!(parsed["errorCode"], "E_MISSING_DEPENDENCY");
    }
    assert!(!ws.root.join(".ket/deps-state.json").exists());
}

#[test]
fn cli_check_and_land_reuse_evidence_across_processes_and_respect_fresh_and_tamper() {
    let ws = CliWorkspace::new(&[
        ("math_lib.py", "def add(a: int, b: int) -> int:\n    return a + b\n"),
        (
            "test_math_lib.py",
            "from math_lib import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
        ),
    ]);
    let runner_script = r#"import importlib.util, os, sys, xml.etree.ElementTree as ET
junit = None
target = None
for arg in sys.argv[1:]:
    if arg.startswith("--junitxml="):
        junit = arg.split("=", 1)[1]
    elif not arg.startswith("-"):
        target = arg
sys.path.insert(0, os.getcwd())
spec = importlib.util.spec_from_file_location("test_mod", target)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
suite = ET.Element("testsuite", name="pytest")
failures = 0
for name in sorted(dir(mod)):
    if not name.startswith("test_"):
        continue
    tc = ET.SubElement(suite, "testcase", classname="test_math", name=name)
    try:
        getattr(mod, name)()
    except AssertionError as exc:
        failures += 1
        fail = ET.SubElement(tc, "failure", message=str(exc) or "failed")
        fail.text = str(exc) or "failed"
if junit:
    ET.ElementTree(suite).write(junit, encoding="utf-8", xml_declaration=True)
sys.exit(1 if failures else 0)
"#;
    let cfg_path = ws.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"] = serde_json::json!({
        "runners": {
            "pytest": ["python3", "-c", runner_script]
        },
        "redToGreen": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let lens = ws.open_lens("lens-reuse");
    fs::write(
        lens.join("math_lib.py"),
        "def add(a: int, b: int) -> int:\n    return (a + b) * 1\n",
    )
    .unwrap();
    let trust_env = [("KET_TRUST_PROJECT_RUNNERS", "1")];

    let chk1 = ws.run_with_env(&lens, &["check", "--json"], &trust_env);
    assert!(
        chk1.status.success(),
        "first ket check must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&chk1.stdout),
        String::from_utf8_lossy(&chk1.stderr)
    );
    let chk1_json: Value = serde_json::from_slice(&chk1.stdout).unwrap();
    assert!(
        chk1_json["verification"]["timings"]["evidence"]["checksExecuted"]
            .as_u64()
            .unwrap()
            >= 2,
        "first check must run both typecheck and pytest suite: {chk1_json}"
    );
    assert_eq!(
        chk1_json["verification"]["timings"]["evidence"]["checksReused"],
        0
    );

    let chk_fresh = ws.run_with_env(&lens, &["check", "--fresh", "--json"], &trust_env);
    assert!(chk_fresh.status.success());
    let fresh_json: Value = serde_json::from_slice(&chk_fresh.stdout).unwrap();
    assert!(
        fresh_json["verification"]["timings"]["evidence"]["checksExecuted"]
            .as_u64()
            .unwrap()
            >= 2,
        "--fresh must rerun checks: {fresh_json}"
    );
    assert!(
        fresh_json["verification"]["timings"]["evidence"]["checksBypassed"]
            .as_u64()
            .unwrap()
            >= 2,
        "--fresh must record bypasses: {fresh_json}"
    );

    let land_reused = ws.run_with_env(
        &lens,
        &["land", "-m", "Reuse check evidence across processes", "--json"],
        &trust_env,
    );
    assert!(
        land_reused.status.success(),
        "ket land in fresh process must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&land_reused.stdout),
        String::from_utf8_lossy(&land_reused.stderr)
    );
    let land_json: Value = serde_json::from_slice(&land_reused.stdout).unwrap();
    assert_eq!(
        land_json["evidence"]["checksExecuted"], 0,
        "ket land after ket check must execute 0 real checks across process boundary: {land_json}"
    );
    assert!(
        land_json["evidence"]["checksReused"].as_u64().unwrap() >= 2,
        "ket land must reuse both typecheck and suite evidence: {land_json}"
    );

    let cache_v1 = ws.root.join(".ket/cache/v1");
    let mut tampered_any = false;
    if let Ok(shards) = fs::read_dir(&cache_v1) {
        for shard in shards.flatten() {
            if let Ok(files) = fs::read_dir(shard.path()) {
                for f in files.flatten() {
                    if f.path().extension().and_then(|e| e.to_str()) == Some("json") {
                        fs::write(f.path(), b"{tampered").unwrap();
                        tampered_any = true;
                    }
                }
            }
        }
    }
    assert!(tampered_any, "expected persisted .ket/cache entries to tamper");

    let chk_after_tamper = ws.run_with_env(&lens, &["check", "--json"], &trust_env);
    assert!(chk_after_tamper.status.success());
    let tamper_json: Value = serde_json::from_slice(&chk_after_tamper.stdout).unwrap();
    assert!(
        tamper_json["verification"]["timings"]["evidence"]["checksExecuted"]
            .as_u64()
            .unwrap()
            >= 1,
        "tampered disk cache must force real recomputation: {tamper_json}"
    );
}

fn count_verify_run_spans(trace_path: &Path) -> usize {
    fs::read_to_string(trace_path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter(|line| {
            serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| v["phase"].as_str().map(|p| p == "verify.run"))
                .unwrap_or(false)
        })
        .count()
}

fn extract_witness_results(report: &Value) -> Vec<&Value> {
    if let Some(arr) = report["verification"]["witnessResults"].as_array() {
        return arr.iter().collect();
    }
    report["verificationFailures"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|vf| vf["witnessResults"].as_array().into_iter().flatten())
        .collect()
}

#[test]
fn structural_gate_precedes_env_contracts_deterministically_across_check_local_and_land() {
    let ws = CliWorkspace::new(&[
        (
            "env_reader.py",
            "import os\n\ndef read_mode():\n    return os.getenv(\"UNDECLARED_GATE_KEY\")\n",
        ),
        (
            "helper.py",
            "def shared_helper():\n    return 41\n\ndef keep_me():\n    return 1\n",
        ),
        (
            "caller.py",
            "from helper import shared_helper\n\ndef use_helper():\n    return shared_helper() + 1\n",
        ),
    ]);

    fs::write(ws.root.join("helper.py"), "def keep_me():\n    return 1\n").unwrap();

    for (label, args) in [
        (
            "check_frontier",
            vec!["check", "--unsafe-unsandboxed-witnesses", "--json"],
        ),
        (
            "check_local",
            vec![
                "check",
                "--local",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
        (
            "land",
            vec![
                "land",
                "-m",
                "delete helper",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
    ] {
        let trace = ws.tmp.path().join(format!("trace-struct-{label}.jsonl"));
        let trace_str = trace.to_string_lossy().into_owned();
        let out = ws.run_with_env(
            &ws.root,
            &args,
            &[("KET_PROFILE_STARTUP_FILE", trace_str.as_str())],
        );
        assert_eq!(
            out.status.code(),
            Some(4),
            "{label} must hit structural gate (exit 4) before ket:env-contracts: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["errorCode"], "E_CONFLICT", "{label}: {report}");
        assert!(
            !report["structuralConflicts"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{label} must report structuralConflicts: {report}"
        );
        assert!(
            extract_witness_results(&report)
                .into_iter()
                .all(|w| w["witnessId"] != "ket:env-contracts"),
            "{label} must stop before ket:env-contracts: {report}"
        );
        assert_eq!(
            count_verify_run_spans(&trace),
            0,
            "{label} must not emit verify.run when blocked by structural conflict"
        );
    }

    fs::write(
        ws.root.join("helper.py"),
        "def shared_helper():\n    return 41\n\ndef keep_me():\n    return 1\n\ndef extra_probe():\n    return 99\n",
    )
    .unwrap();

    for (label, args) in [
        (
            "check_frontier",
            vec!["check", "--unsafe-unsandboxed-witnesses", "--json"],
        ),
        (
            "check_local",
            vec![
                "check",
                "--local",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
        (
            "land",
            vec![
                "land",
                "-m",
                "add extra probe",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
    ] {
        let trace = ws.tmp.path().join(format!("trace-env-{label}.jsonl"));
        let trace_str = trace.to_string_lossy().into_owned();
        let out = ws.run_with_env(
            &ws.root,
            &args,
            &[("KET_PROFILE_STARTUP_FILE", trace_str.as_str())],
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "{label} must reach verification and fail ket:env-contracts (exit 3): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            report["errorCode"], "E_VERIFICATION_FAILED",
            "{label}: {report}"
        );
        assert!(
            report["structuralConflicts"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{label} must have no structuralConflicts: {report}"
        );
        assert!(
            extract_witness_results(&report)
                .into_iter()
                .any(|w| w["witnessId"] == "ket:env-contracts" && w["passed"] == false),
            "{label} must preserve fail-closed ket:env-contracts witness: {report}"
        );
        assert_eq!(
            count_verify_run_spans(&trace),
            1,
            "{label} must emit verify.run before failing ket:env-contracts"
        );
    }

    fs::write(ws.root.join(".env"), "UNDECLARED_GATE_KEY=ok\n").unwrap();

    for (label, args) in [
        (
            "check_clean",
            vec!["check", "--unsafe-unsandboxed-witnesses", "--json"],
        ),
        (
            "land_clean",
            vec![
                "land",
                "-m",
                "declare env key",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
    ] {
        let trace = ws.tmp.path().join(format!("trace-pass-{label}.jsonl"));
        let trace_str = trace.to_string_lossy().into_owned();
        let out = ws.run_with_env(
            &ws.root,
            &args,
            &[("KET_PROFILE_STARTUP_FILE", trace_str.as_str())],
        );
        assert!(
            out.status.success(),
            "{label} must pass once self-consistent: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            count_verify_run_spans(&trace) >= 1,
            "{label} must measure verify.run"
        );
    }
}

#[test]
fn preexisting_duplicate_name_in_touched_module_still_blocks_check_local_and_land() {
    let ws = CliWorkspace::new(&[
        (
            "env_reader.rs",
            "pub fn read_mode() -> Option<String> {\n    std::env::var(\"UNDECLARED_DUP_KEY\").ok()\n}\n",
        ),
        (
            "dup.rs",
            "pub fn dup_sym() -> i64 {\n    1\n}\n",
        ),
    ]);

    let mut server = KetWorkspaceServer::new_with_key_home(
        &ws.root,
        None,
        McpProfile::Full,
        Some(ws.home.clone()),
    )
    .unwrap();
    let existing = server
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.module.as_str() == "dup" && n.name == "dup_sym")
        .cloned()
        .expect("dup_sym node must exist in base graph");
    let mut duplicate = existing;
    duplicate.id = "rs_fn_dup_dup_sym_preexisting_shadow".to_owned();
    server
        .repo
        .graph
        .apply_op(&ket_core::GraphOp::AddNode { node: duplicate })
        .unwrap();
    let f0 = server.repo.frontier_id();
    let updated_graph = server.repo.graph.clone();
    server
        .object_store
        .write_named_checkpoint("genesis", &f0, 0, 0, &updated_graph)
        .unwrap();
    server.genesis_graph = updated_graph.clone();
    server.repo.frontier_snapshots.insert(f0, updated_graph);
    server.persist_all().unwrap();
    drop(server);

    fs::write(
        ws.root.join("dup.rs"),
        "pub fn dup_sym() -> i64 {\n    1\n}\n\npub fn unrelated_probe() -> i64 {\n    3\n}\n",
    )
    .unwrap();

    for (label, args) in [
        (
            "check_frontier",
            vec!["check", "--unsafe-unsandboxed-witnesses", "--json"],
        ),
        (
            "check_local",
            vec![
                "check",
                "--local",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
        (
            "land",
            vec![
                "land",
                "-m",
                "unrelated probe on duplicate module",
                "--unsafe-unsandboxed-witnesses",
                "--json",
            ],
        ),
    ] {
        let trace = ws.tmp.path().join(format!("trace-dup-{label}.jsonl"));
        let trace_str = trace.to_string_lossy().into_owned();
        let out = ws.run_with_env(
            &ws.root,
            &args,
            &[("KET_PROFILE_STARTUP_FILE", trace_str.as_str())],
        );
        assert_eq!(
            out.status.code(),
            Some(4),
            "{label} must preserve DuplicateName gate before verification: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["errorCode"], "E_CONFLICT", "{label}: {report}");
        assert!(
            report["structuralConflicts"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c["kind"] == "duplicate_name")),
            "{label} must report DuplicateName conflict: {report}"
        );
        assert_eq!(
            count_verify_run_spans(&trace),
            0,
            "{label} must not emit verify.run when blocked by DuplicateName"
        );
    }
}
