//! Comprehensive integration tests for Issue #402: cross-process verification evidence reuse
//! between `check` and `land`, conservative invalidation, determinism classification,
//! permission/revocation rechecks, hosted attestation isolation, disk/memory bounds (#377),
//! and redacted reuse/invalidation provenance (#428).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, CheckDeterminismClass, Edge, EdgeKind, EvidenceOutcome, EvidenceReason,
    RedactionRegistry, SemanticGraph, VerificationResult, VerificationTier, VerificationTimings,
    Witness, WitnessResult,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    dry_check_human_lens_with_options, land_human_lens_with_transport, open_human_lens,
    CandidateScopeMode, KetWorkspaceServer, LensCheckOptions, LensLandOptions, LocalLensManifest,
    McpProfile,
};
use ket_lang::suites::Runner;
use ket_lang::{
    BehavioralProbeConfig, NonDeterminismPolicy, ProbeRunnerKind, SandboxPolicy,
    VerificationCacheConfig,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct TrustedRunnersGuard {
    _lock: MutexGuard<'static, ()>,
    prev: Option<std::ffi::OsString>,
}

impl TrustedRunnersGuard {
    fn enable() -> Self {
        let lock = env_lock();
        let prev = std::env::var_os("KET_TRUST_PROJECT_RUNNERS");
        std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
        Self { _lock: lock, prev }
    }
}

impl Drop for TrustedRunnersGuard {
    fn drop(&mut self) {
        if let Some(ref prev) = self.prev {
            std::env::set_var("KET_TRUST_PROJECT_RUNNERS", prev);
        } else {
            std::env::remove_var("KET_TRUST_PROJECT_RUNNERS");
        }
    }
}

fn python_executable() -> String {
    for cand in ["python3", "python"] {
        if std::process::Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return cand.to_owned();
        }
    }
    panic!("python interpreter required for verification evidence reuse tests");
}

fn signed_mcp_call(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(key.sign_bytes(&payload).unwrap());
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

fn make_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (rel, body) in files {
        let p = dir.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
    dir
}

fn open_lens(ws: &KetWorkspaceServer, actor_id: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, dir.path(), &ws.repo.frontier_id()).unwrap();
    if let Some(actor) = actor_id {
        let mut manifest = LocalLensManifest::load(dir.path()).unwrap();
        manifest.actor_id = Some(actor.to_owned());
        manifest.save(dir.path()).unwrap();
    }
    dir
}

fn attach_counting_verifier(ws: &mut KetWorkspaceServer) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    ws.set_custom_verifier(Some(Arc::new(
        move |graph: &SemanticGraph, witnesses: &[Witness]| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let mut type_errors = Vec::new();
            for node in graph.nodes.values() {
                if node.body.contains("FAIL_VERIFY") {
                    type_errors.push(format!("Check failed in {}::{}", node.module, node.name));
                }
            }
            let witness_results = if type_errors.is_empty() {
                witnesses
                    .iter()
                    .map(|w| {
                        let passed = !w.code.contains("FAIL_WITNESS");
                        WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed,
                            error: (!passed).then(|| format!("Witness {} failed", w.id)),
                            sandbox: None,
                            counterexample: None,
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            VerificationResult {
                ok: type_errors.is_empty() && witness_results.iter().all(|w| w.passed),
                type_errors,
                witness_results,
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        },
    )));
    calls
}

fn collect_cache_entry_files(cache_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let v1 = cache_dir.join("v1");
    let Ok(shards) = fs::read_dir(&v1) else {
        return out;
    };
    for shard in shards.flatten() {
        if let Ok(files) = fs::read_dir(shard.path()) {
            for f in files.flatten() {
                if f.path().extension().and_then(|e| e.to_str()) == Some("json") {
                    out.push(f.path());
                }
            }
        }
    }
    out.sort();
    out
}

#[test]
fn unchanged_unrelated_affected_edits_and_cold_restart_count_real_checks() {
    let _env = env_lock();
    let repo_dir = make_repo(&[
        ("leaf.py", "def rate() -> int:\n    return 10\n"),
        (
            "pricing.py",
            "from leaf import rate\n\ndef compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100\n",
        ),
        (
            "shipping.py",
            "def estimate_shipping(weight: int) -> int:\n    return weight * 5\n",
        ),
    ]);

    let key_a = ActorKeyPair::generate("alice").unwrap();
    let key_b = ActorKeyPair::generate("bob").unwrap();

    let lens_a;
    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.register_public_key_agent("alice", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent("bob", &key_b.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let base_ver = ws.verify_graph(&ws.repo.graph, &[]);
        assert!(base_ver.ok);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(base_ver.evidence().checks_executed, 1);
        assert_eq!(base_ver.evidence().checks_reused, 0);

        lens_a = open_lens(&ws, Some("alice"));
        fs::write(
            lens_a.path().join("pricing.py"),
            "from leaf import rate\n\ndef compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100 + 2\n",
        )
        .unwrap();

        let chk1 = dry_check_human_lens_with_options(
            lens_a.path(),
            &ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap();
        assert!(chk1.ok, "{chk1:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "first check must execute verifier");
        assert_eq!(chk1.verification.evidence().checks_executed, 1);
        assert_eq!(chk1.verification.evidence().checks_reused, 0);

        let chk2 = dry_check_human_lens_with_options(
            lens_a.path(),
            &ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap();
        assert!(chk2.ok);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "unchanged check must reuse evidence without executing verifier"
        );
        assert_eq!(chk2.verification.evidence().checks_executed, 0);
        assert_eq!(chk2.verification.evidence().checks_reused, 1);
        assert_eq!(
            chk2.verification.evidence().decisions[0].reason,
            EvidenceReason::CacheHitFull
        );
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let land_report = land_human_lens_with_transport(
            lens_a.path(),
            &mut ws,
            "alice",
            "Land pre-checked pricing edit after cold restart",
            None,
            &LensLandOptions {
                signer: Some(key_a.clone()),
                ..LensLandOptions::default()
            },
        )
        .unwrap();
        assert!(land_report.ok, "{land_report:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "cold-restarted ket land must reuse .ket/cache evidence from ket check without re-executing"
        );
        let ev = land_report.evidence.as_ref().expect("land evidence present");
        assert_eq!(ev.checks_executed, 0);
        assert_eq!(ev.checks_reused, 1);
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let unrelated_land = signed_mcp_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "bob",
                "symbol": "shipping::estimate_shipping",
                "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 9\n",
            }),
            &key_b,
        );
        assert_eq!(unrelated_land["ok"], true, "{unrelated_land}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "new shipping edit executes once");

        let lens_a2 = open_lens(&ws, Some("alice"));
        fs::write(
            lens_a2.path().join("pricing.py"),
            "from leaf import rate\n\ndef compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100 + 3\n",
        )
        .unwrap();
        let chk_pricing = dry_check_human_lens_with_options(
            lens_a2.path(),
            &ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap();
        assert!(chk_pricing.ok);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "new pricing edit executes once");

        let unrelated_land2 = signed_mcp_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "bob",
                "symbol": "shipping::estimate_shipping",
                "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 11\n",
            }),
            &key_b,
        );
        assert_eq!(unrelated_land2["ok"], true, "{unrelated_land2}");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let land_after_unrelated = land_human_lens_with_transport(
            lens_a2.path(),
            &mut ws,
            "alice",
            "Land pricing after unrelated shipping edit",
            None,
            &LensLandOptions {
                signer: Some(key_a),
                ..LensLandOptions::default()
            },
        )
        .unwrap();
        assert!(land_after_unrelated.ok, "{land_after_unrelated:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "unrelated edit on shipping.py must not invalidate pricing.py dirty-cone evidence"
        );
        let ev = land_after_unrelated.evidence.as_ref().unwrap();
        assert_eq!(ev.checks_executed, 0);
        assert_eq!(ev.checks_reused, 1);
        assert_eq!(ev.decisions[0].reason, EvidenceReason::CacheHitDirtyCone);

        fs::write(
            lens_a2.path().join("leaf.py"),
            "def rate() -> int:\n    return 25\n",
        )
        .unwrap();
        let chk_affected = dry_check_human_lens_with_options(
            lens_a2.path(),
            &ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap();
        assert!(chk_affected.ok);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "editing transitive dependency leaf.py must invalidate evidence and execute real check"
        );
        assert_eq!(chk_affected.verification.evidence().checks_executed, 1);
        assert_eq!(chk_affected.verification.evidence().checks_reused, 0);
    }
}

#[test]
fn fresh_bypass_policy_changes_and_non_determinism_policy_force_recomputation() {
    let _trust = TrustedRunnersGuard::enable();
    let repo_dir = make_repo(&[(
        "math_ops.py",
        "def double(x: int) -> int:\n    return x * 2\n",
    )]);
    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    let key = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &key.public_key_b64, CapabilityPolicy::default());
    ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

    let chk1 = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "math_ops::double",
                "code": "def double(x: int) -> int:\n    return x + x\n",
            }),
        )
        .unwrap();
    assert_eq!(chk1["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let chk_fresh = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "math_ops::double",
                "code": "def double(x: int) -> int:\n    return x + x\n",
                "fresh": true,
            }),
        )
        .unwrap();
    assert_eq!(chk_fresh["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "fresh: true must bypass cache and execute real check"
    );
    assert_eq!(chk_fresh["verification"]["timings"]["evidence"]["checksExecuted"], 1);
    assert_eq!(chk_fresh["verification"]["timings"]["evidence"]["checksBypassed"], 1);
    assert_eq!(
        chk_fresh["verification"]["timings"]["evidence"]["decisions"][0]["reason"],
        "fresh_bypass"
    );

    ws.tests.timeout_seconds = Some(45);
    let chk_policy_changed = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "math_ops::double",
                "code": "def double(x: int) -> int:\n    return x + x\n",
            }),
        )
        .unwrap();
    assert_eq!(chk_policy_changed["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "changing TestPolicy.timeout_seconds must invalidate evidence and rerun"
    );

    ws.tests.red_to_green = true;
    let chk_r2g = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "math_ops::double",
                "code": "def double(x: int) -> int:\n    return x + x\n",
            }),
        )
        .unwrap();
    assert_eq!(chk_r2g["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "changing TestPolicy.red_to_green must invalidate evidence and rerun"
    );

    let probe_dir = tempfile::tempdir().unwrap();
    let probe_script = probe_dir.path().join("seeded_probe.py");
    fs::write(&probe_script, "import json\nprint(json.dumps({'passed': True}))\n").unwrap();
    let probe = BehavioralProbeConfig {
        id: "seeded_prop".into(),
        kind: ProbeRunnerKind::Json,
        command: vec![
            python_executable(),
            probe_script.to_string_lossy().into_owned(),
        ],
        seed: Some(42),
        run_as_background_probe: false,
        require_on_integrate_tracks: vec!["main".into()],
        allow_cache: true,
        ..BehavioralProbeConfig::default()
    };
    let policy = SandboxPolicy::default().with_extra_read_path(&probe_script);
    let cache = &ws.verification_cache;
    let (r1, d1) = ket_lang::probes::execute_behavioral_probe_detailed(
        repo_dir.path(),
        &ws.repo.graph,
        &probe,
        &policy,
        std::time::Duration::from_secs(10),
        Some(cache),
        false,
    )
    .unwrap();
    assert!(r1.passed);
    assert!(d1.actual_executed);
    assert_eq!(d1.outcome, EvidenceOutcome::Recomputed);

    let (r2, d2) = ket_lang::probes::execute_behavioral_probe_detailed(
        repo_dir.path(),
        &ws.repo.graph,
        &probe,
        &policy,
        std::time::Duration::from_secs(10),
        Some(cache),
        false,
    )
    .unwrap();
    assert!(r2.passed);
    assert!(!d2.actual_executed);
    assert_eq!(d2.outcome, EvidenceOutcome::Reused);

    cache.set_non_determinism_policy(NonDeterminismPolicy::DisallowAll);
    let (r3, d3) = ket_lang::probes::execute_behavioral_probe_detailed(
        repo_dir.path(),
        &ws.repo.graph,
        &probe,
        &policy,
        std::time::Duration::from_secs(10),
        Some(cache),
        false,
    )
    .unwrap();
    assert!(r3.passed);
    assert!(d3.actual_executed);
    assert_eq!(d3.class, CheckDeterminismClass::NonDeterministic);
    assert_eq!(d3.outcome, EvidenceOutcome::Bypassed);
    assert_eq!(
        d3.reason,
        EvidenceReason::PolicyDisallowsNonDeterministicReuse
    );
}

#[test]
fn tampered_evidence_and_corrupt_mac_reject_fail_closed_and_recompute() {
    let _env = env_lock();
    let repo_dir = make_repo(&[(
        "calc.py",
        "def value() -> int:\n    return 1\n",
    )]);
    let key = ActorKeyPair::generate("alice").unwrap();
    let bad_code = "def value() -> int:\n    return FAIL_VERIFY\n";

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.register_public_key_agent("alice", &key.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let chk_fail = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "alice",
                    "symbol": "calc::value",
                    "code": bad_code,
                }),
            )
            .unwrap();
        assert_eq!(chk_fail["ok"], false);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let chk_neg_hit = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "alice",
                    "symbol": "calc::value",
                    "code": bad_code,
                }),
            )
            .unwrap();
        assert_eq!(chk_neg_hit["ok"], false);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            chk_neg_hit["verification"]["timings"]["evidence"]["decisions"][0]["reason"],
            "cache_hit_negative"
        );
    }

    let cache_dir = repo_dir.path().join(".ket/cache");
    let entries = collect_cache_entry_files(&cache_dir);
    assert!(!entries.is_empty(), "expected persisted negative cache entry");
    for entry_file in &entries {
        let raw = fs::read_to_string(entry_file).unwrap();
        let tampered = raw
            .replace("\"ok\":false", "\"ok\":true")
            .replace("\"typeErrors\":[\"Check failed in calc::value\"]", "\"typeErrors\":[]");
        fs::write(entry_file, tampered).unwrap();
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let chk_after_tamper = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "alice",
                    "symbol": "calc::value",
                    "code": bad_code,
                }),
            )
            .unwrap();
        assert_eq!(
            chk_after_tamper["ok"], false,
            "tampered negative cache entry flipped to ok:true MUST fail closed and rerun"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let ev = &chk_after_tamper["verification"]["timings"]["evidence"];
        assert_eq!(ev["checksExecuted"], 1);
        assert_eq!(ev["tamperedOrCorruptRejected"], 1);
        assert_eq!(ev["decisions"][0]["reason"], "tampered_or_corrupt");
    }
}

#[test]
fn failed_checks_cache_negatively_across_restart_and_never_promote() {
    let _env = env_lock();
    let repo_dir = make_repo(&[(
        "service.py",
        "def compute() -> int:\n    return 1\n",
    )]);
    let key = ActorKeyPair::generate("alice").unwrap();
    let bad_code = "def compute() -> int:\n    return FAIL_VERIFY\n";

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.register_public_key_agent("alice", &key.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let chk = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "alice",
                    "symbol": "service::compute",
                    "code": bad_code,
                }),
            )
            .unwrap();
        assert_eq!(chk["ok"], false);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let land = signed_mcp_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "alice",
                "symbol": "service::compute",
                "code": bad_code,
            }),
            &key,
        );
        assert_eq!(land["ok"], false, "negative cache hit must still block landing");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "cold-restarted land of already-failed candidate reuses negative evidence"
        );
        assert_eq!(land["verification"]["timings"]["evidence"]["checksExecuted"], 0);
        assert_eq!(land["verification"]["timings"]["evidence"]["checksReused"], 1);
        assert_eq!(
            land["verification"]["timings"]["evidence"]["decisions"][0]["reason"],
            "cache_hit_negative"
        );
    }
}

#[test]
fn revocation_and_narrowed_permissions_block_land_despite_valid_cached_evidence() {
    let _env = env_lock();
    let repo_dir = make_repo(&[(
        "app.py",
        "def greet() -> str:\n    return 'hi'\n",
    )]);
    let key_alice = ActorKeyPair::generate("alice").unwrap();
    let lens;

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.register_public_key_agent(
            "alice",
            &key_alice.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.persist_all().unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        lens = open_lens(&ws, Some("alice"));
        fs::write(
            lens.path().join("app.py"),
            "def greet() -> str:\n    return 'hello'\n",
        )
        .unwrap();

        let chk = dry_check_human_lens_with_options(
            lens.path(),
            &ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap();
        assert!(chk.ok);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let narrowed = CapabilityPolicy {
            can_land_lens: false,
            ..CapabilityPolicy::default()
        };
        ws.policies.insert("alice".into(), narrowed);
        ws.persist_all().unwrap();
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let denied_narrow = land_human_lens_with_transport(
            lens.path(),
            &mut ws,
            "alice",
            "Attempt land after canLandLens revoked",
            None,
            &LensLandOptions {
                signer: Some(key_alice.clone()),
                ..LensLandOptions::default()
            },
        );
        assert!(
            denied_narrow.is_err(),
            "narrowed policy must reject land even with valid cached verification evidence"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.policies.insert("alice".into(), CapabilityPolicy::default());
        ws.access.revoked_actors.insert("alice".into(), ActorRole::Agent);
        ws.persist_all().unwrap();
    }

    {
        let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
        ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

        let denied_revoked = land_human_lens_with_transport(
            lens.path(),
            &mut ws,
            "alice",
            "Attempt land after actor revocation",
            None,
            &LensLandOptions {
                signer: Some(key_alice),
                ..LensLandOptions::default()
            },
        );
        assert!(
            denied_revoked
                .as_ref()
                .is_err_and(|e| e.to_ascii_lowercase().contains("revoked")),
            "revoked actor must be rejected even with valid cached evidence: {denied_revoked:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn local_cache_hit_never_satisfies_hosted_runner_attestation_and_revoked_verifier_fails() {
    let _env = env_lock();
    let repo_dir = make_repo(&[(
        "lib.py",
        "def score() -> int:\n    return 1\n",
    )]);
    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    let key_dev = ActorKeyPair::generate("dev").unwrap();
    let key_runner = ActorKeyPair::generate("ci-runner").unwrap();
    ws.register_public_key_agent("dev", &key_dev.public_key_b64, CapabilityPolicy::default());
    let runner_policy = CapabilityPolicy {
        can_attest_verification: true,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("ci-runner", &key_runner.public_key_b64, runner_policy);

    let prod = ws.tracks.tracks.get_mut("prod").unwrap();
    prod.min_verification_tier = VerificationTier::RunnerAttested;
    prod.allowed_builder_ids = vec!["ket-runner://ci/*".into()];

    let land = signed_mcp_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "dev",
            "symbol": "lib::score",
            "code": "def score() -> int:\n    return 42\n",
        }),
        &key_dev,
    );
    assert_eq!(land["ok"], true, "{land}");
    let patch_id = land["patchId"].as_str().unwrap().to_owned();

    let v1 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(v1.ok);
    let v2 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(v2.ok);
    assert_eq!(v2.evidence().checks_executed, 0);
    assert_eq!(v2.evidence().checks_reused, 1);

    let (gate_res, decision) =
        ws.evaluate_external_attestation("prod", std::slice::from_ref(&patch_id), None, Some(&v2));
    assert!(
        gate_res.is_err(),
        "local cache hit MUST NEVER satisfy RunnerAttested hosted attestation gate"
    );
    assert_eq!(decision.class, CheckDeterminismClass::ExternallyAttested);
    assert_eq!(decision.outcome, EvidenceOutcome::ExternalRequired);
    assert_eq!(decision.reason, EvidenceReason::LocalCacheNotHostedAttestation);

    let ver_dir = repo_dir.path().join(".ket/verification");
    let job_file = fs::read_dir(&ver_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("job"))
        .expect("missing exported verification .job");
    let job: ket_daemon::verifier::Job =
        serde_json::from_slice(&fs::read(&job_file).unwrap()).unwrap();
    let job_id = job.id().unwrap();
    let proof = ket_crypto::verification::Statement {
        subject: job.subject.clone(),
        verifier: "ci-runner".into(),
        builder_id: "ket-runner://ci/linux-1".into(),
        env_fingerprint: ket_daemon::verifier::environment(&job.graph, env!("CARGO_PKG_VERSION"))
            .unwrap(),
        sandbox_mode: "os_network_denied".into(),
        verification_result: ket_crypto::verification::Checks::from_result(&v2, false),
        lease: job.lease.clone(),
    }
    .sign(&key_runner)
    .unwrap();
    fs::write(
        ver_dir.join(format!("{job_id}.proof")),
        serde_json::to_vec(&proof).unwrap(),
    )
    .unwrap();

    let (gate_ok, decision_ok) =
        ws.evaluate_external_attestation("prod", std::slice::from_ref(&patch_id), None, Some(&v2));
    assert!(gate_ok.is_ok(), "valid runner attestation must pass: {gate_ok:?}");
    assert_eq!(decision_ok.class, CheckDeterminismClass::ExternallyAttested);
    assert_eq!(decision_ok.outcome, EvidenceOutcome::ExternalVerified);
    assert_eq!(decision_ok.reason, EvidenceReason::ExternalAttestationValid);

    ws.access.revoked_actors.insert("ci-runner".into(), ActorRole::Ci);
    let (gate_revoked, decision_revoked) =
        ws.evaluate_external_attestation("prod", std::slice::from_ref(&patch_id), None, Some(&v2));
    assert!(
        gate_revoked.is_err(),
        "revoked external verifier proof MUST be rejected"
    );
    assert_eq!(decision_revoked.outcome, EvidenceOutcome::ExternalRequired);
    assert_eq!(
        decision_revoked.reason,
        EvidenceReason::ExternalAttestationRevokedOrUntrusted
    );
}

#[test]
fn changed_tools_generated_files_native_deps_mutable_and_unknown_inputs_conservatively_invalidate() {
    let _trust = TrustedRunnersGuard::enable();
    let repo_dir = make_repo(&[
        ("calc.py", "def add(a: int, b: int) -> int:\n    return a + b\n"),
        (
            "test_calc.py",
            "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
        ),
    ]);
    let tool_dir = tempfile::tempdir().unwrap();
    let runner_script = tool_dir.path().join("custom_pytest_wrapper.py");
    let base_runner_body = r#"import importlib.util, os, sys, xml.etree.ElementTree as ET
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
    tc = ET.SubElement(suite, "testcase", classname="test_calc", name=name)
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
    fs::write(&runner_script, format!("# tool-version-1\n{base_runner_body}")).unwrap();

    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    ws.tests.runners.insert(
        Runner::Pytest,
        vec![
            python_executable(),
            runner_script.to_string_lossy().into_owned(),
        ],
    );

    let r1 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r1.ok, "{r1:?}");
    assert_eq!(r1.evidence().checks_executed, 1);

    let r2 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r2.ok);
    assert_eq!(r2.evidence().checks_executed, 0);
    assert_eq!(r2.evidence().checks_reused, 1);

    let suite_policy = SandboxPolicy::default().with_extra_read_path(&runner_script);
    let mut suite_res1 = VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    };
    ws.tests
        .verify_selected_suites_cached_with_sandbox(
            &ws.registry,
            &ws.repo.graph,
            None,
            Some(&ws.verification_cache),
            &suite_policy,
            &mut suite_res1,
        )
        .unwrap();
    assert!(suite_res1.ok, "{suite_res1:?}");
    assert_eq!(suite_res1.evidence().checks_executed, 1);

    let mut suite_res2 = VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    };
    ws.tests
        .verify_selected_suites_cached_with_sandbox(
            &ws.registry,
            &ws.repo.graph,
            None,
            Some(&ws.verification_cache),
            &suite_policy,
            &mut suite_res2,
        )
        .unwrap();
    assert!(suite_res2.ok, "{suite_res2:?}");
    assert_eq!(suite_res2.evidence().checks_executed, 0);
    assert_eq!(suite_res2.evidence().checks_reused, 1);

    fs::write(&runner_script, format!("# tool-version-2\n{base_runner_body}")).unwrap();
    let mut suite_res3 = VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    };
    ws.tests
        .verify_selected_suites_cached_with_sandbox(
            &ws.registry,
            &ws.repo.graph,
            None,
            Some(&ws.verification_cache),
            &suite_policy,
            &mut suite_res3,
        )
        .unwrap();
    assert!(suite_res3.ok, "{suite_res3:?}");
    assert_eq!(
        suite_res3.evidence().checks_executed,
        1,
        "editing suite tool script must invalidate evidence and force recomputation"
    );

    fs::create_dir_all(repo_dir.path().join("generated")).unwrap();
    fs::write(repo_dir.path().join("generated/types.gen.py"), "VER = 1\n").unwrap();
    let r_gen1 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r_gen1.ok);
    assert_eq!(r_gen1.evidence().checks_executed, 1);

    fs::write(repo_dir.path().join("generated/types.gen.py"), "VER = 2\n").unwrap();
    let r_gen2 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r_gen2.ok);
    assert_eq!(
        r_gen2.evidence().checks_executed,
        1,
        "modifying generated file on disk must invalidate evidence"
    );

    fs::write(repo_dir.path().join("libnative.so"), b"NATIVE-V1").unwrap();
    let r_nat1 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r_nat1.ok);
    assert_eq!(r_nat1.evidence().checks_executed, 1);

    fs::write(repo_dir.path().join("libnative.so"), b"NATIVE-V2").unwrap();
    let r_nat2 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r_nat2.ok);
    assert_eq!(
        r_nat2.evidence().checks_executed,
        1,
        "modifying native library on disk must invalidate evidence"
    );

    ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

    let mut db_graph = ws.repo.graph.clone();
    let mut add_node = db_graph.find_by_module_and_name("calc", "add").unwrap().clone();
    add_node.edges.push(Edge {
        to: "effect:db:sqlite3.connect".into(),
        kind: EdgeKind::EffectDb,
    });
    db_graph.upsert_node(add_node);
    let m1 = ws.verify_graph(&db_graph, &[]);
    let m2 = ws.verify_graph(&db_graph, &[]);
    assert!(m1.ok && m2.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "mutable external input (EffectDb) must never be reused from cache"
    );
    assert_eq!(m2.evidence().decisions[0].class, CheckDeterminismClass::NonDeterministic);
    assert_eq!(m2.evidence().decisions[0].outcome, EvidenceOutcome::Bypassed);
    assert_eq!(m2.evidence().decisions[0].reason, EvidenceReason::MutableExternalInput);

    let mut unknown_graph = ws.repo.graph.clone();
    let mut unk_node = unknown_graph
        .find_by_module_and_name("calc", "add")
        .unwrap()
        .clone();
    unk_node.contract.behavior_tags.push("unknown_input".into());
    unknown_graph.upsert_node(unk_node);
    let u1 = ws.verify_graph(&unknown_graph, &[]);
    let u2 = ws.verify_graph(&unknown_graph, &[]);
    assert!(u1.ok && u2.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "unknown/uncertain input must conservatively bypass cache and rerun every time"
    );
    assert_eq!(u2.evidence().decisions[0].outcome, EvidenceOutcome::Bypassed);
    assert_eq!(u2.evidence().decisions[0].reason, EvidenceReason::UnknownInput);
}

#[test]
fn evidence_decisions_for_428_are_redacted_and_disk_memory_stay_bounded_per_377() {
    let _env = env_lock();
    let repo_dir = make_repo(&[(
        "app.py",
        "def run() -> int:\n    return 1\n",
    )]);
    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    let _calls = attach_counting_verifier(&mut ws);

    ws.verification_cache.set_config(VerificationCacheConfig {
        max_bytes: 16 * 1024,
        max_entries: 3,
        default_ttl_secs: None,
        seeded_ttl_secs: 60,
        enabled: true,
        non_determinism_policy: NonDeterminismPolicy::AllowSeededBounded,
    });

    for idx in 0..8 {
        let mut g = ws.repo.graph.clone();
        let mut node = g.find_by_module_and_name("app", "run").unwrap().clone();
        node.body = format!("def run() -> int:\n    return {idx}");
        node.symbol_spans.clear();
        g.upsert_node(node);
        let res = ws.verify_graph(&g, &[]);
        assert!(res.ok);
    }

    let stats = ws.verification_cache.stats();
    assert!(
        stats.stored_entries <= 3,
        "verification cache entries must stay bounded: {stats:?}"
    );
    assert!(
        stats.stored_bytes <= 16 * 1024,
        "verification cache bytes must stay bounded: {stats:?}"
    );
    assert!(stats.evictions >= 5, "expected LRU evictions: {stats:?}");

    let mem_report = ws.memory_attribution();
    let vc_metrics = mem_report
        .caches
        .iter()
        .find(|c| c.name == "verification_cache")
        .expect("verification_cache metrics present");
    assert_eq!(vc_metrics.budget_bytes, 16 * 1024);
    assert!(vc_metrics.resident_bytes <= vc_metrics.budget_bytes);
    assert!(!vc_metrics.is_over_budget);

    let mut reg = RedactionRegistry::new();
    reg.register_secret_bytes(b"SUPER_SECRET_TOKEN_402");
    reg.register_opaque_identifier("restricted_mod::secret_fn");
    let mut ver = VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    };
    ver.evidence_mut().record(ket_core::EvidenceDecision {
        check_id: "witness:restricted_mod::secret_fn".into(),
        class: CheckDeterminismClass::EnvironmentDependent,
        outcome: EvidenceOutcome::Bypassed,
        reason: EvidenceReason::ConfidentialOrSecretBypass,
        actual_executed: true,
        detail: Some("token=SUPER_SECRET_TOKEN_402".into()),
    });
    reg.redact_verification_result(&mut ver);
    let d = &ver.evidence().decisions[0];
    assert!(
        !d.check_id.contains("restricted_mod::secret_fn"),
        "opaque identifier must be redacted from evidence check_id: {d:?}"
    );
    assert!(
        !d.detail
            .as_deref()
            .unwrap_or_default()
            .contains("SUPER_SECRET_TOKEN_402"),
        "secret value must be redacted from evidence detail: {d:?}"
    );
}

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let prev = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, prev }
    }

    fn unset(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(ref prev) = self.prev {
            std::env::set_var(self.key, prev);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

fn absolute_python() -> String {
    let out = std::process::Command::new(python_executable())
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[cfg(unix)]
fn write_python_tool(path: &Path, version: u32, python: &str) {
    fs::write(
        path,
        format!("#!/bin/sh\n# ket-test-python-tool-v{version}\nexec {python} \"$@\"\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn py_typecheck_decision(res: &VerificationResult) -> ket_core::EvidenceDecision {
    res.evidence()
        .decisions
        .iter()
        .find(|d| d.check_id == "typecheck:py")
        .cloned()
        .unwrap_or_else(|| panic!("missing typecheck:py decision: {:?}", res.evidence()))
}

#[cfg(unix)]
fn assert_py_group_reused(res: &VerificationResult, context: &str) {
    assert!(res.ok, "{context}: {res:?}");
    let d = py_typecheck_decision(res);
    assert!(!d.actual_executed, "{context}: unchanged py group must reuse evidence: {d:?}");
    assert_eq!(d.outcome, EvidenceOutcome::Reused, "{context}: {d:?}");
}

#[cfg(unix)]
fn assert_py_group_recomputed(res: &VerificationResult, context: &str) {
    let d = py_typecheck_decision(res);
    assert!(
        d.actual_executed,
        "{context}: unchanged py group must actually re-execute after input change: {d:?}"
    );
    assert_ne!(d.outcome, EvidenceOutcome::Reused, "{context}: {d:?}");
}

#[cfg(unix)]
#[test]
fn in_process_tool_env_and_extra_read_changes_recompute_unchanged_language_group() {
    let _lock = env_lock();
    let python = absolute_python();
    let tool_dir = tempfile::tempdir().unwrap();
    let tool = tool_dir.path().join("ket-test-python");
    write_python_tool(&tool, 1, &python);
    let _tool_env = EnvVarGuard::set("KET_PYTHON_CMD", &tool);
    let _seed_env = EnvVarGuard::unset("PYTHONHASHSEED");

    let repo_dir = make_repo(&[
        ("calc.py", "def add(a: int, b: int) -> int:\n    return a + b\n"),
        (
            "ui.ts",
            "export function label(n: number): string {\n  return `n=${n}`;\n}\n",
        ),
    ]);
    let key = ActorKeyPair::generate("alice").unwrap();
    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    ws.register_public_key_agent("alice", &key.public_key_b64, CapabilityPolicy::default());
    ws.tests.runners.clear();

    let base = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(base.ok, "{base:?}");

    let lens = open_lens(&ws, Some("alice"));
    let check_ts_edit = |ws: &KetWorkspaceServer, n: u32| {
        fs::write(
            lens.path().join("ui.ts"),
            format!("export function label(n: number): string {{\n  return `n=${{n + {n}}}`;\n}}\n"),
        )
        .unwrap();
        dry_check_human_lens_with_options(
            lens.path(),
            ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap()
        .verification
    };

    assert_py_group_reused(&check_ts_edit(&ws, 1), "baseline");

    write_python_tool(&tool, 2, &python);
    assert_py_group_recomputed(&check_ts_edit(&ws, 2), "in-place python tool change");

    let rebase = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(rebase.ok, "{rebase:?}");
    assert_py_group_reused(&check_ts_edit(&ws, 3), "re-verified base under new tool");

    let seed_env = EnvVarGuard::set("PYTHONHASHSEED", "402");
    assert_py_group_recomputed(&check_ts_edit(&ws, 4), "python environment change");
    let rebase = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(rebase.ok, "{rebase:?}");
    assert_py_group_reused(&check_ts_edit(&ws, 5), "re-verified base under new env");
    drop(seed_env);
    assert_py_group_reused(
        &check_ts_edit(&ws, 6),
        "environment reverted to one whose base evidence was already verified",
    );

    let base_graph = ws.repo.graph.clone();
    let mut candidate = base_graph.clone();
    let mut ts_node = candidate
        .nodes
        .values()
        .find(|n| n.language == "ts" && n.name == "label")
        .cloned()
        .expect("ts label node");
    ts_node.body = ts_node.body.replace("n=", "m=");
    candidate.upsert_node(ts_node);

    let extra = tool_dir.path().join("extra_input.txt");
    fs::write(&extra, "extra-v1").unwrap();
    let policy = SandboxPolicy::default().with_extra_read_path(&extra);
    let cache = ket_lang::VerificationCache::in_memory(VerificationCacheConfig::default());
    let pool = ket_lang::WarmVerificationPool::new();
    let verify = |base: Option<&SemanticGraph>, known_clean: bool, g: &SemanticGraph, p: &SandboxPolicy| {
        ws.registry
            .verify_polyglot_graph_cached_with_sandbox_options(
                &pool, "evidence-402", base, known_clean, g, &[], &cache, p, false,
            )
            .unwrap()
    };
    let warm_base = verify(None, false, &base_graph, &policy);
    assert!(warm_base.ok, "{warm_base:?}");
    assert!(ket_lang::warm::is_graph_typecheck_cached_clean_for_policy(
        &base_graph,
        &cache,
        &policy
    ));
    assert_py_group_reused(
        &verify(Some(&base_graph), true, &candidate, &policy),
        "warm baseline with extra read input",
    );

    fs::write(&extra, "extra-v2").unwrap();
    let known_after_edit =
        ket_lang::warm::is_graph_typecheck_cached_clean_for_policy(&base_graph, &cache, &policy);
    assert!(
        !known_after_edit,
        "editing an extra read input must invalidate the base clean verdict"
    );
    assert_py_group_recomputed(
        &verify(Some(&base_graph), known_after_edit, &candidate, &policy),
        "extra read input edit",
    );

    let gen_dir = repo_dir.path().join("generated");
    fs::create_dir_all(&gen_dir).unwrap();
    let gen_target = tool_dir.path().join("schema_target.py");
    fs::write(&gen_target, "VERSION = 1\n").unwrap();
    std::os::unix::fs::symlink(&gen_target, gen_dir.join("schema.gen.py")).unwrap();
    let unknown = verify(Some(&base_graph), true, &candidate, &policy);
    let d = py_typecheck_decision(&unknown);
    assert!(
        d.actual_executed,
        "uncertain generated input must recompute even when the caller reports a clean base: {d:?}"
    );
    assert_eq!(d.outcome, EvidenceOutcome::Bypassed);
    assert_eq!(d.reason, EvidenceReason::UnknownInput);
    assert!(
        !ket_lang::warm::is_graph_typecheck_cached_clean_for_policy(&base_graph, &cache, &policy),
        "uncertain generated input must never report a clean base"
    );
}

#[test]
fn missing_tool_and_unknown_plugin_runtime_never_yield_stable_fallback_identity() {
    let _lock = env_lock();
    let repo_dir = make_repo(&[("calc.py", "def add(a: int, b: int) -> int:\n    return a + b\n")]);
    let ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    let graph = ws.repo.graph.clone();

    let ok_env = ket_daemon::verifier::environment(&graph, "toolchain");
    assert!(ok_env.is_ok(), "{ok_env:?}");

    {
        let _tool = EnvVarGuard::set("KET_PYTHON_CMD", "/nonexistent/ket-missing-python-402");
        let err = ket_daemon::verifier::environment(&graph, "toolchain");
        assert!(
            err.as_ref().is_err_and(|e| e.contains("unknown")),
            "hosted attestation environment must fail closed for a missing tool: {err:?}"
        );
        assert_eq!(
            ket_lang::cache::verifier_fingerprint_for_lang_checked(
                "typecheck",
                "py",
                &graph,
                ket_lang::DeterminismTier::DeterministicTypecheck,
                None,
                &SandboxPolicy::default(),
            ),
            Err(EvidenceReason::UnknownInput)
        );
        let r1 = ws.verify_graph(&graph, &[]);
        let r2 = ws.verify_graph(&graph, &[]);
        for r in [&r1, &r2] {
            let d = py_typecheck_decision(r);
            assert!(d.actual_executed, "{d:?}");
            assert_eq!(d.reason, EvidenceReason::UnknownInput, "{d:?}");
        }
    }

    let plugin_dir = tempfile::tempdir().unwrap();
    let entry = plugin_dir.path().join("toy_plugin.bin");
    fs::write(&entry, b"toy").unwrap();
    let pin = ket_lang::ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: entry.to_string_lossy().into_owned(),
        expected_sha512: ket_lang::sha512_hex(b"toy"),
    };
    let missing_rt = ket_lang::ExternalPluginAdapter::new(pin.clone(), SandboxPolicy::default())
        .unwrap()
        .with_runtime("/nonexistent/ket-missing-runtime-402", vec![]);
    assert_eq!(
        ket_lang::LanguageAdapter::verifier_fingerprint_identity_checked(&missing_rt),
        Err(EvidenceReason::UnknownInput)
    );
    assert_eq!(
        ket_lang::LanguageAdapter::verifier_fingerprint_identity(&missing_rt),
        None,
        "unknown plugin runtime must not produce a stable cacheable identity"
    );
    assert_eq!(
        ket_lang::cache::verifier_fingerprint_for_adapter_checked(
            "adapter",
            &missing_rt,
            &graph,
            ket_lang::DeterminismTier::DeterministicUnit,
            None,
            &SandboxPolicy::default(),
        ),
        Err(EvidenceReason::UnknownInput)
    );
    let present_rt = ket_lang::ExternalPluginAdapter::new(pin, SandboxPolicy::default())
        .unwrap()
        .with_runtime(absolute_python(), vec!["-I".into()]);
    assert!(ket_lang::LanguageAdapter::verifier_fingerprint_identity_checked(&present_rt)
        .is_ok_and(|id| id.is_some()));
}

#[test]
fn custom_verifier_short_circuits_rebind_to_tool_environment() {
    let _lock = env_lock();
    let _cc = EnvVarGuard::unset("CC");
    let repo_dir = make_repo(&[
        ("pricing.py", "def tax(x: int) -> int:\n    return x // 10\n"),
        ("shipping.py", "def ship(w: int) -> int:\n    return w * 5\n"),
    ]);
    let key = ActorKeyPair::generate("alice").unwrap();
    let mut ws = KetWorkspaceServer::new(repo_dir.path(), None, McpProfile::Full).unwrap();
    ws.register_public_key_agent("alice", &key.public_key_b64, CapabilityPolicy::default());
    ws.tests.runners.clear();
    let calls = attach_counting_verifier(&mut ws);

    assert!(ws.verify_graph(&ws.repo.graph, &[]).ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let lens = open_lens(&ws, Some("alice"));
    fs::write(
        lens.path().join("pricing.py"),
        "def tax(x: int) -> int:\n    return x // 20\n",
    )
    .unwrap();
    let check = |ws: &KetWorkspaceServer| {
        dry_check_human_lens_with_options(
            lens.path(),
            ws,
            &LensCheckOptions {
                scope: CandidateScopeMode::Frontier,
                actor_id: Some("alice".into()),
                ..LensCheckOptions::default()
            },
        )
        .unwrap()
        .verification
    };
    assert!(check(&ws).ok);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let reused = check(&ws);
    assert!(reused.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 2, "identical environment reuses evidence");
    assert_eq!(reused.evidence().checks_reused, 1);

    let cc = EnvVarGuard::set("CC", "ket-402-cc");
    let after_env = check(&ws);
    assert!(after_env.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "native toolchain environment change must re-execute the custom verifier"
    );
    assert_eq!(after_env.evidence().checks_executed, 1);
    drop(cc);
}
