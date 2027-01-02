//! Integration tests for Issue #98: content-addressed verification cache across
//! `ket_check`, `ket_land`, proposal auto-rebase, promotion gates, per-case red-to-green,
//! determinism tier / `EffectNet` exclusions, LRU bounds, corruption/deletion resilience,
//! and `ket fsck` / native sync isolation.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, SemanticGraph, VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::workspace::maintenance;
use ket_daemon::{init_ket_workspace_in, remote, KetWorkspaceServer, McpProfile};
use ket_lang::suites::Runner;
use ket_lang::{SandboxPolicy, VerificationCacheConfig};
use serde_json::{json, Value};

fn signed_call(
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
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

static RUNNER_ENV_LOCK: Mutex<()> = Mutex::new(());

struct TrustedRunnersGuard {
    _lock: MutexGuard<'static, ()>,
    prev: Option<std::ffi::OsString>,
}

impl TrustedRunnersGuard {
    fn enable() -> Self {
        let lock = RUNNER_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

fn make_py_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("leaf.py"),
        "def rate() -> int:\n    return 10\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pricing.py"),
        "from leaf import rate\n\ndef compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("shipping.py"),
        "def estimate_shipping(weight: int) -> int:\n    return weight * 5\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("settings.toml"),
        "[project]\nname = \"cache-test\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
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
                if node.body.contains("BROKEN_MARKER") {
                    type_errors.push(format!(
                        "Synthetic type error in {}::{}",
                        node.module, node.name
                    ));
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

#[test]
fn repeated_check_land_proposal_rebase_and_integrate_hit_cache_for_pass_and_fail() {
    let dir = make_py_repo();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let key_a = ActorKeyPair::generate("agent-a").unwrap();
    let key_b = ActorKeyPair::generate("agent-b").unwrap();
    let key_op = ActorKeyPair::generate("operator").unwrap();
    ws.register_public_key_agent("agent-a", &key_a.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("agent-b", &key_b.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent(
        "operator",
        &key_op.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let calls = attach_counting_verifier(&mut ws);

    let baseline_ver = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(baseline_ver.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("pricing", "compute_tax")
        .unwrap()
        .id
        .clone();
    let valid_code = "def compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100 + 1\n";
    let pass_witness = json!([{
        "id": "w_tax_pass",
        "description": "tax passes",
        "targetNodes": [tax_id],
        "code": "assert compute_tax(100) == 11"
    }]);

    let chk1 = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-a",
                "symbol": "pricing::compute_tax",
                "code": valid_code,
                "witnesses": pass_witness,
            }),
        )
        .unwrap();
    assert_eq!(chk1["ok"], true, "{chk1}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(chk1["verification"]["timings"]["cacheMisses"], 1);

    let chk2 = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-a",
                "symbol": "pricing::compute_tax",
                "code": valid_code,
                "witnesses": pass_witness,
            }),
        )
        .unwrap();
    assert_eq!(chk2["ok"], true, "{chk2}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "repeated ket_check must hit positive cache without re-invoking verifier"
    );
    assert_eq!(chk2["verification"]["timings"]["cacheHits"], 1);
    assert_eq!(chk2["verification"]["timings"]["cacheMisses"], 0);

    let land_tax = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "pricing::compute_tax",
            "code": valid_code,
            "witnesses": pass_witness,
        }),
        &key_a,
    );
    assert_eq!(land_tax["ok"], true, "{land_tax}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "ket_land on already-checked identical subgraph must hit cache"
    );
    let tax_patch_id = land_tax["patchId"].as_str().unwrap().to_owned();

    let pv_tax = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "pv-tax",
            "author": "agent-a",
            "baseTrack": "staging",
            "patchIds": [tax_patch_id],
        }),
        &key_a,
    );
    assert_eq!(pv_tax["ok"], true, "{pv_tax}");

    let ship_land = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-b",
            "symbol": "shipping::estimate_shipping",
            "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 7\n",
        }),
        &key_b,
    );
    assert_eq!(ship_land["ok"], true, "{ship_land}");
    let ship_patch_id = ship_land["patchId"].as_str().unwrap().to_owned();

    let pv_ship = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "pv-ship",
            "author": "agent-b",
            "baseTrack": "staging",
            "patchIds": [ship_patch_id],
        }),
        &key_b,
    );
    assert_eq!(pv_ship["ok"], true, "{pv_ship}");
    let ship_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "pv-ship",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(ship_integrate["ok"], true, "{ship_integrate}");
    assert_eq!(
        ws.tracks.proposals["pv-tax"].rebase_count, 1,
        "pv-tax must have auto-rebased onto staging@F1"
    );

    let calls_before_rebase_verify = calls.load(Ordering::SeqCst);
    let rebased_ver = ws.verify_proposal("pv-tax").unwrap();
    assert!(rebased_ver.ok, "{rebased_ver:?}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_rebase_verify,
        "verify_proposal after unrelated auto-rebase must hit dirty-cone positive cache"
    );
    assert_eq!(rebased_ver.timings.cache_hits, 1);

    let integrate_tax = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "pv-tax",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(integrate_tax["ok"], true, "{integrate_tax}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_rebase_verify,
        "ket_integrate of rebased proposal must hit positive cache"
    );
    assert_eq!(integrate_tax["verification"]["timings"]["cacheHits"], 1);

    let bad_code = "def compute_tax(subtotal: int) -> int:\n    return BROKEN_MARKER\n";
    let calls_before_fail = calls.load(Ordering::SeqCst);
    let bad_chk1 = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-a",
                "symbol": "pricing::compute_tax",
                "code": bad_code,
            }),
        )
        .unwrap();
    assert_eq!(bad_chk1["ok"], false, "{bad_chk1}");
    assert_eq!(calls.load(Ordering::SeqCst), calls_before_fail + 1);

    let bad_chk2 = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-a",
                "symbol": "pricing::compute_tax",
                "code": bad_code,
            }),
        )
        .unwrap();
    assert_eq!(bad_chk2["ok"], false, "{bad_chk2}");
    assert_eq!(
        bad_chk2["verification"]["typeErrors"],
        bad_chk1["verification"]["typeErrors"]
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_fail + 1,
        "repeated failing ket_check must hit negative cache without re-invoking verifier"
    );
    assert_eq!(bad_chk2["verification"]["timings"]["cacheHits"], 1);

    let bad_land = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "pricing::compute_tax",
            "code": bad_code,
        }),
        &key_a,
    );
    assert_eq!(bad_land["ok"], false, "{bad_land}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_fail + 1,
        "failing ket_land must hit negative cache"
    );
    assert_eq!(bad_land["verification"]["timings"]["cacheHits"], 1);
    let bad_patch_id = bad_land["patchId"].as_str().unwrap().to_owned();

    let pv_bad = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "pv-bad",
            "author": "agent-a",
            "baseTrack": "staging",
            "patchIds": [bad_patch_id],
        }),
        &key_a,
    );
    assert_eq!(pv_bad["ok"], true, "{pv_bad}");

    let extra_ship_land = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-b",
            "symbol": "shipping::estimate_shipping",
            "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 9\n",
        }),
        &key_b,
    );
    assert_eq!(extra_ship_land["ok"], true, "{extra_ship_land}");
    let extra_ship_id = extra_ship_land["patchId"].as_str().unwrap().to_owned();
    let pv_ship2 = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "pv-ship2",
            "author": "agent-b",
            "baseTrack": "staging",
            "patchIds": [extra_ship_id],
        }),
        &key_b,
    );
    assert_eq!(pv_ship2["ok"], true, "{pv_ship2}");
    let extra_ship_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "pv-ship2",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(extra_ship_integrate["ok"], true, "{extra_ship_integrate}");
    assert_eq!(ws.tracks.proposals["pv-bad"].rebase_count, 1);

    let calls_before_bad_rebase = calls.load(Ordering::SeqCst);
    let bad_proposal_ver = ws.verify_proposal("pv-bad").unwrap();
    assert!(!bad_proposal_ver.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_bad_rebase,
        "failing rebased proposal must hit negative dirty-cone cache"
    );
    assert_eq!(bad_proposal_ver.timings.cache_hits, 1);

    let bad_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "pv-bad",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(bad_integrate["ok"], false, "{bad_integrate}");
    assert_eq!(bad_integrate["status"], "verification_failed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_bad_rebase,
        "blocked integration of failing proposal must hit negative cache"
    );
    assert_eq!(bad_integrate["verification"]["timings"]["cacheHits"], 1);

    let metrics = ws.call_tool("ket_metrics", &json!({})).unwrap();
    assert!(
        metrics["verificationCache"]["positiveHits"].as_u64().unwrap() >= 3,
        "{metrics}"
    );
    assert!(
        metrics["verificationCache"]["negativeHits"].as_u64().unwrap() >= 3,
        "{metrics}"
    );
}

#[test]
fn edits_to_target_dep_witness_config_or_fingerprint_produce_distinct_keys() {
    let dir = make_py_repo();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.ensure_agent("agent-a").unwrap();

    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("pricing", "compute_tax")
        .unwrap()
        .id
        .clone();
    let witness_ok = Witness {
        id: "w_tax".into(),
        description: "tax is 10%".into(),
        target_nodes: vec![tax_id.clone()],
        code: "assert compute_tax(100) == 10".into(),
    };

    let r1 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness_ok));
    assert!(r1.ok, "{r1:?}");
    assert!(r1.timings.cache_misses >= 1);

    let r2 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness_ok));
    assert!(r2.ok, "{r2:?}");
    assert!(r2.timings.cache_hits >= 2 && r2.timings.cache_misses == 0, "{r2:?}");

    let witness_bad = Witness {
        id: "w_tax".into(),
        description: "tax is 99%".into(),
        target_nodes: vec![tax_id.clone()],
        code: "assert compute_tax(100) == 99".into(),
    };
    let r_wit_changed = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness_bad));
    assert!(
        !r_wit_changed.ok,
        "editing witness body must bust witness cache and fail"
    );
    assert!(r_wit_changed.timings.cache_misses >= 1);

    let mut dep_edited = ws.repo.graph.clone();
    let mut leaf = dep_edited
        .find_by_module_and_name("leaf", "rate")
        .unwrap()
        .clone();
    leaf.body = "def rate() -> int:\n    return 25".into();
    leaf.symbol_spans.clear();
    dep_edited.upsert_node(leaf);
    let r_dep_changed = ws.verify_graph(&dep_edited, std::slice::from_ref(&witness_ok));
    assert!(
        !r_dep_changed.ok,
        "editing transitive dependency leaf::rate must invalidate pricing::compute_tax witness"
    );
    assert!(r_dep_changed.timings.cache_misses >= 1);

    let mut target_edited = ws.repo.graph.clone();
    let mut tax = target_edited.get_node(&tax_id).unwrap().clone();
    tax.body = "def compute_tax(subtotal: int) -> int:\n    return subtotal * 0".into();
    tax.symbol_spans.clear();
    target_edited.upsert_node(tax);
    let r_target_changed = ws.verify_graph(&target_edited, std::slice::from_ref(&witness_ok));
    assert!(
        !r_target_changed.ok,
        "editing target node must invalidate cache"
    );
    assert!(r_target_changed.timings.cache_misses >= 1);

    let mut cfg_edited = ws.repo.graph.clone();
    let mut cfg_asset = cfg_edited
        .find_by_module_and_name("__assets__", "settings.toml")
        .unwrap()
        .clone();
    cfg_asset.body = "[project]\nname = \"cache-test\"\nversion = \"0.2.0\"\n".into();
    cfg_edited.upsert_node(cfg_asset);
    let r_cfg_changed = ws.verify_graph(&cfg_edited, std::slice::from_ref(&witness_ok));
    assert!(r_cfg_changed.ok, "{r_cfg_changed:?}");
    assert!(
        r_cfg_changed.timings.cache_misses >= 2,
        "editing config asset must produce distinct cache keys for typecheck and witness: {r_cfg_changed:?}"
    );

    ws.verification_cache
        .set_fingerprint_salt(Some("toolchain-v2".into()));
    let r_fp_changed = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness_ok));
    assert!(r_fp_changed.ok, "{r_fp_changed:?}");
    assert!(
        r_fp_changed.timings.cache_misses >= 2,
        "changing verifier fingerprint must invalidate cache: {r_fp_changed:?}"
    );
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
    panic!("python interpreter required for suite test");
}

const SANDBOXED_PYTEST_RUNNER: &str = r#"import importlib.util, os, sys, xml.etree.ElementTree as ET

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
    fn = getattr(mod, name)
    tc = ET.SubElement(suite, "testcase", classname="test_math", name=name)
    try:
        fn()
    except AssertionError as exc:
        failures += 1
        fail = ET.SubElement(tc, "failure", message=str(exc) or "assertion failed")
        fail.text = str(exc) or "assertion failed"

ET.ElementTree(suite).write(junit, encoding="utf-8", xml_declaration=True)
sys.exit(1 if failures else 0)
"#;

fn invocation_count(counter_path: &Path) -> usize {
    fs::read_to_string(counter_path).map_or(0, |s| s.lines().count())
}

#[test]
fn per_case_red_to_green_remains_sound_when_base_or_candidate_hits_cache() {
    let _trust = TrustedRunnersGuard::enable();

    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("calc.py"),
        "def add(a: int, b: int) -> int:\n    return a - b\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("test_calc.py"),
        "from calc import add\n\ndef test_existing():\n    assert add(5, 2) == 3\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.ensure_agent("agent-a").unwrap();
    ws.tests.red_to_green = true;
    ws.tests.runners.insert(
        Runner::Pytest,
        vec![
            python_executable(),
            "-c".into(),
            SANDBOXED_PYTEST_RUNNER.into(),
        ],
    );

    let test_node_id = ws
        .repo
        .graph
        .find_by_module_and_name("__assets__", "test_calc.py")
        .unwrap()
        .id
        .clone();

    let mut vacuous_candidate = ws.repo.graph.clone();
    let mut vacuous_test = vacuous_candidate.get_node(&test_node_id).unwrap().clone();
    vacuous_test.body = "from calc import add\n\ndef test_existing():\n    assert add(5, 2) == 3\n\ndef test_vacuous():\n    assert 1 == 1\n".into();
    vacuous_candidate.upsert_node(vacuous_test);

    let vac1 = ws.verify_graph(&vacuous_candidate, &[]);
    assert!(!vac1.ok, "vacuous test must fail red-to-green: {vac1:?}");
    assert!(
        vac1.witness_results.iter().any(|w| w
            .error
            .as_deref()
            .is_some_and(|e| e.contains("already passes on the base frontier"))),
        "{vac1:?}"
    );
    let misses_after_vac1 = ws.verification_cache.stats().misses;
    assert_eq!(
        vac1.timings.cache_misses, 3,
        "vacuous test compiles once (typecheck miss) + runs green and old_base (2 suite misses) while red hits green: {vac1:?}"
    );
    assert_eq!(
        vac1.timings.cache_hits, 1,
        "vacuous test red graph equals green graph and must hit cache: {vac1:?}"
    );

    let vac2 = ws.verify_graph(&vacuous_candidate, &[]);
    assert!(
        !vac2.ok,
        "cached per-case reports must STILL reject vacuous red-to-green: {vac2:?}"
    );
    assert!(
        vac2.witness_results.iter().any(|w| w
            .error
            .as_deref()
            .is_some_and(|e| e.contains("already passes on the base frontier"))),
        "{vac2:?}"
    );
    assert_eq!(
        ws.verification_cache.stats().misses,
        misses_after_vac1,
        "second vacuous check must hit cache without re-running pytest"
    );
    assert!(vac2.timings.cache_hits >= 3 && vac2.timings.cache_misses == 0);

    let mut fixed_candidate = ws.repo.graph.clone();
    let mut add_node = fixed_candidate
        .find_by_module_and_name("calc", "add")
        .unwrap()
        .clone();
    add_node.body = "def add(a: int, b: int) -> int:\n    return a + b".into();
    add_node.symbol_spans.clear();
    fixed_candidate.upsert_node(add_node);
    let mut real_test = fixed_candidate.get_node(&test_node_id).unwrap().clone();
    real_test.body = "from calc import add\n\ndef test_existing():\n    assert add(2, 0) == 2\n\ndef test_sum():\n    assert add(2, 3) == 5\n".into();
    fixed_candidate.upsert_node(real_test);

    let ok1 = ws.verify_graph(&fixed_candidate, &[]);
    assert!(ok1.ok, "real red-to-green fix must pass: {ok1:?}");
    let misses_after_ok1 = ws.verification_cache.stats().misses;
    assert_eq!(
        ok1.timings.cache_hits, 1,
        "old_base report must hit cache while new green + red reports run: {ok1:?}"
    );
    assert_eq!(
        ok1.timings.cache_misses, 3,
        "typecheck + green + red must miss cache: {ok1:?}"
    );

    let ok2 = ws.verify_graph(&fixed_candidate, &[]);
    assert!(ok2.ok, "cached real red-to-green fix must pass: {ok2:?}");
    assert_eq!(
        ws.verification_cache.stats().misses,
        misses_after_ok1,
        "repeated real red-to-green check must hit cache for all three reports"
    );
    assert!(ok2.timings.cache_hits >= 3 && ok2.timings.cache_misses == 0);
}

#[test]
fn effect_net_and_probes_bypass_verification_cache() {
    let _trust = TrustedRunnersGuard::enable();

    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("net_mod.py"),
        "def fetch_remote():\n    return requests.get('https://example.invalid')\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.ensure_agent("agent-a").unwrap();
    let calls = attach_counting_verifier(&mut ws);

    let r1 = ws.verify_graph(&ws.repo.graph, &[]);
    let r2 = ws.verify_graph(&ws.repo.graph, &[]);
    assert!(r1.ok && r2.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "EffectNet subgraph must never be served from verification cache"
    );
    assert!(ws.verification_cache.stats().bypassed_non_deterministic >= 2);

    let probe_dir = tempfile::tempdir().unwrap();
    let probe_counter = probe_dir.path().join("probe.log");
    let probe_script = probe_dir.path().join("probe.py");
    let counter_lit = probe_counter.to_string_lossy().replace('\\', "/");
    fs::write(
        &probe_script,
        format!("open(\"{counter_lit}\", \"a\", encoding=\"utf-8\").write(\"probe\\n\")\n"),
    )
    .unwrap();
    ws.tests.probes.push(vec![
        python_executable(),
        probe_script.to_string_lossy().into_owned(),
    ]);
    let mut probe_policy = SandboxPolicy::default().with_unsafe_allow_unsandboxed(true);
    probe_policy.force_unavailable_for_test = true;
    assert_eq!(
        ws.tests
            .probe_with_sandbox(&ws.registry, &ws.repo.graph, &probe_policy)
            .unwrap(),
        None
    );
    assert_eq!(
        ws.tests
            .probe_with_sandbox(&ws.registry, &ws.repo.graph, &probe_policy)
            .unwrap(),
        None
    );
    assert_eq!(
        invocation_count(&probe_counter),
        2,
        "Loop-2 probes must never be cached"
    );
}

#[test]
fn unsandboxed_witnesses_bypass_verification_cache() {
    let dir = make_py_repo();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.set_unsafe_unsandboxed_witnesses(true);
    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("pricing", "compute_tax")
        .unwrap()
        .id
        .clone();
    let witness = Witness {
        id: "w_unsafe_bypass".into(),
        description: "tax is 10%".into(),
        target_nodes: vec![tax_id],
        code: "assert compute_tax(100) == 10".into(),
    };

    let caps = ket_lang::probe_sandbox_capabilities_uncached();
    let r1 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness));
    assert!(r1.ok, "{r1:?}");
    if caps.full_isolation() {
        assert!(
            r1.sandbox
                .as_ref()
                .is_some_and(|s| s.enforced && !s.unsafe_unsandboxed),
            "available OS sandbox must NOT be bypassed by unsafe_unsandboxed_witnesses: {:?}",
            r1.sandbox
        );
    } else {
        assert!(
            r1.sandbox
                .as_ref()
                .is_some_and(|s| s.unsafe_unsandboxed && !s.enforced),
            "expected unsandboxed fallback telemetry when OS sandbox is unavailable: {:?}",
            r1.sandbox
        );
    }
    let bypasses_after_first = ws.verification_cache.stats().bypassed_non_deterministic;
    assert!(bypasses_after_first >= 1);

    let r2 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&witness));
    assert!(r2.ok, "{r2:?}");
    assert!(
        ws.verification_cache.stats().bypassed_non_deterministic > bypasses_after_first,
        "repeated unsafe_allow_unsandboxed policy must bypass cache instead of hitting it"
    );
    assert_eq!(
        r2.timings.cache_hits, 1,
        "only static typecheck should hit cache while unsafe policy witness bypasses: {r2:?}"
    );

    let mut fallback_policy = SandboxPolicy::default().with_unsafe_allow_unsandboxed(true);
    fallback_policy.force_unavailable_for_test = true;
    let pool = ket_lang::WarmVerificationPool::new();
    let bypasses_before_fallback = ws.verification_cache.stats().bypassed_non_deterministic;
    let r_fallback = ws
        .registry
        .verify_polyglot_graph_cached_with_sandbox(
            &pool,
            "fallback-cache-bypass",
            None,
            false,
            &ws.repo.graph,
            std::slice::from_ref(&witness),
            &ws.verification_cache,
            &fallback_policy,
        )
        .unwrap();
    assert!(r_fallback.ok, "{r_fallback:?}");
    assert!(
        r_fallback
            .sandbox
            .as_ref()
            .is_some_and(|s| s.unsafe_unsandboxed && !s.enforced),
        "expected unsandboxed fallback telemetry when OS sandbox is unavailable: {:?}",
        r_fallback.sandbox
    );
    assert!(
        ws.verification_cache.stats().bypassed_non_deterministic > bypasses_before_fallback,
        "unsandboxed fallback run must bypass verification cache"
    );
}

#[test]
fn disk_cache_persists_positive_and_negative_verdicts_across_workspace_reopen() {
    let dir = make_py_repo();
    let tax_id = {
        let mut ws1 = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        ws1.ensure_agent("agent-a").unwrap();
        let id = ws1
            .repo
            .graph
            .find_by_module_and_name("pricing", "compute_tax")
            .unwrap()
            .id
            .clone();
        let pass_wit = Witness {
            id: "w_persist_ok".into(),
            description: "passes".into(),
            target_nodes: vec![id.clone()],
            code: "assert compute_tax(100) == 10".into(),
        };
        let r_ok = ws1.verify_graph(&ws1.repo.graph, std::slice::from_ref(&pass_wit));
        assert!(r_ok.ok && r_ok.timings.cache_misses >= 2, "{r_ok:?}");

        let fail_wit = Witness {
            id: "w_persist_fail".into(),
            description: "fails".into(),
            target_nodes: vec![id.clone()],
            code: "assert compute_tax(100) == 999".into(),
        };
        let r_fail = ws1.verify_graph(&ws1.repo.graph, std::slice::from_ref(&fail_wit));
        assert!(!r_fail.ok && r_fail.timings.cache_misses >= 1, "{r_fail:?}");
        id
    };

    let ws2 = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let pass_wit = Witness {
        id: "w_persist_ok".into(),
        description: "passes".into(),
        target_nodes: vec![tax_id.clone()],
        code: "assert compute_tax(100) == 10".into(),
    };
    let r_ok2 = ws2.verify_graph(&ws2.repo.graph, std::slice::from_ref(&pass_wit));
    assert!(
        r_ok2.ok && r_ok2.timings.cache_hits >= 2 && r_ok2.timings.cache_misses == 0,
        "reopened workspace must serve positive verdicts from .ket/cache: {r_ok2:?}"
    );

    let fail_wit = Witness {
        id: "w_persist_fail".into(),
        description: "fails".into(),
        target_nodes: vec![tax_id],
        code: "assert compute_tax(100) == 999".into(),
    };
    let r_fail2 = ws2.verify_graph(&ws2.repo.graph, std::slice::from_ref(&fail_wit));
    assert!(
        !r_fail2.ok && r_fail2.timings.cache_hits >= 2 && r_fail2.timings.cache_misses == 0,
        "reopened workspace must serve negative verdicts from .ket/cache: {r_fail2:?}"
    );
}

#[test]
fn cache_eviction_corruption_deletion_fsck_and_native_sync_isolation() {
    let dir = make_py_repo();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, alice) = init_ket_workspace_in(dir.path(), "alice", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    ws.verification_cache.set_config(VerificationCacheConfig {
        max_bytes: 512 * 1024,
        max_entries: 2,
        default_ttl_secs: None,
        seeded_ttl_secs: 60,
        enabled: true,
        ..VerificationCacheConfig::default()
    });

    for v in 1..=4 {
        let code = format!("def estimate_shipping(weight: int) -> int:\n    return weight * {v}\n");
        let chk = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "alice",
                    "symbol": "shipping::estimate_shipping",
                    "code": code,
                }),
            )
            .unwrap();
        assert_eq!(chk["ok"], true, "{chk}");
    }

    let stats = ws.verification_cache.stats();
    assert!(
        stats.stored_entries <= 2,
        "LRU bound max_entries=2 violated: {stats:?}"
    );
    assert!(
        stats.evictions >= 2,
        "expected LRU evictions: {stats:?}"
    );

    let cache_dir = dir.path().join(".ket/cache");
    assert!(cache_dir.is_dir(), "expected .ket/cache to exist on disk");

    let prep = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "symbol": "shipping::estimate_shipping",
                "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 11\n",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    let mut unsigned: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut unsigned, &alice).unwrap();
    let landed = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice",
                "symbol": "shipping::estimate_shipping",
                "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 11\n",
                "clientSignature": unsigned.signature,
            }),
        )
        .unwrap();
    assert_eq!(landed["ok"], true, "{landed}");

    let corrupt_file = cache_dir.join("v1/aa/corrupt_entry.json");
    fs::create_dir_all(corrupt_file.parent().unwrap()).unwrap();
    fs::write(&corrupt_file, b"{not valid json!!!").unwrap();

    let fsck_corrupt = maintenance::fsck(dir.path(), false, None).unwrap();
    assert!(
        fsck_corrupt.starts_with("OK.") && fsck_corrupt.contains("1 corrupt"),
        "ket fsck must pass and report corrupt cache non-fatally: {fsck_corrupt}"
    );

    let fsck_repair = maintenance::fsck(dir.path(), true, None).unwrap();
    assert!(
        fsck_repair.starts_with("OK.") && fsck_repair.contains("1 pruned"),
        "ket fsck --repair must prune corrupt cache entries: {fsck_repair}"
    );
    assert!(!corrupt_file.exists());

    fs::remove_dir_all(&cache_dir).unwrap();
    let fsck_deleted = maintenance::fsck(dir.path(), false, None).unwrap();
    assert!(
        fsck_deleted.starts_with("OK."),
        "ket fsck must pass after .ket/cache deletion: {fsck_deleted}"
    );

    let after_delete = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "shipping::estimate_shipping",
                "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 11\n",
            }),
        )
        .unwrap();
    assert_eq!(after_delete["ok"], true, "{after_delete}");
    assert!(
        cache_dir.is_dir(),
        ".ket/cache must repopulate cleanly after deletion"
    );

    let remote_dir = tempfile::tempdir().unwrap();
    let transfer = remote::push(&ws, remote_dir.path()).unwrap();
    assert_eq!(transfer.frontier, "F1");
    assert!(
        !remote_dir.path().join("cache").exists(),
        "native sync must never push .ket/cache"
    );
}

#[test]
fn config_only_asset_change_never_collides_across_different_clean_graphs() {
    let dir_a = tempfile::tempdir().unwrap();
    fs::write(
        dir_a.path().join("mod_a.py"),
        "def ok_fn(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("pyproject.toml"),
        "[project]\nname = \"shared\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let dir_b = tempfile::tempdir().unwrap();
    fs::write(
        dir_b.path().join("mod_b.py"),
        "def bad_fn(x: int) -> int:\n    return x + \n",
    )
    .unwrap();
    fs::write(
        dir_b.path().join("pyproject.toml"),
        "[project]\nname = \"shared\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let reg = ket_lang::create_default_language_registry();
    let base_a = reg.ingest_polyglot_repo(dir_a.path()).unwrap().graph;
    let base_b = reg.ingest_polyglot_repo(dir_b.path()).unwrap().graph;

    let edit_cfg = |base: &SemanticGraph| {
        let mut g = base.clone();
        let mut cfg = g
            .find_by_module_and_name("__assets__", "pyproject.toml")
            .unwrap()
            .clone();
        cfg.body = "[project]\nname = \"shared\"\nversion = \"0.2.0\"\n".into();
        g.upsert_node(cfg);
        g
    };
    let cand_a = edit_cfg(&base_a);
    let cand_b = edit_cfg(&base_b);

    let pool = ket_lang::WarmVerificationPool::new();
    let shared_cache = ket_lang::VerificationCache::in_memory(VerificationCacheConfig::default());

    let res_a = reg
        .verify_polyglot_graph_cached(
            &pool,
            "cfg-a",
            Some(&base_a),
            true,
            &cand_a,
            &[],
            &shared_cache,
        )
        .unwrap();
    assert!(res_a.ok, "graph A should pass: {res_a:?}");

    let res_b = reg
        .verify_polyglot_graph_cached(
            &pool,
            "cfg-b",
            Some(&base_b),
            true,
            &cand_b,
            &[],
            &shared_cache,
        )
        .unwrap();
    assert!(
        !res_b.ok && res_b.timings.cache_hits == 0,
        "graph B with identical config-only edit must NEVER hit graph A's cached pass: {res_b:?}"
    );
}

#[test]
fn network_cache_exclusion_relies_on_sandbox_policy_and_not_substring_heuristics() {
    let dir = make_py_repo();
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("pricing", "compute_tax")
        .unwrap()
        .id
        .clone();

    let literal_wit = Witness {
        id: "w_literal_fetch".into(),
        description: "contains string fetch( without network effect".into(),
        target_nodes: vec![tax_id.clone()],
        code: "assert 'fetch(' in 'call fetch()' and compute_tax(100) == 10".into(),
    };
    let r1 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&literal_wit));
    assert!(r1.ok, "{r1:?}");
    let r2 = ws.verify_graph(&ws.repo.graph, std::slice::from_ref(&literal_wit));
    assert!(
        r2.ok && r2.timings.cache_hits >= 2 && r2.timings.cache_misses == 0,
        "sandboxed witness with literal 'fetch(' must cache: {r2:?}"
    );

    let plain_wit = Witness {
        id: "w_plain_allow_net".into(),
        description: "plain witness".into(),
        target_nodes: vec![tax_id],
        code: "assert compute_tax(100) == 10".into(),
    };
    let allow_net_policy = SandboxPolicy::default().with_allow_network(true);
    let pool = ket_lang::WarmVerificationPool::new();
    let bypasses_before = ws.verification_cache.stats().bypassed_non_deterministic;
    let rn1 = ws
        .registry
        .verify_polyglot_graph_cached_with_sandbox(
            &pool,
            "net-pol",
            None,
            false,
            &ws.repo.graph,
            std::slice::from_ref(&plain_wit),
            &ws.verification_cache,
            &allow_net_policy,
        )
        .unwrap();
    assert!(rn1.ok, "{rn1:?}");
    let rn2 = ws
        .registry
        .verify_polyglot_graph_cached_with_sandbox(
            &pool,
            "net-pol",
            None,
            false,
            &ws.repo.graph,
            std::slice::from_ref(&plain_wit),
            &ws.verification_cache,
            &allow_net_policy,
        )
        .unwrap();
    assert!(rn2.ok, "{rn2:?}");
    assert!(
        ws.verification_cache.stats().bypassed_non_deterministic >= bypasses_before + 2,
        "allow_network=true policy must bypass witness cache on every run"
    );
}
