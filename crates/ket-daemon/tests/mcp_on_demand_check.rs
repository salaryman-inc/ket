//! Integration tests for Issue #189: on-demand `ket_check` verification mode,
//! targeted `symbol`/`nodeId`/`file`/`module`/`witnessId`/`testsOnly`/`typecheckOnly` runs,
//! read ACL & confidentiality enforcement, `KET_TRUST_PROJECT_RUNNERS` gating, and
//! compiler-style plain-text `summary` formatting on `ket_check` and `ket_land`.

use ket_core::{
    ConfidentialityMode, VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{sign_read_args, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static TRUST_ENV_LOCK: Mutex<()> = Mutex::new(());

struct TrustEnvGuard {
    prev: Option<std::ffi::OsString>,
}

impl TrustEnvGuard {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var_os("KET_TRUST_PROJECT_RUNNERS");
        match val {
            Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
            None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
        }
        Self { prev }
    }
}

impl Drop for TrustEnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
            None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
        }
    }
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

#[test]
fn on_demand_ket_check_baseline_targeting_caching_and_no_frontier_mutation() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/shipping.ts"),
        "export function computeShipping(amount: number): number {\n  return amount > 5000 ? 0 : 500;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__pricing", "computeTax")
        .unwrap()
        .id
        .clone();
    let ship_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__shipping", "computeShipping")
        .unwrap()
        .id
        .clone();

    ws.repo.register_witness(Witness {
        id: "w_tax".into(),
        description: "tax unit witness".into(),
        code: "assert(computeTax(100) === 8)".into(),
        target_nodes: vec![tax_id],
    });
    ws.repo.register_witness(Witness {
        id: "w_shipping".into(),
        description: "shipping unit witness".into(),
        code: "assert(computeShipping(100) === 500)".into(),
        target_nodes: vec![ship_id.clone()],
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    ws.set_custom_verifier(Some(Arc::new(move |_graph, witnesses| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        let witness_results = witnesses
            .iter()
            .map(|w| WitnessResult {
                witness_id: w.id.clone(),
                description: w.description.clone(),
                passed: true,
                error: None,
                sandbox: None,
                counterexample: None,
            })
            .collect();
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results,
            timings: VerificationTimings {
                typecheck_ms: 12.0,
                witnesses_ms: 5.0,
                total_ms: 17.0,
                ..VerificationTimings::default()
            },
            sandbox: None,
        }
    })));

    let frontier_before = ws.repo.frontier_id();
    let log_len_before = ws.log.entries.len();

    let baseline = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(baseline["ok"], true, "{baseline}");
    assert_eq!(baseline["dryRun"], true);
    assert_eq!(baseline["mode"], "on_demand");
    assert_eq!(baseline["frontier"], frontier_before);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let wit_ids: Vec<&str> = baseline["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert!(wit_ids.contains(&"w_tax"), "{baseline}");
    assert!(wit_ids.contains(&"w_shipping"), "{baseline}");
    let summary = baseline["summary"].as_str().unwrap();
    assert!(
        summary.starts_with("PASS (")
            && summary.contains("0 type errors")
            && summary.contains("2/2 witnesses passed"),
        "{summary}"
    );

    let cached = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(cached["ok"], true, "{cached}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "repeated on-demand ket_check must hit VerificationCache"
    );
    assert!(
        cached["summary"].as_str().unwrap().contains("[cached]"),
        "cached response summary should note cache hit: {}",
        cached["summary"]
    );

    let by_symbol = ws
        .call_tool(
            "ket_check",
            &json!({ "symbol": "src__pricing::computeTax" }),
        )
        .unwrap();
    assert_eq!(by_symbol["ok"], true, "{by_symbol}");
    let sym_wits: Vec<&str> = by_symbol["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert_eq!(sym_wits, vec!["w_tax"], "{by_symbol}");

    let by_node_id = ws
        .call_tool("ket_check", &json!({ "nodeId": ship_id }))
        .unwrap();
    let node_wits: Vec<&str> = by_node_id["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert_eq!(node_wits, vec!["w_shipping"], "{by_node_id}");

    let by_file = ws
        .call_tool("ket_check", &json!({ "file": "src/pricing.ts" }))
        .unwrap();
    let file_wits: Vec<&str> = by_file["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert_eq!(file_wits, vec!["w_tax"], "{by_file}");

    let by_witness = ws
        .call_tool(
            "ket_check",
            &json!({ "witnessId": "w_shipping", "testsOnly": true }),
        )
        .unwrap();
    assert_eq!(by_witness["ok"], true, "{by_witness}");
    assert_eq!(by_witness["testsOnly"], true);
    assert_eq!(by_witness["verification"]["timings"]["typecheckMs"], 0.0);
    let w_only: Vec<&str> = by_witness["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert_eq!(w_only, vec!["w_shipping"], "{by_witness}");
    assert!(
        by_witness["summary"]
            .as_str()
            .unwrap()
            .contains("typecheck skipped (testsOnly)"),
        "{}",
        by_witness["summary"]
    );

    let tc_only = ws
        .call_tool("ket_check", &json!({ "typecheckOnly": true }))
        .unwrap();
    assert_eq!(tc_only["ok"], true, "{tc_only}");
    assert_eq!(tc_only["typecheckOnly"], true);
    assert!(tc_only["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(
        tc_only["summary"]
            .as_str()
            .unwrap()
            .contains("tests skipped (typecheckOnly)"),
        "{}",
        tc_only["summary"]
    );

    let missing_witness = ws
        .call_tool("ket_check", &json!({ "witnessId": "w_does_not_exist" }))
        .unwrap_err();
    assert!(
        missing_witness.contains("Unknown witnessId"),
        "{missing_witness}"
    );

    let conflict_flags = ws
        .call_tool(
            "ket_check",
            &json!({ "testsOnly": true, "typecheckOnly": true }),
        )
        .unwrap_err();
    assert!(
        conflict_flags.contains("cannot set both"),
        "{conflict_flags}"
    );

    let tc_with_witness = ws
        .call_tool(
            "ket_check",
            &json!({ "typecheckOnly": true, "witnessId": "w_tax" }),
        )
        .unwrap_err();
    assert!(
        tc_with_witness.contains("cannot combine"),
        "{tc_with_witness}"
    );

    let edit_with_tests_only = ws
        .call_tool(
            "ket_check",
            &json!({
                "symbol": "src__pricing::computeTax",
                "edits": [{ "old": "0.08", "new": "0.09" }],
                "testsOnly": true
            }),
        )
        .unwrap_err();
    assert!(
        edit_with_tests_only.contains("cannot combine"),
        "{edit_with_tests_only}"
    );

    assert_eq!(
        ws.repo.frontier_id(),
        frontier_before,
        "ket_check must never advance the Frontier"
    );
    assert_eq!(
        ws.log.entries.len(),
        log_len_before,
        "ket_check must never append log entries"
    );
    assert!(ws.repo.pending_patches.is_empty());
}

#[test]
fn on_demand_ket_check_enforces_read_acls_and_confidentiality() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/public.ts"),
        "export function publicPrice(x: number): number {\n  return x + 1;\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/vault.ts"),
        "export function secretFormula(): string {\n  return 'VAULT_TOP_SECRET';\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/opaque.ts"),
        "export function opaqueKernel(): number {\n  return 42;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));

    let admin = ActorKeyPair::generate("admin").unwrap();
    let admin_enc = ActorEncryptionKeyPair::generate_bound(&admin).unwrap();
    let mut admin_pol = CapabilityPolicy::default();
    admin_pol.grant_operator_capabilities();
    ws.register_public_key_agent("admin", &admin.public_key_b64, admin_pol);
    ws.register_actor_encryption_key(&admin_enc.public_only(), Some(&admin))
        .unwrap();
    ws.set_module_confidentiality(
        "code/opaque",
        "src__opaque",
        ConfidentialityMode::OpaqueScope,
        Some(&admin),
        Some(&admin_enc),
        None,
    )
    .unwrap();

    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["src__public".into()],
            ..CapabilityPolicy::default()
        },
    );

    let public_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__public", "publicPrice")
        .unwrap()
        .id
        .clone();
    let vault_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__vault", "secretFormula")
        .unwrap()
        .id
        .clone();

    ws.repo.register_witness(Witness {
        id: "w_public".into(),
        description: "public price check".into(),
        code: "assert(publicPrice(1) === 2)".into(),
        target_nodes: vec![public_id],
    });
    ws.repo.register_witness(Witness {
        id: "w_vault".into(),
        description: "vault formula check".into(),
        code: "assert(secretFormula() === 'VAULT_TOP_SECRET')".into(),
        target_nodes: vec![vault_id],
    });

    ws.set_custom_verifier(Some(Arc::new(|_graph, witnesses| {
        let witness_results = witnesses
            .iter()
            .map(|w| WitnessResult {
                witness_id: w.id.clone(),
                description: w.description.clone(),
                passed: w.id != "w_vault",
                error: (w.id == "w_vault")
                    .then(|| "VAULT_TOP_SECRET mismatch in secretFormula".to_string()),
                sandbox: None,
                counterexample: None,
            })
            .collect();
        VerificationResult {
            ok: false,
            type_errors: vec![
                "src/vault.ts(2,3): error TS2322: secretFormula leak detail".into(),
                "src/opaque.ts(2,3): error TS2322: opaqueKernel internal error".into(),
            ],
            witness_results,
            timings: VerificationTimings {
                total_ms: 24.0,
                ..VerificationTimings::default()
            },
            sandbox: None,
        }
    })));

    for denied_args in [
        json!({ "actorId": "bob", "file": "src/vault.ts" }),
        json!({ "actorId": "bob", "symbol": "src__vault::secretFormula" }),
        json!({ "actorId": "bob", "module": "src__vault" }),
        json!({ "actorId": "bob", "witnessId": "w_vault" }),
        json!({ "actorId": "bob", "file": "src/opaque.ts" }),
    ] {
        let resp = ws.call_tool("ket_check", &denied_args).unwrap();
        assert_eq!(
            resp["ok"], false,
            "expected rejection for {denied_args}: {resp}"
        );
        assert_eq!(resp["status"], "security_rejected", "{resp}");
        let serialized = resp.to_string();
        assert!(
            !serialized.contains("VAULT_TOP_SECRET")
                && !serialized.contains("opaqueKernel")
                && !serialized.contains("secretFormula"),
            "rejected response leaked restricted details: {serialized}"
        );
    }

    let broad_bob = ws
        .call_tool("ket_check", &json!({ "actorId": "bob" }))
        .unwrap();
    assert_eq!(broad_bob["ok"], false, "{broad_bob}");
    let broad_str = broad_bob.to_string();
    assert!(
        !broad_str.contains("vault.ts")
            && !broad_str.contains("src__vault")
            && !broad_str.contains("secretFormula")
            && !broad_str.contains("VAULT_TOP_SECRET")
            && !broad_str.contains("opaque.ts")
            && !broad_str.contains("opaqueKernel")
            && !broad_str.contains("w_vault"),
        "restricted/opaque module details must never appear in on-demand output: {broad_str}"
    );
    assert!(
        broad_bob["summary"]
            .as_str()
            .unwrap()
            .contains("[REDACTED: diagnostic in restricted module]"),
        "{broad_bob}"
    );
    let ran_wits: Vec<&str> = broad_bob["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["witnessId"].as_str().unwrap())
        .collect();
    assert_eq!(ran_wits, vec!["w_public"]);

    let scoped_public = ws
        .call_tool(
            "ket_check",
            &json!({ "actorId": "bob", "file": "src/public.ts" }),
        )
        .unwrap();
    assert_eq!(
        scoped_public["ok"], true,
        "scoped check on allowed clean file must not fail on unrelated restricted errors: {scoped_public}"
    );
    let scoped_str = scoped_public.to_string();
    assert!(
        !scoped_str.contains("vault") && !scoped_str.contains("opaque"),
        "{scoped_str}"
    );
}

#[test]
fn ket_check_and_ket_land_format_compiler_diagnostics_bounded_logs_and_conflicts() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let huge_log = "noisy_stderr_line\n".repeat(400);
    let fail_toggle = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fail_ref = Arc::clone(&fail_toggle);
    ws.set_custom_verifier(Some(Arc::new(move |_graph, _witnesses| {
        if fail_ref.load(Ordering::SeqCst) {
            VerificationResult {
                ok: false,
                type_errors: vec![
                    "/tmp/.tmp999/sources/src/pricing.ts(2,10): error TS2322: Type 'string' is not assignable to type 'number'.".into(),
                ],
                witness_results: vec![WitnessResult {
                    witness_id: "w_tax".into(),
                    description: "tax calculation".into(),
                    passed: false,
                    error: Some(format!("AssertionError: expected 8, got 9\n{huge_log}")),
                    sandbox: None,
                    counterexample: None,
                }],
                timings: VerificationTimings {
                    total_ms: 135.4,
                    cache_misses: 1,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            }
        } else {
            VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![WitnessResult {
                    witness_id: "w_tax".into(),
                    description: "tax calculation".into(),
                    passed: true,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                }],
                timings: VerificationTimings {
                    total_ms: 41.2,
                    cache_misses: 1,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            }
        }
    })));

    let failed_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "src__pricing::computeTax",
                "edits": [{ "old": "0.08", "new": "0.99" }]
            }),
        )
        .unwrap();
    assert_eq!(failed_check["ok"], false, "{failed_check}");
    assert_eq!(
        failed_check["verification"]["typeErrors"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        failed_check["verification"]["witnessResults"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let fail_summary = failed_check["summary"].as_str().unwrap();
    assert!(
        fail_summary.starts_with("FAIL (135ms) — 1 type error, 1/1 witnesses failed"),
        "{fail_summary}"
    );
    assert!(
        fail_summary.contains("src/pricing.ts:2:10: error TS2322:"),
        "{fail_summary}"
    );
    assert!(
        fail_summary.contains("FAIL w_tax")
            && fail_summary.contains("AssertionError: expected 8, got 9")
            && fail_summary.contains("more lines"),
        "{fail_summary}"
    );
    assert!(fail_summary.len() < 2_500, "summary must stay bounded");

    fail_toggle.store(false, Ordering::SeqCst);

    let read_a = sign_read_args(
        &alice,
        json!({ "symbol": "src__pricing::computeTax" }),
        None,
    )
    .unwrap();
    assert_eq!(ws.call_tool("ket_read", &read_a).unwrap()["ok"], true);
    let read_b =
        sign_read_args(&bob, json!({ "symbol": "src__pricing::computeTax" }), None).unwrap();
    assert_eq!(ws.call_tool("ket_read", &read_b).unwrap()["ok"], true);

    let land_a = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "intent": "Bump tax to 9%",
            "edits": [{ "old": "0.08", "new": "0.09" }]
        }),
        &alice,
    );
    assert_eq!(land_a["ok"], true, "{land_a}");
    assert_eq!(land_a["status"], "collapsed");
    assert!(
        land_a["summary"]
            .as_str()
            .unwrap()
            .starts_with("PASS (41ms) — 0 type errors, 1/1 witnesses passed"),
        "{land_a}"
    );

    let land_b = signed_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "symbol": "src__pricing::computeTax",
            "intent": "Bump tax to 10%",
            "edits": [{ "old": "0.08", "new": "0.10" }]
        }),
        &bob,
    );
    assert_eq!(land_b["ok"], false, "{land_b}");
    assert_eq!(land_b["status"], "superposition");
    assert!(!land_b["activeSuperpositions"]
        .as_array()
        .unwrap()
        .is_empty());
    let sup_summary = land_b["summary"].as_str().unwrap();
    assert!(
        sup_summary.contains("superposition") && sup_summary.contains("src__pricing::computeTax"),
        "ket_land superposition summary must report conflict cleanly: {sup_summary}"
    );
}

#[test]
fn on_demand_ket_check_enforces_trust_project_runners_and_runs_sandboxed_suites() {
    let _lock = TRUST_ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let python_bin = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else {
        "python"
    };

    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("tests")).unwrap();
    fs::write(
        root.path().join("pricing.py"),
        "def compute_tax(amount: int) -> int:\n    return amount * 8 // 100\n",
    )
    .unwrap();
    fs::write(
        root.path().join("shipping.py"),
        "def compute_shipping(amount: int) -> int:\n    return 0 if amount > 5000 else 500\n",
    )
    .unwrap();
    fs::write(
        root.path().join("tests/test_pricing.py"),
        "from pricing import compute_tax\n\ndef test_tax_basic():\n    assert compute_tax(100) == 8\n",
    )
    .unwrap();
    fs::write(
        root.path().join("tests/test_shipping.py"),
        "from shipping import compute_shipping\n\ndef test_shipping_fail():\n    assert compute_shipping(100) == 999, 'shipping mismatch'\n",
    )
    .unwrap();

    let runner_script = r"import importlib.util, os, pathlib, sys, xml.etree.ElementTree as ET
assert not os.path.exists('.ket')
out = None
target = None
for a in sys.argv[1:]:
    if a.startswith('--junitxml='):
        out = a.split('=', 1)[1]
    elif not a.startswith('-'):
        target = a
assert out and target
p = pathlib.Path(target)
suite = ET.Element('testsuite', name='pytest')
failed = 0
sys.path.insert(0, '.')
spec = importlib.util.spec_from_file_location(p.stem, p)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for name in sorted(dir(mod)):
    if name.startswith('test_'):
        tc = ET.SubElement(suite, 'testcase', classname=p.stem, name=name)
        try:
            getattr(mod, name)()
        except Exception as e:
            failed += 1
            ET.SubElement(tc, 'failure', message=str(e)).text = str(e)
ET.ElementTree(suite).write(out, encoding='utf-8', xml_declaration=True)
sys.exit(1 if failed else 0)
";

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();

    let no_runner_err = ws
        .call_tool(
            "ket_check",
            &json!({ "witnessId": "suite:tests/test_pricing.py", "testsOnly": true }),
        )
        .unwrap_err();
    assert!(
        no_runner_err.contains("no configured 'py' runner"),
        "{no_runner_err}"
    );

    ws.tests.runners.insert(
        ket_lang::suites::Runner::Pytest,
        vec![
            python_bin.to_string(),
            "-c".to_string(),
            runner_script.to_string(),
        ],
    );

    {
        let _untrusted = TrustEnvGuard::set(Some("0"));
        let denied_all = ws.call_tool("ket_check", &json!({})).unwrap();
        assert_eq!(denied_all["ok"], false, "{denied_all}");
        assert!(
            denied_all["summary"]
                .as_str()
                .unwrap()
                .contains("KET_TRUST_PROJECT_RUNNERS=1"),
            "{denied_all}"
        );

        let denied_suite = ws
            .call_tool(
                "ket_check",
                &json!({ "witnessId": "suite:tests/test_pricing.py", "testsOnly": true }),
            )
            .unwrap();
        assert_eq!(denied_suite["ok"], false, "{denied_suite}");
        assert!(
            denied_suite["summary"]
                .as_str()
                .unwrap()
                .contains("KET_TRUST_PROJECT_RUNNERS=1"),
            "{denied_suite}"
        );

        let tc_only_untrusted = ws
            .call_tool("ket_check", &json!({ "typecheckOnly": true }))
            .unwrap();
        assert_eq!(tc_only_untrusted["ok"], true, "{tc_only_untrusted}");
    }

    {
        let _trusted = TrustEnvGuard::set(Some("1"));

        let pricing_only = ws
            .call_tool(
                "ket_check",
                &json!({ "witnessId": "suite:tests/test_pricing.py", "testsOnly": true }),
            )
            .unwrap();
        assert_eq!(pricing_only["ok"], true, "{pricing_only}");
        assert_eq!(pricing_only["verification"]["timings"]["typecheckMs"], 0.0);
        let p_wits = pricing_only["verification"]["witnessResults"]
            .as_array()
            .unwrap();
        assert_eq!(p_wits.len(), 1, "{pricing_only}");
        assert!(p_wits[0]["witnessId"]
            .as_str()
            .unwrap()
            .contains("test_tax_basic"));
        assert!(
            pricing_only["summary"]
                .as_str()
                .unwrap()
                .contains("typecheck skipped (testsOnly)")
                && pricing_only["summary"]
                    .as_str()
                    .unwrap()
                    .contains("1/1 witnesses passed"),
            "{}",
            pricing_only["summary"]
        );

        let pricing_cached = ws
            .call_tool(
                "ket_check",
                &json!({ "witnessId": "suite:tests/test_pricing.py", "testsOnly": true }),
            )
            .unwrap();
        assert_eq!(pricing_cached["ok"], true, "{pricing_cached}");
        assert!(
            pricing_cached["verification"]["timings"]["cacheHits"]
                .as_u64()
                .unwrap()
                >= 1,
            "second suite run should hit VerificationCache: {pricing_cached}"
        );

        let shipping_by_symbol = ws
            .call_tool(
                "ket_check",
                &json!({ "symbol": "shipping::compute_shipping", "testsOnly": true }),
            )
            .unwrap();
        assert_eq!(shipping_by_symbol["ok"], false, "{shipping_by_symbol}");
        let ship_summary = shipping_by_symbol["summary"].as_str().unwrap();
        assert!(
            ship_summary.contains("FAIL (")
                && ship_summary.contains("test_shipping_fail")
                && ship_summary.contains("shipping mismatch"),
            "{ship_summary}"
        );

        let all_suites = ws.call_tool("ket_check", &json!({})).unwrap();
        assert_eq!(all_suites["ok"], false, "{all_suites}");
        let all_summary = all_suites["summary"].as_str().unwrap();
        assert!(
            all_summary.contains("1/2 witnesses failed")
                && all_summary.contains("test_shipping_fail"),
            "{all_summary}"
        );
    }

    assert_eq!(ws.repo.frontier_id(), "F0");
}
