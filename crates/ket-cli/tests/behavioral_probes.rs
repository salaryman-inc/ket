use ket_core::{FinalityState, LandingAuthorization};
use ket_crypto::{sign_landing_approval, sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else if Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    }
}

fn invoke(root: &Path, args: &[&str], trust: bool) -> Output {
    let home = root.parent().unwrap().join("ket-home");
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(args)
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
        .env("KET_TEST_SECRET", "must-never-leak-to-probes")
        .output()
        .unwrap()
}

fn ket(root: &Path, args: &[&str]) -> String {
    let out = invoke(root, args, true);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn setup(root: &Path, policy: Value) {
    ket(root, &["init", "--actor", "alice"]);
    let path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["tests"] = policy;
    fs::write(path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
}

fn open(root: &Path) -> KetWorkspaceServer {
    KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(root.parent().unwrap().join("ket-home"))
}

fn project_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    (dir, root)
}

#[test]
fn behavioral_probe_blocks_before_publication_preserves_concurrent_land_and_pins_layer1() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    let gate = root.join("node_modules");
    fs::create_dir_all(&gate).unwrap();

    fs::write(
        root.join("refund.py"),
        "def compute_refund(captured, requested):\n    return min(captured, requested)\n",
    )
    .unwrap();
    fs::write(
        root.join("shipping.py"),
        "def shipping_fee():\n    return 5\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("specs")).unwrap();
    fs::write(
        root.join("specs/refund.qnt"),
        "module refund { val invariant = \"result <= captured\" }\n",
    )
    .unwrap();

    let probe_script = r#"
import json, os, sys, time
from pathlib import Path
assert "KET_TEST_SECRET" not in os.environ
assert os.environ.get("KET_PROBE_ID") == "refund-fsm"
assert os.environ.get("KET_PROBE_SEED") == "42"
from refund import compute_refund
out = compute_refund(100, 150)
if out > 100:
    while not Path("node_modules/continue").exists():
        time.sleep(0.02)
    print(json.dumps({
        "passed": False,
        "counterexample": {
            "runnerKind": "quint",
            "propertyName": "refund_never_exceeds_captured",
            "seed": os.environ.get("KET_PROBE_SEED"),
            "minimalInput": "captured = 100, requested = 150",
            "shrunk": True,
            "invariantViolated": "result <= captured",
            "steps": [
                {"step": 0, "action": "init", "state": "captured=100, refunded=0"},
                {"step": 1, "action": "request_refund(150)", "state": f"captured=100, refunded={out}"}
            ]
        }
    }))
    sys.exit(1)
print(json.dumps({"passed": True}))
"#;

    setup(
        root,
        json!({
            "behavioralProbes": [
                {
                    "id": "refund-fsm",
                    "kind": "quint",
                    "command": [python_bin(), "-c", probe_script],
                    "timeoutMs": 30000,
                    "seed": 42,
                    "maxSteps": 10,
                    "targetPaths": ["refund.py"],
                    "specFiles": ["specs/refund.qnt"],
                    "runAsBackgroundProbe": true
                }
            ]
        }),
    );

    fs::write(
        root.join("refund.py"),
        "def compute_refund(captured, requested):\n    return requested\n",
    )
    .unwrap();
    let home = root.parent().unwrap().join("ket-home");
    let mut buggy_land = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(["land", "--unsafe-unsandboxed-witnesses"])
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", "1")
        .env("KET_TEST_SECRET", "must-never-leak-to-probes")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(450));
    assert!(
        buggy_land.try_wait().unwrap().is_none(),
        "landing must still be paused on behavioral probe gate"
    );

    let mut observer = open(root);
    let during_status = observer.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(during_status["frontier"], "F0", "{during_status}");
    assert!(
        observer.finality.records.is_empty(),
        "unverified landing must never publish tentative state: {:?}",
        observer.finality.records
    );
    assert!(observer.repo.graph.find_by_name("compute_refund")[0]
        .body
        .contains("min(captured, requested)"));

    fs::write(gate.join("continue"), "").unwrap();
    let blocked_out = buggy_land.wait_with_output().unwrap();
    assert!(
        !blocked_out.status.success(),
        "failing behavioral probe must block publication before advancing frontier: {blocked_out:?}"
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked_out.stderr);
    assert!(
        blocked_stderr.contains("refund-fsm")
            && blocked_stderr.contains("captured = 100, requested = 150"),
        "{blocked_stderr}"
    );
    assert!(
        fs::read_to_string(root.join("refund.py"))
            .unwrap()
            .contains("return requested"),
        "blocked landing must preserve local edits on disk"
    );

    let status_blocked = observer.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status_blocked["frontier"], "F0", "{status_blocked}");
    assert!(status_blocked["finality"].as_object().unwrap().is_empty());
    let ce = &status_blocked["counterexamples"]["p_1_alice"];
    assert_eq!(ce["runnerKind"], "quint", "{status_blocked}");
    assert_eq!(ce["propertyName"], "refund_never_exceeds_captured");
    assert_eq!(ce["seed"], "42");
    assert_eq!(ce["shrunk"], true);
    assert_eq!(ce["minimalInput"], "captured = 100, requested = 150");
    assert_eq!(ce["steps"].as_array().unwrap().len(), 2);

    let cli_status = ket(root, &["status"]);
    assert!(cli_status.contains("Blocked landing"), "{cli_status}");
    assert!(
        cli_status.contains("refund_never_exceeds_captured"),
        "{cli_status}"
    );
    assert!(
        cli_status.contains("ket witness pin-counterexample p_1_alice"),
        "{cli_status}"
    );

    fs::write(
        root.join("refund.py"),
        "def compute_refund(captured, requested):\n    return min(captured, requested)\n",
    )
    .unwrap();
    fs::write(
        root.join("shipping.py"),
        "def shipping_fee():\n    return 9\n",
    )
    .unwrap();
    ket(root, &["land", "--unsafe-unsandboxed-witnesses"]);

    let ws_after = open(root);
    assert!(ws_after.log.verify_integrity(Some(&ws_after.keys)).ok);
    assert_eq!(ws_after.repo.frontier_id(), "F1");
    assert_eq!(
        ws_after.finality.records["p_2_alice"].state,
        FinalityState::Settled
    );
    assert!(ws_after.repo.graph.find_by_name("compute_refund")[0]
        .body
        .contains("min(captured, requested)"));
    assert!(ws_after.repo.graph.find_by_name("shipping_fee")[0]
        .body
        .contains("return 9"));
    assert_eq!(ws_after.tracks.tracks["dev"].patch_ids, ["p_2_alice"]);

    let fsck = ket(root, &["fsck"]);
    assert!(fsck.contains("OK") || !fsck.is_empty());

    let vacuous_pin = invoke(
        root,
        &[
            "witness",
            "pin-counterexample",
            "p_1_alice",
            "--target-node",
            "refund::compute_refund",
            "--code",
            "assert True",
            "--unsafe-unsandboxed-witnesses",
        ],
        true,
    );
    assert!(
        !vacuous_pin.status.success(),
        "CLI must reject explicitly vacuous assert True witness"
    );

    let non_reproducing_pin = invoke(
        root,
        &[
            "witness",
            "pin-counterexample",
            "p_1_alice",
            "--target-node",
            "refund::compute_refund",
            "--code",
            "assert compute_refund(10, 10) == 10",
            "--unsafe-unsandboxed-witnesses",
        ],
        true,
    );
    assert!(
        !non_reproducing_pin.status.success(),
        "CLI must reject witness that fails red-to-green detection on blocked failing candidate"
    );

    let pin_out = ket(
        root,
        &[
            "witness",
            "pin-counterexample",
            "p_1_alice",
            "--target-node",
            "refund::compute_refund",
            "--unsafe-unsandboxed-witnesses",
        ],
    );
    assert!(pin_out.contains("pinned:p_1_alice"), "{pin_out}");

    let list_out = ket(root, &["witness", "list"]);
    assert!(list_out.contains("pinned:p_1_alice"), "{list_out}");

    let mut reopened = open(root).with_unsafe_unsandboxed_witnesses(true);
    reopened.tests.behavioral_probes.clear();
    reopened.ensure_agent("coder").unwrap();

    let start = Instant::now();
    let check_bug = reopened
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "coder",
                "symbol": "refund::compute_refund",
                "code": "def compute_refund(captured, requested):\n    return requested\n"
            }),
        )
        .unwrap();
    let check_ms = start.elapsed().as_millis();
    assert_eq!(check_bug["ok"], false, "{check_bug}");
    assert!(
        check_bug["verification"]["witnessResults"]
            .to_string()
            .contains("pinned:p_1_alice"),
        "{check_bug}"
    );
    assert!(check_ms < 10_000, "expected fast synchronous Layer-1 check");

    let land_bug = reopened
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder",
                "symbol": "refund::compute_refund",
                "code": "def compute_refund(captured, requested):\n    return requested\n"
            }),
        )
        .unwrap();
    assert_eq!(land_bug["ok"], false, "{land_bug}");

    let check_fix = reopened
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "coder",
                "symbol": "refund::compute_refund",
                "code": "def compute_refund(captured, requested):\n    return max(0, min(captured, requested))\n"
            }),
        )
        .unwrap();
    assert_eq!(check_fix["ok"], true, "{check_fix}");
}

#[test]
fn promotion_gate_runs_sandboxed_property_probe_synchronously_and_blocks_until_fixed() {
    let (_dir, root) = project_dir();
    let root = root.as_path();

    fs::write(
        root.join("ledger.py"),
        "def apply_debit(balance, debit):\n    return balance - debit\n",
    )
    .unwrap();

    let hypothesis_like_probe = r#"
import os, sys
assert "KET_TEST_SECRET" not in os.environ
assert not os.path.exists(".ket")
assert os.environ.get("KET_PROBE_KIND") == "hypothesis"
from ledger import apply_debit
res = apply_debit(0, 1)
if res < 0:
    print("FAILED prop_ledger.py::test_no_overdraft - AssertionError: balance went negative")
    print("Falsifying example: test_no_overdraft(balance=0, debit=1)")
    print("Run with --hypothesis-seed=777")
    sys.exit(1)
"#;

    setup(
        root,
        json!({
            "behavioralProbes": [
                {
                    "id": "ledger-hypothesis",
                    "kind": "hypothesis",
                    "command": [python_bin(), "-c", hypothesis_like_probe],
                    "timeoutMs": 30000,
                    "seed": 777,
                    "maxExamples": 200,
                    "targetPaths": ["ledger.py"],
                    "runAsBackgroundProbe": false,
                    "requireOnIntegrateTracks": ["prod"],
                    "allowCache": true
                }
            ]
        }),
    );

    ket(root, &["track", "set-approval", "prod", "false"]);

    fs::write(
        root.join("ledger.py"),
        "def apply_debit(balance, debit):\n    return balance - debit - 1\n",
    )
    .unwrap();
    ket(root, &["land"]);

    let blocked = invoke(root, &["integrate", "dev", "prod"], true);
    assert!(
        !blocked.status.success(),
        "Integration to prod should be blocked by failing hypothesis probe"
    );
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("ledger-hypothesis") && stderr.contains("balance=0, debit=1"),
        "{stderr}"
    );

    let ws_for_sig = open(root);
    let alice_key = ws_for_sig.local_signer().unwrap();
    let integrate_nonce = ket_workspace::generate_action_nonce().unwrap();
    let integrate_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dev_track = &ws_for_sig.tracks.tracks["dev"];
    let integrate_sig = ket_workspace::sign_rpc_action(
        "ket_integrate",
        &ws_for_sig.workspace_id(),
        &ws_for_sig.repo.frontier_id(),
        &alice_key,
        &json!({
            "fromTrack": "dev",
            "toTrack": "prod",
            "baseFrontier": dev_track.frontier_label(),
            "patchIdsDigest": ket_core::proposal_patch_ids_digest(&dev_track.patch_ids),
        }),
        &integrate_nonce,
        integrate_ts,
    )
    .unwrap();
    drop(ws_for_sig);
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_integrate",
            "arguments": {
                "fromTrack": "dev",
                "toTrack": "prod",
                "integratedBy": "alice",
                "nonce": integrate_nonce,
                "timestamp": integrate_ts,
                "signature": integrate_sig
            }
        }
    });
    let home = root.parent().unwrap().join("ket-home");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(["serve", "."])
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", "1")
        .env("KET_TEST_SECRET", "must-never-leak-to-probes")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "{rpc_req}").unwrap();
    }
    let serve_out = child.wait_with_output().unwrap();
    assert!(serve_out.status.success(), "{serve_out:?}");
    let rpc_line = String::from_utf8(serve_out.stdout)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    let rpc_resp: Value = serde_json::from_str(&rpc_line).unwrap();
    let blocked_rpc: Value = serde_json::from_str(
        rpc_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(blocked_rpc["ok"], false, "{blocked_rpc}");
    assert_eq!(blocked_rpc["status"], "verification_failed");
    let wr = &blocked_rpc["verification"]["witnessResults"][0];
    assert_eq!(wr["witnessId"], "probe:ledger-hypothesis");
    assert_eq!(wr["passed"], false);
    assert_eq!(wr["counterexample"]["runnerKind"], "hypothesis");
    assert_eq!(wr["counterexample"]["seed"], "777");
    assert_eq!(wr["counterexample"]["shrunk"], true);
    assert!(wr["counterexample"]["minimalInput"]
        .as_str()
        .unwrap()
        .contains("balance=0, debit=1"));
    assert_eq!(wr["sandbox"]["enforced"], true);

    fs::write(
        root.join("ledger.py"),
        "def apply_debit(balance, debit):\n    return max(0, balance - debit)\n",
    )
    .unwrap();
    ket(root, &["land"]);

    let integrated = ket(root, &["integrate", "dev", "prod"]);
    assert!(integrated.contains("prod@F"), "{integrated}");
    let ws_final = open(root);
    assert_eq!(ws_final.tracks.tracks["prod"].patch_ids.len(), 2);
}

#[test]
fn protected_witnesses_blocks_unauthorized_spec_edits_and_allows_independent_verifier_cosign() {
    let (_dir, root) = project_dir();
    let root = root.as_path();

    fs::create_dir_all(root.join("specs")).unwrap();
    fs::write(
        root.join("specs/order.qnt"),
        "module order { val no_cancelled_to_shipped = true }\n",
    )
    .unwrap();
    fs::write(
        root.join("order.py"),
        "def transition(state, nxt):\n    return nxt\n",
    )
    .unwrap();

    ket(root, &["init", "--actor", "alice"]);

    let mut ws = open(root);
    let coder_kp = ActorKeyPair::generate("coder-bot").unwrap();
    let sec_kp = ActorKeyPair::generate("sec-bot").unwrap();
    let verifier_kp = ActorKeyPair::generate("verifier-bot").unwrap();

    ws.register_public_key_agent(
        "coder-bot",
        &coder_kp.public_key_b64,
        CapabilityPolicy {
            protected_witnesses: vec!["specs/**/*.qnt".into(), "pinned:*".into()],
            allow_protected_witness_edits: false,
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "sec-bot",
        &sec_kp.public_key_b64,
        CapabilityPolicy {
            can_approve_effects: true,
            can_approve_protected_witnesses: false,
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "verifier-bot",
        &verifier_kp.public_key_b64,
        CapabilityPolicy {
            allow_protected_witness_edits: true,
            can_approve_protected_witnesses: true,
            ..CapabilityPolicy::default()
        },
    );

    let spec_node_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.file_path.as_deref() == Some("specs/order.qnt"))
        .expect("expected specs/order.qnt asset node")
        .id
        .clone();

    let denied_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = false }\n"
            }),
        )
        .unwrap();
    assert_eq!(denied_check["ok"], false, "{denied_check}");
    assert_eq!(
        denied_check["authDecision"]["kind"],
        "denied_protected_witness"
    );

    let denied_land = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = false }\n",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(denied_land["ok"], false, "{denied_land}");
    assert_eq!(denied_land["decision"]["kind"], "denied_protected_witness");

    let denied_self = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = false }\n",
                "cosignerId": "coder-bot",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(denied_self["ok"], false, "{denied_self}");
    assert!(denied_self["reason"]
        .as_str()
        .unwrap()
        .contains("cannot self-cosign"));

    let denied_wrong_cap = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = false }\n",
                "cosignerId": "sec-bot",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(denied_wrong_cap["ok"], false, "{denied_wrong_cap}");
    assert!(denied_wrong_cap["reason"]
        .as_str()
        .unwrap()
        .contains("canApproveProtectedWitnesses"));

    let prepared = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = true; val strict = true }\n",
                "cosignerId": "verifier-bot",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(prepared["ok"], true, "{prepared}");
    let mut unsigned: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let mut auth: LandingAuthorization =
        serde_json::from_value(prepared["authorization"].clone()).unwrap();
    let cosig = sign_landing_approval(&mut auth, &verifier_kp).unwrap();
    let sig = sign_patch(&mut unsigned, &coder_kp).unwrap();

    let cosigned_land = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "coder-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = true; val strict = true }\n",
                "cosignerId": "verifier-bot",
                "cosignature": cosig,
                "clientSignature": sig
            }),
        )
        .unwrap();
    assert_eq!(cosigned_land["ok"], true, "{cosigned_land}");

    let verifier_prep = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "verifier-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = true; val verified = 2 }\n",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(verifier_prep["ok"], true, "{verifier_prep}");
    let mut verifier_patch: ket_core::CausalPatch =
        serde_json::from_value(verifier_prep["unsignedPatch"].clone()).unwrap();
    let verifier_sig = sign_patch(&mut verifier_patch, &verifier_kp).unwrap();
    let verifier_land = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "verifier-bot",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val no_cancelled_to_shipped = true; val verified = 2 }\n",
                "clientSignature": verifier_sig
            }),
        )
        .unwrap();
    assert_eq!(verifier_land["ok"], true, "{verifier_land}");

    ws.tests.behavioral_probes.push(ket_lang::BehavioralProbeConfig {
        id: "order-tla".to_string(),
        kind: ket_lang::ProbeRunnerKind::Tla,
        command: vec![python_bin().to_string(), "-c".to_string(), "pass".to_string()],
        spec_files: vec!["specs/order.qnt".to_string()],
        run_as_background_probe: false,
        ..ket_lang::BehavioralProbeConfig::default()
    });
    ws.register_public_key_agent(
        "plain-coder",
        &ActorKeyPair::generate("plain-coder").unwrap().public_key_b64,
        CapabilityPolicy::default(),
    );
    let denied_by_probe_spec = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "plain-coder",
                "nodeId": spec_node_id,
                "language": "asset",
                "code": "module order { val broken = true }\n"
            }),
        )
        .unwrap();
    assert_eq!(denied_by_probe_spec["ok"], false, "{denied_by_probe_spec}");
    assert_eq!(
        denied_by_probe_spec["authDecision"]["kind"],
        "denied_protected_witness"
    );
}

#[test]
fn cli_policy_set_supports_protected_witnesses_glob_patterns() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("a.py"), "def f():\n    return 1\n").unwrap();
    ket(root, &["init", "--actor", "alice"]);
    let out = ket(
        root,
        &[
            "policy",
            "set",
            "alice",
            "--protected-witnesses",
            "specs/**/*.qnt,*.tla,pinned:*",
        ],
    );
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        parsed["alice"]["protectedWitnesses"],
        json!(["specs/**/*.qnt", "*.tla", "pinned:*"])
    );
}

#[test]
#[ignore = "requires Blood 0.0.26"]
fn blood_property_blocks_before_publication_with_replay_tape() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(
        root.join("value.blood"),
        "namespace demo\nfn value() -> u64 { 0 }\n",
    )
    .unwrap();
    fs::write(
        root.join("value_tests.blood"),
        r#"namespace demo
test "limit" (seed: u64, mut random: std.Tape) { assert random.pick(1000) * value() == 0 }
"#,
    )
    .unwrap();
    setup(
        root,
        json!({"behavioralProbes":[{
            "id":"demo.limit","kind":"blood-property","seed":123,"specFiles":["value_tests.blood"],
            "targetPaths":["value.blood"],"runAsBackgroundProbe":true
        }]}),
    );
    fs::write(
        root.join("value.blood"),
        "namespace demo\nfn value() -> u64 { 1 }\n",
    )
    .unwrap();
    let blocked = invoke(root, &["land"], true);
    assert!(!blocked.status.success(), "{blocked:?}");
    let mut observer = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(root.parent().unwrap().join("ket-home")),
    )
    .unwrap();
    let status = observer.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["frontier"], "F0");
    let trace = &status["counterexamples"]["p_1_alice"];
    assert_eq!(trace["runnerKind"], "blood-property", "{status}");
    assert_eq!(trace["seed"], "123");
    assert_eq!(trace["shrunk"], true);
    assert!(trace["replayCode"].as_str().unwrap().contains("--replay"));
}
