use ket_core::FinalityState;
use ket_daemon::{workspace::finality_events, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

fn invoke(root: &Path, args: &[&str], trust: bool) -> Output {
    let home = root.parent().unwrap().join("ket-home");
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(args)
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
        .env("KET_TEST_SECRET", "must not leak")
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
    fs::write(path, serde_json::to_vec(&cfg).unwrap()).unwrap();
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
fn selective_project_tests_require_trust_and_reject_vacuous_evidence() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("pricing.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("tax.py"), "def tax():\n    return 0\n").unwrap();
    fs::write(
        root.join("test_tax.py"),
        "from tax import tax\nassert False\n",
    )
    .unwrap();
    let runner = "import sys, os; assert 'KET_TEST_SECRET' not in os.environ; assert not os.path.exists('.ket'); exec(open(sys.argv[1]).read())";
    setup(
        root,
        json!({"runners":{"pytest":["python", "-c", runner]}, "redToGreen":true}),
    );
    fs::write(root.join("pricing.py"), "def price():\n    return 2\n").unwrap();
    fs::write(
        root.join("test_price.py"),
        "from pricing import price\nassert price() > 0\n",
    )
    .unwrap();
    let untrusted = invoke(root, &["check", "."], false);
    assert!(!untrusted.status.success());
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("KET_TRUST_PROJECT_RUNNERS"),
        "{untrusted:?}"
    );
    let held = invoke(root, &["land"], true);
    assert!(!held.status.success());
    assert!(
        String::from_utf8_lossy(&held.stderr).contains("already passes"),
        "{held:?}"
    );
    let vacuous = invoke(root, &["check", "."], true);
    assert!(!vacuous.status.success());
    assert!(
        String::from_utf8_lossy(&vacuous.stderr).contains("already passes"),
        "{vacuous:?}"
    );
    fs::write(
        root.join("test_price.py"),
        "from pricing import price\nassert price() == 2\n",
    )
    .unwrap();
    let check = ket(root, &["check", "."]);
    assert!(
        check.contains("PASS suite:test_price.py") && !check.contains("test_tax"),
        "{check}"
    );
    ket(root, &["land"]);
    let ws = open(root);
    assert_eq!(ws.log.entries.len(), 1);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(ws.tests.red_to_green);
    fs::write(root.join("pricing.py"), "def price():\n    return 3\n").unwrap();
    assert!(!invoke(root, &["land"], true).status.success());
    assert_eq!(open(root).log.entries.len(), 1);
}

#[test]
fn inline_evidence_must_fail_on_base_and_pass_on_candidate() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), "def amount():\n    return 1\n").unwrap();
    let mut ws = open(dir.path());
    ws.ensure_agent("a").unwrap();
    ws.tests.red_to_green = true;
    let mut request = json!({"actorId":"a","symbol":"amount","code":"def amount():\n    return 2\n",
        "witnesses":[{"id":"amount-test","description":"amount", "code":"assert amount() > 0"}]});
    let checked = ws.call_tool("ket_check", &request).unwrap();
    assert_eq!(checked["ok"], false, "{checked}");
    assert!(checked["verification"]["typeErrors"]
        .to_string()
        .contains("already passes"));
    request["witnesses"][0]["code"] = json!("assert amount() == 2");
    let result = ws.call_tool("ket_land", &request).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["finality"]["state"], "settled");
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(25), "Loop-2 timeout");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn asynchronous_rollback_preserves_concurrent_land_and_audit_after_restart() {
    let (_dir, root) = project_dir();
    let gate = tempfile::tempdir().unwrap();
    let root = root.as_path();
    fs::write(root.join("a.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 1\n").unwrap();
    let probe = r"from pathlib import Path
import sys,time
p = Path(sys.argv[1])
(p/'started').touch()
while not (p/'continue').exists(): time.sleep(.02)
from a import price
assert price() == 1";
    setup(
        root,
        json!({"probes":[["python","-c",probe,gate.path()]],"timeoutSeconds":45}),
    );
    fs::write(root.join("a.py"), "def price():\n    return 0\n").unwrap();
    ket(root, &["land"]);
    wait_until(|| gate.path().join("started").exists());
    let mut observer = open(root);
    let old = observer.finality.clone();
    assert_eq!(old.records["p_1_alice"].state, FinalityState::Tentative);
    fs::write(root.join("b.py"), "def tax():\n    return 2\n").unwrap();
    ket(root, &["land"]);
    let before = fs::read(root.join(".ket/log.jsonl")).unwrap();
    fs::write(gate.path().join("continue"), "").unwrap();
    wait_until(|| {
        let status = observer.call_tool("ket_status", &json!({})).unwrap();
        status["finality"]["p_2_alice"]["state"] == "settled"
    });
    let events = finality_events(&old, &observer.finality);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, "finality");
    let data: Value = serde_json::from_str(&events[0].1).unwrap();
    assert_eq!(data["state"], "excised");
    assert_eq!(data["patchId"], "p_1_alice");
    assert!(data["reason"].as_str().unwrap().contains("probe 1 failed"));
    let ws = open(root);
    assert_eq!(before, fs::read(root.join(".ket/log.jsonl")).unwrap());
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert_eq!(ws.envs.environments["dev"].patch_ids, ["p_2_alice"]);
    assert!(ws.repo.graph.find_by_name("price")[0]
        .body
        .contains("return 1"));
    assert!(ws.repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 2"));
    assert!(fs::read_to_string(root.join("a.py"))
        .unwrap()
        .contains("return 0"));
    assert_eq!(
        ws.finality.records["p_1_alice"].state,
        FinalityState::Excised
    );
    assert_eq!(
        ws.finality.records["p_2_alice"].state,
        FinalityState::Settled
    );
}

#[test]
fn cargo_filters_real_inline_tests_and_rejects_vacuous_case() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='example'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    let source = root.join("src/lib.rs");
    fs::write(&source, "pub fn price() -> u8 { 1 }\n").unwrap();
    setup(
        root,
        json!({"runners":{"cargo":["cargo","test","--offline"]},"redToGreen":true,"timeoutSeconds":120}),
    );
    fs::write(&source, "pub fn price() -> u8 { 2 }\n#[cfg(test)]\nmod tests { use super::*; #[test] fn price_test() { assert_eq!(price(), 2); } }\n").unwrap();
    assert!(ket(root, &["check", "."]).contains("PASS suite:src/lib.rs:tests::price_test"));
    ket(root, &["land"]);
    fs::write(&source, "pub fn price() -> u8 { 2 }\n#[cfg(test)]\nmod tests { use super::*; #[test] fn price_test() { assert_eq!(price(), 2); } #[test] fn empty() {} }\n").unwrap();
    let out = invoke(root, &["check", "."], true);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("already passes"),
        "{out:?}"
    );
}

#[test]
fn ts_suite_imports_and_reverse_call_edges_select_only_dirty_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("m.ts"), "export function price() { return 1; }\nexport function total() { return price(); }\nexport function tax() { return 0; }\n").unwrap();
    fs::write(
        root.join("total.spec.ts"),
        "import { total as sum } from './m';\ntest('total', () => expect(sum()).toBe(2));\n",
    )
    .unwrap();
    fs::write(
        root.join("tax.test.tsx"),
        "import { tax } from './m';\ntest('tax', () => expect(tax()).toBe(0));\n",
    )
    .unwrap();
    let ws = open(root);
    let graph = &ws.repo.graph;
    let tests = ket_lang::suites::discover_witnesses(graph).unwrap();
    assert_eq!(tests.len(), 2);
    let price = graph.find_by_name("price")[0].id.clone();
    let selected = graph.select_affected_witnesses(&[price].into(), &tests);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, "suite:total.spec.ts");
    assert!(selected[0]
        .target_nodes
        .contains(&graph.find_by_name("total")[0].id));
}

#[test]
fn unavailable_probe_remains_tentative_and_retries_on_trusted_reopen() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("a.py"), "def amount():\n    return 1\n").unwrap();
    setup(root, json!({"probes":[["ket-no-such-probe-executable"]]}));
    fs::write(root.join("a.py"), "def amount():\n    return 2\n").unwrap();
    ket(root, &["land"]);
    let mut observer = open(root);
    wait_until(|| {
        let status = observer.call_tool("ket_status", &json!({})).unwrap();
        status["finality"]["p_1_alice"]["reason"]
            .as_str()
            .is_some_and(|s| s.contains("Cannot run"))
    });
    assert_eq!(
        observer.finality.records["p_1_alice"].state,
        FinalityState::Tentative
    );
    assert!(observer.excised_patch_ids.is_empty());
    observer.tests.probes = vec![vec!["python".into(), "-c".into(), "pass".into()]];
    observer.persist_all().unwrap();
    ket(root, &["status"]);
    wait_until(|| {
        let status = observer.call_tool("ket_status", &json!({})).unwrap();
        status["finality"]["p_1_alice"]["state"] == "settled"
    });
}

#[test]
fn unsigned_preparation_and_invalid_signature_skip_all_verification() {
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), "def amount():\n    return 1\n").unwrap();
    let mut ws = open(dir.path());
    ws.ensure_agent("actor").unwrap();
    ws.tests.red_to_green = true;
    ws.set_custom_verifier(Some(Arc::new(|_, _| panic!("unexpected verification"))));
    let mut args = json!({"actorId":"actor", "symbol":"amount", "code":"def amount():\n    return 2\n",
        "prepareOnly":true, "witnesses":[{"id":"new","description":"amount", "code":"assert amount()==2"}]});
    let prepared = ws.call_tool("ket_land", &args).unwrap();
    assert!(prepared["unsignedPatch"].is_object());
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!("bad");
    let rejected = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(rejected["status"], "security_rejected");
    assert!(ws.log.entries.is_empty());
    assert!(ws.finality.records.is_empty());
}
