use ket_core::FinalityState;
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::Duration,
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

const PYTEST_JUNIT_RUNNER: &str = r"
import os, sys, xml.etree.ElementTree as ET
assert 'KET_TEST_SECRET' not in os.environ
assert not os.path.exists('.ket')
xml_path = None
target = None
for arg in sys.argv[1:]:
    if arg.startswith('--junitxml='):
        xml_path = arg.split('=', 1)[1]
    elif not arg.startswith('-'):
        target = arg
assert xml_path and target, f'expected --junitxml and target: {sys.argv}'
mod_name = os.path.splitext(os.path.basename(target))[0]
ts = ET.Element('testsuite', name='pytest')
ns = {}
def parametrize(rows):
    def wrap(fn):
        fn._ket_params = rows
        return fn
    return wrap
def mark_skip(reason='skipped'):
    def wrap(fn):
        fn._ket_skip = reason
        return fn
    return wrap
def mark_setup_error(msg='fixture boom'):
    def wrap(fn):
        fn._ket_setup_error = msg
        return fn
    return wrap
ns['parametrize'] = parametrize
ns['mark_skip'] = mark_skip
ns['mark_setup_error'] = mark_setup_error
try:
    code = open(target, encoding='utf-8').read()
    exec(compile(code, target, 'exec'), ns)
except Exception as exc:
    tc = ET.SubElement(ts, 'testcase', classname='', name=mod_name)
    err = ET.SubElement(tc, 'error', message='collection failure')
    err.text = f'{type(exc).__name__}: {exc}'
    ts.set('tests', '1')
    ts.set('errors', '1')
    root_el = ET.Element('testsuites')
    root_el.append(ts)
    ET.ElementTree(root_el).write(xml_path, encoding='utf-8', xml_declaration=True)
    sys.exit(2)
tests = 0
failures = 0
errors = 0
skipped = 0
for name, obj in list(ns.items()):
    if not (name.startswith('test_') and callable(obj)):
        continue
    rows = getattr(obj, '_ket_params', None)
    invocations = [(f'{name}[{label}]', args) for label, args in rows] if rows is not None else [(name, ())]
    for case_name, args in invocations:
        tests += 1
        tc = ET.SubElement(ts, 'testcase', classname=mod_name, name=case_name)
        skip_reason = getattr(obj, '_ket_skip', None)
        if skip_reason is not None:
            skipped += 1
            ET.SubElement(tc, 'skipped', type='pytest.skip', message=skip_reason)
            continue
        setup_err = getattr(obj, '_ket_setup_error', None)
        if setup_err is not None:
            errors += 1
            ET.SubElement(tc, 'error', message=f'failed on setup with RuntimeError: {setup_err}')
            continue
        try:
            obj(*args)
        except Exception as exc:
            failures += 1
            f = ET.SubElement(tc, 'failure', message=f'{type(exc).__name__}: {exc}')
            f.text = str(exc)
ts.set('tests', str(tests))
ts.set('failures', str(failures))
ts.set('errors', str(errors))
ts.set('skipped', str(skipped))
root_el = ET.Element('testsuites')
root_el.append(ts)
ET.ElementTree(root_el).write(xml_path, encoding='utf-8', xml_declaration=True)
if tests == 0:
    sys.exit(5)
sys.exit(1 if (failures or errors) else 0)
";

const JS_JSON_RUNNER: &str = r#"
const fs = require('fs');
const path = require('path');
const vm = require('vm');
if ('KET_TEST_SECRET' in process.env) throw new Error('secret leaked');
if (fs.existsSync('.ket')) throw new Error('.ket visible');
let outFile = null;
let target = null;
let mode = null;
for (const arg of process.argv.slice(2)) {
  if (arg === '--reporter=json') mode = 'vitest';
  else if (arg === '--json') mode = 'jest';
  else if (arg.startsWith('--outputFile=')) outFile = arg.slice('--outputFile='.length);
  else if (!arg.startsWith('-')) target = arg;
}
if (!mode || !outFile || !target) throw new Error('missing report flags: ' + JSON.stringify(process.argv));
const fullPath = path.resolve(target);
const src = fs.readFileSync(fullPath, 'utf8');
const assertions = [];
const ancestors = [];
function runCase(title, fn, opts) {
  if (opts && opts.skip) {
    assertions.push({
      ancestorTitles: [...ancestors],
      fullName: [...ancestors, title].join(' '),
      title,
      status: 'pending',
      failureMessages: [],
    });
    return;
  }
  try {
    fn();
    assertions.push({
      ancestorTitles: [...ancestors],
      fullName: [...ancestors, title].join(' '),
      title,
      status: 'passed',
      failureMessages: [],
    });
  } catch (err) {
    assertions.push({
      ancestorTitles: [...ancestors],
      fullName: [...ancestors, title].join(' '),
      title,
      status: 'failed',
      failureMessages: [String(err && err.message ? err.message : err)],
    });
  }
}
function formatTpl(tpl, row) {
  let i = 0;
  return tpl.replace(/%[sidfojp#]/g, () => String(row[i++]));
}
function testFn(title, fn) { runCase(title, fn, {}); }
testFn.skip = (title, fn) => runCase(title, fn, { skip: true });
testFn.each = (rows) => (tpl, fn) => {
  for (const row of rows) {
    const arr = Array.isArray(row) ? row : [row];
    runCase(formatTpl(tpl, arr), () => fn(...arr), {});
  }
};
function describeFn(title, fn) {
  ancestors.push(title);
  try { fn(); } finally { ancestors.pop(); }
}
function expectFn(actual) {
  return {
    toBe(expected) { if (actual !== expected) throw new Error(`AssertionError: expected ${actual} to be ${expected}`); },
    toBeGreaterThan(n) { if (!(actual > n)) throw new Error(`AssertionError: expected ${actual} > ${n}`); },
  };
}
function loadLocal(spec) {
  const base = path.resolve(path.dirname(fullPath), spec);
  const candidates = [base, base + '.ts', base + '.js'];
  const file = candidates.find((p) => fs.existsSync(p));
  if (!file) throw new Error(`Cannot find module '${spec}'`);
  const raw = fs.readFileSync(file, 'utf8');
  const stripped = raw
    .replace(/export\s+function\s+(\w+)\s*\(([^)]*)\)(?:\s*:\s*[^\{]+)?/g, (_, name, params) => {
      const clean = params.replace(/:\s*[^,)]+/g, '');
      return `exports.${name} = function ${name}(${clean})`;
    })
    .replace(/export\s+const\s+(\w+)(?:\s*:\s*[^=]+)?\s*=/g, 'exports.$1 =');
  const mod = { exports: {} };
  vm.runInNewContext(stripped, { exports: mod.exports, module: mod });
  return mod.exports;
}
let runtimeError = null;
try {
  const transformed = src.replace(
    /import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]\s*;?/g,
    'const {$1} = __loadLocal("$2");'
  );
  vm.runInNewContext(transformed, {
    describe: describeFn,
    test: testFn,
    it: testFn,
    expect: expectFn,
    __loadLocal: loadLocal,
    Error,
  });
} catch (err) {
  runtimeError = String(err && err.message ? err.message : err);
}
const failed = assertions.filter((a) => a.status === 'failed').length;
const ok = !runtimeError && failed === 0;
const report = {
  numRuntimeErrorTestSuites: runtimeError ? 1 : 0,
  numFailedTestSuites: ok ? 0 : 1,
  numTotalTests: assertions.length,
  success: ok,
  testResults: [{
    name: fullPath,
    status: ok ? 'passed' : 'failed',
    message: runtimeError || '',
    assertionResults: runtimeError ? [] : assertions,
  }],
};
fs.writeFileSync(outFile, JSON.stringify(report));
process.exit(ok ? 0 : 1);
"#;

#[test]
fn selective_project_tests_require_trust_and_reject_vacuous_evidence() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("pricing.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("tax.py"), "def tax():\n    return 0\n").unwrap();
    fs::write(
        root.join("test_tax.py"),
        "from tax import tax\ndef test_tax():\n    assert False\n",
    )
    .unwrap();
    setup(
        root,
        json!({"runners":{"pytest":["python", "-c", PYTEST_JUNIT_RUNNER]}, "redToGreen":true}),
    );
    fs::write(root.join("pricing.py"), "def price():\n    return 2\n").unwrap();
    fs::write(
        root.join("test_price.py"),
        "from pricing import price\ndef test_price():\n    assert price() > 0\n",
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
        "from pricing import price\ndef test_price():\n    assert price() == 2\n",
    )
    .unwrap();
    let check = ket(root, &["check", "."]);
    assert!(
        check.contains("PASS suite:test_price.py:test_price") && !check.contains("test_tax"),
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
    let key_a = ket_crypto::ActorKeyPair::generate("a").unwrap();
    ws.register_public_key_agent("a", &key_a.public_key_b64, ket_crypto::CapabilityPolicy::default());
    ws.tests.red_to_green = true;
    let mut request = json!({"actorId":"a","symbol":"amount","code":"def amount():\n    return 2\n",
        "witnesses":[{"id":"amount-test","description":"amount", "code":"assert amount() > 0"}]});
    let checked = ws.call_tool("ket_check", &request).unwrap();
    assert_eq!(checked["ok"], false, "{checked}");
    assert!(checked["verification"]["typeErrors"]
        .to_string()
        .contains("already passes"));
    request["witnesses"][0]["code"] = json!("assert amount() == 2");
    request["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &request).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    request["prepareOnly"] = json!(false);
    request["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &key_a).unwrap());
    let result = ws.call_tool("ket_land", &request).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["finality"]["state"], "settled");
}

#[test]
fn probe_blocks_before_publication_preserves_edits_and_allows_clean_land() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    let gate = root.join("node_modules");
    fs::create_dir_all(&gate).unwrap();
    fs::write(root.join("a.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 1\n").unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    let probe = r"from pathlib import Path
import time
from a import price
if price() != 1:
    while not Path('node_modules/continue').exists(): time.sleep(.02)
assert price() == 1";
    setup(
        root,
        json!({"probes":[[py,"-c",probe]],"timeoutSeconds":45}),
    );
    fs::write(root.join("a.py"), "def price():\n    return 0\n").unwrap();
    let home = root.parent().unwrap().join("ket-home");
    let mut failing_land = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(["land", "--unsafe-unsandboxed-witnesses"])
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(450));
    assert!(
        failing_land.try_wait().unwrap().is_none(),
        "landing must still be paused on probe gate"
    );
    let observer = open(root);
    assert_eq!(observer.repo.frontier_id(), "F0");
    assert!(observer.finality.records.is_empty());
    assert!(observer.repo.graph.find_by_name("price")[0]
        .body
        .contains("return 1"));
    fs::write(gate.join("continue"), "").unwrap();
    let failed_out = failing_land.wait_with_output().unwrap();
    assert!(!failed_out.status.success(), "{failed_out:?}");
    assert!(
        String::from_utf8_lossy(&failed_out.stderr).contains("Probe 1 failed"),
        "{failed_out:?}"
    );
    assert!(fs::read_to_string(root.join("a.py"))
        .unwrap()
        .contains("return 0"));
    let before = fs::read(root.join(".ket/log.jsonl")).unwrap_or_default();
    assert!(before.is_empty());
    assert!(open(root).log.entries.is_empty());

    fs::write(root.join("a.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("b.py"), "def tax():\n    return 2\n").unwrap();
    ket(root, &["land", "--unsafe-unsandboxed-witnesses"]);
    let ws = open(root);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert_eq!(ws.tracks.tracks["dev"].patch_ids, ["p_2_alice"]);
    assert!(ws.repo.graph.find_by_name("price")[0]
        .body
        .contains("return 1"));
    assert!(ws.repo.graph.find_by_name("tax")[0]
        .body
        .contains("return 2"));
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
fn unavailable_probe_blocks_publication_preserves_edits_and_succeeds_when_fixed() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("a.py"), "def amount():\n    return 1\n").unwrap();
    setup(root, json!({"probes":[["ket-no-such-probe-executable"]]}));
    fs::write(root.join("a.py"), "def amount():\n    return 2\n").unwrap();
    let blocked = invoke(root, &["land", "--unsafe-unsandboxed-witnesses"], true);
    assert!(!blocked.status.success(), "{blocked:?}");
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("Cannot run") || stderr.contains("ket-no-such-probe-executable"),
        "{stderr}"
    );
    let mut observer = open(root);
    assert_eq!(observer.repo.frontier_id(), "F0");
    assert!(observer.finality.records.is_empty());
    assert!(observer.excised_patch_ids.is_empty());
    assert!(fs::read_to_string(root.join("a.py"))
        .unwrap()
        .contains("return 2"));
    let py = if cfg!(windows) { "python" } else { "python3" };
    observer.tests.probes = vec![vec![py.into(), "-c".into(), "pass".into()]];
    observer.persist_all().unwrap();
    ket(root, &["land", "--unsafe-unsandboxed-witnesses"]);
    let settled = open(root);
    assert_eq!(settled.repo.frontier_id(), "F1");
    assert_eq!(
        settled.finality.records["p_2_alice"].state,
        FinalityState::Settled
    );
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

#[test]
fn pytest_per_case_handles_mixed_changes_parameters_changed_suites_and_distinguishes_failures() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(
        root.join("pricing.py"),
        "def price(tier: int) -> int:\n    if tier == 1:\n        return 10\n    return 0\n\ndef tax() -> int:\n    return 0\n",
    )
    .unwrap();
    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 10))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n",
    )
    .unwrap();
    setup(
        root,
        json!({
            "runners": {"pytest": ["python", "-c", PYTEST_JUNIT_RUNNER]},
            "redToGreen": true,
            "timeoutSeconds": 2
        }),
    );

    fs::write(
        root.join("pricing.py"),
        "def price(tier: int) -> int:\n    if tier == 1:\n        return 10\n    if tier == 2:\n        return 20\n    return 0\n\ndef tax() -> int:\n    return 0\n",
    )
    .unwrap();

    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 10))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n\ndef test_tier2():\n    assert price(2) == 20\n\ndef test_vacuous_sibling():\n    assert price(1) > 0\n",
    )
    .unwrap();
    let mixed_vacuous = invoke(root, &["check", "."], true);
    assert!(!mixed_vacuous.status.success(), "{mixed_vacuous:?}");
    let mixed_err = String::from_utf8_lossy(&mixed_vacuous.stderr);
    assert!(mixed_err.contains("already passes"), "{mixed_err}");

    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() >= 0\n\n@parametrize([('t1', (1, 10))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n\ndef test_tier2():\n    assert price(2) == 20\n",
    )
    .unwrap();
    let modified_vacuous = invoke(root, &["check", "."], true);
    assert!(!modified_vacuous.status.success(), "{modified_vacuous:?}");
    assert!(
        String::from_utf8_lossy(&modified_vacuous.stderr).contains("already passes"),
        "{modified_vacuous:?}"
    );

    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 10)), ('t2', (2, 20)), ('t1_dup', (1, 10))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n",
    )
    .unwrap();
    let param_vacuous = invoke(root, &["check", "."], true);
    assert!(!param_vacuous.status.success(), "{param_vacuous:?}");
    assert!(
        String::from_utf8_lossy(&param_vacuous.stderr).contains("already passes"),
        "{param_vacuous:?}"
    );

    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 10)), ('t2', (2, 20))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n",
    )
    .unwrap();
    let param_ok = ket(root, &["check", "."]);
    assert!(
        param_ok.contains("PASS suite:test_pricing.py:test_tiers[t2]"),
        "{param_ok}"
    );
    ket(root, &["land"]);

    fs::write(
        root.join("pricing.py"),
        "def price(tier: int) -> int:\n    if tier == 1:\n        return 12\n    if tier == 2:\n        return 20\n    return 0\n\ndef tax() -> int:\n    return 0\n",
    )
    .unwrap();
    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10 + 0\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 12)), ('t2', (2, 20))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) >= expected_base()\n",
    )
    .unwrap();
    let changed_suite_bad = invoke(root, &["check", "."], true);
    assert!(!changed_suite_bad.status.success());

    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 12\n\ndef test_tax():\n    assert tax() == 0\n\n@parametrize([('t1', (1, 10)), ('t2', (2, 20))])\ndef test_tiers(tier, expected):\n    assert price(tier) >= expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n",
    )
    .unwrap();
    let helper_only_ok = invoke(root, &["check", "."], true);
    assert!(!helper_only_ok.status.success());

    fs::write(
        root.join("pricing.py"),
        "def price(tier: int) -> int:\n    if tier == 1:\n        return 10\n    if tier == 2:\n        return 20\n    return 0\n\ndef tax() -> int:\n    return 5\n",
    )
    .unwrap();
    fs::write(
        root.join("test_pricing.py"),
        "from pricing import price, tax\n\ndef expected_base():\n    return 10\n\ndef test_tax():\n    assert tax() == 5\n\n@parametrize([('t1', (1, 10)), ('t2', (2, 20))])\ndef test_tiers(tier, expected):\n    assert price(tier) == expected\n\ndef test_base_price():\n    assert price(1) == expected_base()\n",
    )
    .unwrap();
    ket(root, &["land"]);

    fs::write(
        root.join("pricing.py"),
        "def price(tier: int) -> int:\n    if tier == 1:\n        return 10\n    if tier == 2:\n        return 20\n    return 0\n\ndef tax() -> int:\n    return 7\n",
    )
    .unwrap();
    fs::write(
        root.join("test_extra.py"),
        "from pricing import tax\n\n@mark_setup_error('db fixture unavailable')\ndef test_setup_err():\n    assert tax() == 7\n",
    )
    .unwrap();
    let setup_err = invoke(root, &["check", "."], true);
    assert!(!setup_err.status.success(), "{setup_err:?}");
    let setup_msg = String::from_utf8_lossy(&setup_err.stderr);
    assert!(
        setup_msg.contains("Setup/runtime error") || setup_msg.contains("errored"),
        "{setup_msg}"
    );

    fs::write(
        root.join("test_extra.py"),
        "from pricing import tax\n\n@mark_skip('todo')\ndef test_skipped():\n    assert tax() == 7\n",
    )
    .unwrap();
    let skip_err = invoke(root, &["check", "."], true);
    assert!(!skip_err.status.success(), "{skip_err:?}");
    let skip_msg = String::from_utf8_lossy(&skip_err.stderr);
    assert!(skip_msg.contains("skipped"), "{skip_msg}");

    fs::write(
        root.join("test_extra.py"),
        "from pricing import tax\nif tax() == 5:\n    raise ImportError('missing symbol on base')\n\ndef test_collect():\n    assert tax() == 7\n",
    )
    .unwrap();
    let collect_err = invoke(root, &["check", "."], true);
    assert!(!collect_err.status.success(), "{collect_err:?}");
    let collect_msg = String::from_utf8_lossy(&collect_err.stderr);
    assert!(collect_msg.contains("Collection failure"), "{collect_msg}");

    fs::write(
        root.join("test_extra.py"),
        "import time\nfrom pricing import tax\n\ndef test_timeout_on_base():\n    if tax() == 5:\n        time.sleep(5)\n    assert tax() == 7\n",
    )
    .unwrap();
    let timeout_err = invoke(root, &["check", "."], true);
    assert!(!timeout_err.status.success(), "{timeout_err:?}");
    let timeout_msg = String::from_utf8_lossy(&timeout_err.stderr);
    assert!(timeout_msg.contains("timed out"), "{timeout_msg}");
}

#[test]
fn vitest_and_jest_per_case_red_to_green_enforce_mixed_parameterized_and_suite_errors() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::create_dir_all(root.join("node_modules/typescript/bin")).unwrap();
    fs::write(
        root.join("node_modules/typescript/bin/tsc"),
        "process.exit(0);\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("node_modules/mock-runner")).unwrap();
    fs::write(
        root.join("node_modules/mock-runner/run.js"),
        JS_JSON_RUNNER,
    )
    .unwrap();
    fs::write(root.join("package.json"), "{\"name\":\"calc-test\"}\n").unwrap();
    fs::write(
        root.join("calc.ts"),
        "export function doubleVal(x: number): number { return x === 1 ? 2 : 0; }\nexport function fee(): number { return 5; }\n",
    )
    .unwrap();
    fs::write(
        root.join("calc.test.ts"),
        "import { doubleVal, fee } from './calc';\nconst expectedFee = () => 5;\ndescribe('calc', () => {\n  test('keeps fee', () => { expect(fee()).toBe(expectedFee()); });\n  test.each([[1, 2]])('double(%i) = %i', (a, b) => { expect(doubleVal(a)).toBe(b); });\n});\n",
    )
    .unwrap();
    fs::write(
        root.join("util.js"),
        "export function triple(x) { return x === 1 ? 3 : 0; }\n",
    )
    .unwrap();
    fs::write(
        root.join("util.test.js"),
        "import { triple } from './util.js';\ntest('triple 1', () => { expect(triple(1)).toBe(3); });\n",
    )
    .unwrap();
    setup(
        root,
        json!({
            "runners": {"vitest": ["node", "node_modules/mock-runner/run.js", "run"]},
            "redToGreen": true
        }),
    );

    fs::write(
        root.join("calc.ts"),
        "export function doubleVal(x: number): number { return x * 2; }\nexport function fee(): number { return 5; }\n",
    )
    .unwrap();
    fs::write(
        root.join("calc.test.ts"),
        "import { doubleVal, fee } from './calc';\nconst expectedFee = () => 5;\ndescribe('calc', () => {\n  test('keeps fee', () => { expect(fee()).toBe(expectedFee()); });\n  test.each([[1, 2], [3, 6]])('double(%i) = %i', (a, b) => { expect(doubleVal(a)).toBe(b); });\n  test('vacuous', () => { expect(fee()).toBeGreaterThan(0); });\n});\n",
    )
    .unwrap();
    let rejected = invoke(root, &["check", "."], true);
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("already passes"),
        "{rejected:?}"
    );

    fs::write(
        root.join("calc.test.ts"),
        "import { doubleVal, fee } from './calc';\nconst expectedFee = () => 5;\ndescribe('calc', () => {\n  test('keeps fee', () => { expect(fee()).toBe(expectedFee()); });\n  test.each([[1, 2], [3, 6]])('double(%i) = %i', (a, b) => { expect(doubleVal(a)).toBe(b); });\n});\n",
    )
    .unwrap();
    let passed = ket(root, &["check", "."]);
    assert!(
        passed.contains("PASS suite:calc.test.ts:calc::double(3) = 6")
            && !passed.contains("util.test.js"),
        "{passed}"
    );
    ket(root, &["land"]);

    let cfg_path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"]["runners"] = json!({"jest": ["node", "node_modules/mock-runner/run.js", "--runInBand", "--runTestsByPath"]});
    fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

    fs::write(
        root.join("util.js"),
        "export function triple(x) { return x * 3; }\n",
    )
    .unwrap();
    fs::write(
        root.join("util.test.js"),
        "import { triple } from './util.js';\ntest('triple 1', () => { expect(triple(1)).toBe(3); });\ntest('triple 2', () => { expect(triple(2)).toBe(6); });\n",
    )
    .unwrap();
    let jest_js_ok = ket(root, &["check", "."]);
    assert!(
        jest_js_ok.contains("PASS suite:util.test.js:triple 2")
            && !jest_js_ok.contains("calc.test.ts"),
        "{jest_js_ok}"
    );
    ket(root, &["land"]);

    fs::write(
        root.join("calc.ts"),
        "export function doubleVal(x: number): number { return x * 2; }\nexport function fee(): number { return 9; }\n",
    )
    .unwrap();
    fs::write(
        root.join("calc.test.ts"),
        "import { doubleVal, fee } from './calc';\nconst expectedFee = () => 9;\ndescribe('calc', () => {\n  test('keeps fee', () => { expect(fee()).toBe(expectedFee()); });\n  test.each([[1, 2], [3, 6]])('double(%i) = %i', (a, b) => { expect(doubleVal(a)).toBe(b); });\n});\n",
    )
    .unwrap();
    let jest_changed_suite = ket(root, &["check", "."]);
    assert!(
        jest_changed_suite.contains("PASS suite:calc.test.ts:calc::keeps fee"),
        "{jest_changed_suite}"
    );

    fs::write(
        root.join("broken.spec.ts"),
        "import { fee } from './calc';\nif (fee() === 5) { throw new Error('SyntaxError: bad import on base'); }\ntest('fee', () => { expect(fee()).toBe(9); });\n",
    )
    .unwrap();
    let jest_collect = invoke(root, &["check", "."], true);
    assert!(!jest_collect.status.success(), "{jest_collect:?}");
    let jest_collect_err = String::from_utf8_lossy(&jest_collect.stderr);
    assert!(
        jest_collect_err.contains("Collection failure"),
        "{jest_collect_err}"
    );

    fs::write(
        root.join("broken.spec.ts"),
        "import { fee } from './calc';\ntest.skip('skipped case', () => { expect(fee()).toBe(9); });\ntest('real case', () => { expect(fee()).toBe(9); });\n",
    )
    .unwrap();
    let jest_skip = invoke(root, &["check", "."], true);
    assert!(!jest_skip.status.success(), "{jest_skip:?}");
    let jest_skip_err = String::from_utf8_lossy(&jest_skip.stderr);
    assert!(jest_skip_err.contains("skipped"), "{jest_skip_err}");

    fs::write(
        root.join("broken.spec.ts"),
        "import { fee } from './calc';\ntest('hook error', () => { if (fee() === 5) { throw new Error('beforeEach hook failed'); } expect(fee()).toBe(9); });\n",
    )
    .unwrap();
    let jest_hook_err = invoke(root, &["check", "."], true);
    assert!(!jest_hook_err.status.success(), "{jest_hook_err:?}");
    let jest_hook_msg = String::from_utf8_lossy(&jest_hook_err.stderr);
    assert!(jest_hook_msg.contains("errored on the base"), "{jest_hook_msg}");
}

#[test]
fn missing_report_fails_closed_and_disabled_per_test_evidence_retains_file_level_selection() {
    let (_dir, root) = project_dir();
    let root = root.as_path();
    fs::write(root.join("pricing.py"), "def price():\n    return 1\n").unwrap();
    fs::write(root.join("tax.py"), "def tax():\n    return 0\n").unwrap();
    fs::write(
        root.join("test_tax.py"),
        "from tax import tax\nassert False\n",
    )
    .unwrap();
    let plain_runner =
        "import sys; target = [a for a in sys.argv[1:] if not a.startswith('-')][-1]; exec(open(target).read())";
    setup(
        root,
        json!({"runners":{"pytest":["python", "-c", plain_runner]}, "redToGreen":true}),
    );
    fs::write(root.join("pricing.py"), "def price():\n    return 2\n").unwrap();
    fs::write(
        root.join("test_price.py"),
        "from pricing import price\nassert price() == 2\n",
    )
    .unwrap();

    let missing = invoke(root, &["check", "."], true);
    assert!(!missing.status.success(), "{missing:?}");
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("Missing test report"),
        "{missing_err}"
    );

    let cfg_path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"]["redToGreen"] = json!(false);
    fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

    let file_level = ket(root, &["check", "."]);
    assert!(
        file_level.contains("PASS suite:test_price.py") && !file_level.contains("test_tax"),
        "{file_level}"
    );
    ket(root, &["land"]);
    assert_eq!(open(root).log.entries.len(), 1);
}
