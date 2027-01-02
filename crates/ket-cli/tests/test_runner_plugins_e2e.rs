//! End-to-end CLI tests for independent signed test runner plugins (`#587`):
//! - `ket plugin test` conformance suite on the sample external `unittest` plugin
//! - Signed plugin source, installation, verification, and upgrade via `ket.plugins`
//! - Mixed frameworks (`pytest` + external `unittest`) in one repository
//! - Standalone and enabled service (`ket daemon start`) parity for `ket check` and `ket land`
//! - Evidence reuse from `ket check` into `ket land`, timing breakdowns, and fail-closed trust

use ket_crypto::ActorKeyPair;
use ket_workspace::plugins::{Artifact, Package, Release};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

fn unittest_plugin_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("plugins/test-runners/unittest/ket_runner_unittest.py")
}

fn signed_test_runner_release(
    key: &ActorKeyPair,
    id: &str,
    version: &str,
    file: &str,
    bytes: &[u8],
) -> Release {
    let package = Package {
        id: id.into(),
        version: version.parse().unwrap(),
        protocol: "ket.plugin/v2".into(),
        semantic_schema: 1,
        storage_version: 1,
        capabilities: ["test_runner".into()].into(),
        extensions: Vec::new(),
        media_types: Vec::new(),
        signatures: Vec::new(),
        platforms: [(
            "any".into(),
            Artifact {
                file: file.into(),
                sha512: ket_lang::sha512_hex(bytes),
            },
        )]
        .into(),
    };
    Release {
        signature: key.sign_bytes(&package.payload().unwrap()).unwrap(),
        package,
    }
}

fn run_ket(root: &Path, home: &Path, args: &[&str], trust: bool) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_AUTO_INSTALL_PLUGINS")
        .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
        .env("KET_TEST_SECRET", "super-secret-value-must-not-leak")
        .args(args)
        .output()
        .unwrap()
}

fn ket_ok(root: &Path, home: &Path, args: &[&str], trust: bool) -> String {
    let out = run_ket(root, home, args, trust);
    assert!(
        out.status.success(),
        "ket {args:?} failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

struct DaemonGuard {
    root: PathBuf,
    home: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = run_ket(&self.root, &self.home, &["daemon", "stop"], true);
    }
}

#[test]
fn cli_plugin_test_runs_conformance_suite_on_sample_unittest_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let plugin_path = unittest_plugin_path();
    let out = ket_ok(
        tmp.path(),
        &home,
        &["plugin", "test", plugin_path.to_str().unwrap()],
        false,
    );
    assert!(
        out.contains("unittest 1.0.0 (ket.test-runner/v1) passed")
            && out.contains("batching=true")
            && out.contains("warm_worker=true")
            && out.contains("red_to_green=true"),
        "{out}"
    );
}

#[test]
fn signed_external_runner_mixed_frameworks_upgrade_and_standalone_service_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let source_dir = tmp.path().join("registry");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&source_dir).unwrap();

    let key = ActorKeyPair::generate("publisher").unwrap();
    let v1_bytes = fs::read(unittest_plugin_path()).unwrap();
    let v2_source = String::from_utf8(v1_bytes.clone())
        .unwrap()
        .replace("PLUGIN_VERSION = \"1.0.0\"", "PLUGIN_VERSION = \"1.1.0\"");
    let v2_bytes = v2_source.as_bytes().to_vec();

    let rel_v1 = signed_test_runner_release(&key, "unittest", "1.0.0", "unittest_v1.py", &v1_bytes);
    let rel_v2 = signed_test_runner_release(&key, "unittest", "1.1.0", "unittest_v2.py", &v2_bytes);
    fs::write(source_dir.join("unittest_v1.py"), &v1_bytes).unwrap();
    fs::write(source_dir.join("unittest_v2.py"), &v2_bytes).unwrap();
    fs::write(
        source_dir.join("index.json"),
        serde_json::to_vec(&[rel_v1, rel_v2]).unwrap(),
    )
    .unwrap();

    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 10\n\ndef tax():\n    return 2\n",
    )
    .unwrap();
    fs::write(
        root.join("ut_pricing.py"),
        "import unittest\nfrom pricing import price\n\nclass TestPricing(unittest.TestCase):\n    def test_price(self):\n        self.assertEqual(price(), 10)\n",
    )
    .unwrap();
    fs::write(
        root.join("test_tax.py"),
        "from pricing import tax\n\ndef test_tax():\n    assert tax() == 2\n",
    )
    .unwrap();

    ket_ok(&root, &home, &["init", "--actor", "alice"], false);
    ket_ok(
        &root,
        &home,
        &[
            "plugin",
            "source",
            "add",
            "team",
            source_dir.to_str().unwrap(),
            "--public-key",
            &key.public_key_b64,
        ],
        false,
    );
    ket_ok(&root, &home, &["plugin", "install", "unittest@1.0.0"], false);
    ket_ok(&root, &home, &["land", "-m", "Pin unittest runner plugin"], false);
    ket_ok(&root, &home, &["plugin", "verify"], false);

    let pytest_xml_runner = r"
import os, sys, xml.etree.ElementTree as ET
assert 'KET_TEST_SECRET' not in os.environ
xml_path = [a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--junitxml=')][0]
target = [a for a in sys.argv[1:] if not a.startswith('-')][0]
ns = {}
exec(compile(open(target).read(), target, 'exec'), ns)
ts = ET.Element('testsuite', name='pytest', tests='1', errors='0', skipped='0')
tc = ET.SubElement(ts, 'testcase', classname='test_tax', name='test_tax')
failed = False
try:
    ns['test_tax']()
except Exception as exc:
    failed = True
    f = ET.SubElement(tc, 'failure', message=f'{type(exc).__name__}: {exc}')
    f.text = str(exc)
ts.set('failures', '1' if failed else '0')
root = ET.Element('testsuites'); root.append(ts)
ET.ElementTree(root).write(xml_path, encoding='utf-8', xml_declaration=True)
sys.exit(1 if failed else 0)
";

    let cfg_path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"] = json!({
        "runners": {
            "pytest": [PYTHON, "-c", pytest_xml_runner]
        },
        "runnerPlugins": {
            "unittest": {
                "command": [PYTHON],
                "include": ["ut_*.py"],
                "batching": true
            }
        },
        "redToGreen": true
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 20\n\ndef tax():\n    return 4\n",
    )
    .unwrap();
    fs::write(
        root.join("ut_pricing.py"),
        "import unittest\nfrom pricing import price\n\nclass TestPricing(unittest.TestCase):\n    def test_price(self):\n        self.assertEqual(price(), 20)\n",
    )
    .unwrap();
    fs::write(
        root.join("test_tax.py"),
        "from pricing import tax\n\ndef test_tax():\n    assert tax() == 4\n",
    )
    .unwrap();

    let untrusted = run_ket(&root, &home, &["check", "."], false);
    assert!(!untrusted.status.success(), "untrusted runners must fail closed");
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("KET_TRUST_PROJECT_RUNNERS"),
        "{untrusted:?}"
    );

    let check_raw = ket_ok(&root, &home, &["--json", "-v", "check", "."], true);
    let check_json: Value = serde_json::from_str(&check_raw).unwrap();
    assert_eq!(check_json["ok"], true, "{check_json}");
    let rb = &check_json["diagnostics"]["timings"]["runnerBreakdown"];
    assert_eq!(rb["selection"]["status"], "measured", "{rb}");
    assert_eq!(rb["discovery"]["status"], "measured", "{rb}");
    assert_eq!(rb["testExecution"]["status"], "measured", "{rb}");
    assert_eq!(rb["resultProcessing"]["status"], "measured", "{rb}");
    assert_eq!(rb["compilation"]["status"], "unavailable", "{rb}");
    assert!(
        !check_raw.contains("super-secret-value-must-not-leak"),
        "diagnostics must never leak secrets"
    );

    let land_raw = ket_ok(&root, &home, &["--json", "land", "-m", "Update pricing and tax"], true);
    let land_json: Value = serde_json::from_str(&land_raw).unwrap();
    assert_eq!(land_json["status"], "landed", "{land_json}");
    let reused = land_json["evidence"]["checksReused"].as_u64().unwrap_or(0);
    assert!(
        reused > 0,
        "standalone ket land after unchanged ket check must reuse deterministic evidence: {land_json}"
    );

    ket_ok(&root, &home, &["daemon", "start"], true);
    let daemon_guard = DaemonGuard {
        root: root.clone(),
        home: home.clone(),
    };

    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 30\n\ndef tax():\n    return 4\n",
    )
    .unwrap();
    fs::write(
        root.join("ut_pricing.py"),
        "import unittest\nfrom pricing import price\n\nclass TestPricing(unittest.TestCase):\n    def test_price(self):\n        self.assertEqual(price(), 999)\n",
    )
    .unwrap();

    let svc_fail_check = run_ket(&root, &home, &["--json", "check", "."], true);
    assert!(!svc_fail_check.status.success(), "failing test must block service ket check");
    let svc_fail_land = run_ket(&root, &home, &["--json", "land", "-m", "must fail"], true);
    assert!(!svc_fail_land.status.success(), "failing test must block service ket land");

    fs::write(
        root.join("ut_pricing.py"),
        "import unittest\nfrom pricing import price\n\nclass TestPricing(unittest.TestCase):\n    def test_price(self):\n        self.assertEqual(price(), 30)\n",
    )
    .unwrap();
    let svc_check_raw = ket_ok(&root, &home, &["--json", "-v", "check", "."], true);
    let svc_check_json: Value = serde_json::from_str(&svc_check_raw).unwrap();
    assert_eq!(svc_check_json["ok"], true, "{svc_check_json}");
    let svc_rb = &svc_check_json["diagnostics"]["timings"]["runnerBreakdown"];
    assert_eq!(svc_rb["selection"]["status"], "measured", "{svc_rb}");
    assert_eq!(svc_rb["testExecution"]["status"], "measured", "{svc_rb}");

    let svc_land_raw = ket_ok(&root, &home, &["--json", "land", "-m", "Service land"], true);
    let svc_land_json: Value = serde_json::from_str(&svc_land_raw).unwrap();
    assert_eq!(svc_land_json["status"], "landed", "{svc_land_json}");

    drop(daemon_guard);

    ket_ok(&root, &home, &["plugin", "install", "unittest@1.1.0"], true);
    ket_ok(&root, &home, &["land", "-m", "Upgrade unittest to 1.1.0"], true);

    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 40\n\ndef tax():\n    return 4\n",
    )
    .unwrap();
    fs::write(
        root.join("ut_pricing.py"),
        "import unittest\nfrom pricing import price\n\nclass TestPricing(unittest.TestCase):\n    def test_price(self):\n        self.assertEqual(price(), 40)\n",
    )
    .unwrap();
    let upg_raw = ket_ok(&root, &home, &["--json", "-v", "check", "."], true);
    let upg_json: Value = serde_json::from_str(&upg_raw).unwrap();
    assert_eq!(upg_json["ok"], true, "{upg_json}");
    let runners = upg_json["diagnostics"]["timings"]["runnerBreakdown"]["runners"]
        .as_array()
        .expect("per-runner timing breakdown present");
    assert!(
        runners
            .iter()
            .any(|r| r["runnerId"] == "unittest" && r["pluginVersion"] == "1.1.0"),
        "upgraded plugin version must be reflected in diagnostics: {runners:?}"
    );
}
