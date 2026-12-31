use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct CliHarness {
    tmp: TempDir,
    home: PathBuf,
    src: PathBuf,
}

impl CliHarness {
    fn new(files: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("ket-home");
        let src = tmp.path().join("project");
        fs::create_dir_all(&src).unwrap();
        for (rel, body) in files {
            let dest = src.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(dest, body).unwrap();
        }
        let harness = Self {
            tmp,
            home,
            src,
        };
        harness.ok(&harness.src, &["init", "--actor", "alice"]);
        harness
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.home)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            out.status.success(),
            "{args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn ok_json(&self, cwd: &Path, args: &[&str]) -> Value {
        let raw = self.ok(cwd, args);
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\n{raw}"))
    }

    fn open_lens(&self, name: &str) -> PathBuf {
        let dir = self.tmp.path().join(name);
        self.ok(
            &self.src,
            &["open", self.src.to_str().unwrap(), dir.to_str().unwrap()],
        );
        dir
    }
}

#[test]
fn cli_two_lens_drift_status_check_watch_sync_and_disconnected_workflow() {
    let h = CliHarness::new(&[
        ("a.py", "def alpha():\n    return 1\n"),
        ("b.py", "def beta():\n    return 2\n"),
    ]);
    let remote_dir = h.tmp.path().join("origin.ket");
    fs::create_dir_all(&remote_dir).unwrap();
    h.ok(
        &h.src,
        &["remote", "add", "origin", remote_dir.to_str().unwrap()],
    );

    let before_sync = h.ok_json(&h.src, &["status", "--json"]);
    assert_eq!(before_sync["remoteFreshness"]["state"], "unknown");
    assert_eq!(before_sync["remoteFreshness"]["fetched"], false);
    assert_eq!(before_sync["remoteFreshness"]["upToDateConfirmed"], false);

    h.ok(&h.src, &["sync"]);
    fs::remove_dir_all(&remote_dir).unwrap();

    let lens_a = h.open_lens("lens-a");
    let lens_b = h.open_lens("lens-b");

    let status_offline = h.ok_json(&lens_b, &["status", "--json"]);
    assert_eq!(status_offline["drift"]["state"], "up_to_date");
    assert_eq!(status_offline["drift"]["drifted"], false);
    assert_eq!(status_offline["remoteFreshness"]["state"], "unverified");
    assert_eq!(status_offline["remoteFreshness"]["fetched"], false);
    assert_eq!(status_offline["remoteFreshness"]["upToDateConfirmed"], false);
    assert_eq!(
        status_offline["remoteFreshness"]["remotes"][0]["lastSyncedFrontier"],
        "F0"
    );

    fs::write(lens_a.join("a.py"), "def alpha():\n    return 10\n").unwrap();
    h.ok(&lens_a, &["land", "-m", "lens A offline land"]);

    assert_eq!(
        fs::read_to_string(lens_b.join("a.py")).unwrap(),
        "def alpha():\n    return 1\n"
    );
    let b_edit = "def beta():\n    return 20\n";
    fs::write(lens_b.join("b.py"), b_edit).unwrap();
    let manifest_b_before = fs::read(lens_b.join(".ket-lens/manifest.json")).unwrap();

    let status_drifted = h.ok_json(&lens_b, &["status", "--json"]);
    assert_eq!(status_drifted["drift"]["state"], "behind");
    assert_eq!(status_drifted["drift"]["drifted"], true);
    assert_eq!(status_drifted["drift"]["baselineFrontier"], "F0");
    assert_eq!(status_drifted["drift"]["localFrontier"], "F1");
    assert_eq!(status_drifted["drift"]["behindFrontiers"], 1);
    assert_eq!(status_drifted["remoteFreshness"]["state"], "ahead");
    assert_eq!(
        status_drifted["remoteFreshness"]["remotes"][0]["localAheadEntries"],
        1
    );
    assert_eq!(status_drifted["remoteFreshness"]["upToDateConfirmed"], false);

    let status_human = h.ok(&lens_b, &["status"]);
    assert!(status_human.contains("Drift: behind local frontier by 1 frontier"), "{status_human}");
    assert!(status_human.contains("Remote origin"), "{status_human}");
    assert!(status_human.contains("remote not fetched"), "{status_human}");

    let check_json = h.ok_json(&lens_b, &["check", "--json"]);
    assert_eq!(check_json["ok"], true, "{check_json}");
    assert_eq!(check_json["checkedAgainstFrontier"], true);
    assert_eq!(check_json["workingBase"], "F0");
    assert_eq!(check_json["frontier"], "F1");
    assert_eq!(check_json["drift"]["state"], "behind");
    assert_eq!(
        fs::read_to_string(lens_b.join("a.py")).unwrap(),
        "def alpha():\n    return 1\n"
    );
    assert_eq!(fs::read_to_string(lens_b.join("b.py")).unwrap(), b_edit);
    assert_eq!(
        fs::read(lens_b.join(".ket-lens/manifest.json")).unwrap(),
        manifest_b_before
    );

    let watch_readonly = h.ok_json(&lens_b, &["watch", "--once", "--json"]);
    assert_eq!(watch_readonly["incomingChangesAvailable"], true);
    assert_eq!(watch_readonly["drift"]["state"], "behind");
    assert_eq!(watch_readonly["remoteFreshness"]["state"], "ahead");
    assert_eq!(
        fs::read_to_string(lens_b.join("a.py")).unwrap(),
        "def alpha():\n    return 1\n"
    );
    assert_eq!(fs::read_to_string(lens_b.join("b.py")).unwrap(), b_edit);

    let watch_sync = h.ok_json(&lens_b, &["watch", "--once", "--sync", "--json"]);
    assert_eq!(watch_sync["synced"], true, "{watch_sync}");
    assert_eq!(watch_sync["frontier"], "F1");
    assert_eq!(watch_sync["baseFrontier"], "F1");
    assert_eq!(watch_sync["drift"]["state"], "preserved_behind");
    assert_eq!(watch_sync["drift"]["oldestPreservedBase"], "F0");
    assert!(fs::read_to_string(lens_b.join("a.py"))
        .unwrap()
        .contains("return 10"));
    assert_eq!(fs::read_to_string(lens_b.join("b.py")).unwrap(), b_edit);

    h.ok(&lens_b, &["land", "-m", "lens B offline land"]);
    let status_final = h.ok_json(&lens_b, &["status", "--json"]);
    assert_eq!(status_final["frontier"], "F2");
    assert_eq!(status_final["drift"]["state"], "up_to_date");
    assert_eq!(status_final["drift"]["drifted"], false);
    assert_eq!(status_final["remoteFreshness"]["state"], "ahead");
    assert_eq!(
        status_final["remoteFreshness"]["remotes"][0]["localAheadEntries"],
        2
    );
}

#[test]
fn cli_unreachable_remote_never_fetches_and_retains_conflict_diagnostics() {
    let h = CliHarness::new(&[
        ("pricing.py", "def price(x):\n    return x + 1\n"),
        ("clean.py", "def label():\n    return 1\n"),
    ]);
    h.ok(
        &h.src,
        &[
            "remote",
            "add",
            "origin",
            "http://127.0.0.1:1/v1/repos/acme/app",
        ],
    );

    let status_json = h.ok_json(&h.src, &["status", "--json"]);
    assert_eq!(status_json["remoteFreshness"]["state"], "unknown");
    assert_eq!(status_json["remoteFreshness"]["fetched"], false);
    assert_eq!(status_json["remoteFreshness"]["upToDateConfirmed"], false);

    let status_human = h.ok(&h.src, &["status"]);
    assert!(
        status_human.contains("unknown (never synced; offline or not fetched"),
        "{status_human}"
    );
    let status_quiet = h.ok(&h.src, &["status", "--quiet"]);
    assert!(status_quiet.is_empty(), "{status_quiet}");

    let lens_a = h.open_lens("lens-a");
    let lens_b = h.open_lens("lens-b");

    fs::write(lens_a.join("pricing.py"), "def price(x):\n    return x * 2\n").unwrap();
    fs::write(lens_a.join("clean.py"), "def label():\n    return 2\n").unwrap();
    h.ok(&lens_a, &["land", "-m", "lens A price"]);

    let b_pricing = "def price(x):\n    return x * 3\n";
    fs::write(lens_b.join("pricing.py"), b_pricing).unwrap();

    let check_out = h.run(&lens_b, &["check", "--json"]);
    assert_eq!(check_out.status.code(), Some(4), "{check_out:?}");
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["ok"], false);
    assert_eq!(check_json["errorCode"], "E_CONFLICT");
    assert!(!check_json["prospectiveSuperpositions"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(fs::read_to_string(lens_b.join("pricing.py")).unwrap(), b_pricing);
    assert_eq!(
        fs::read_to_string(lens_b.join("clean.py")).unwrap(),
        "def label():\n    return 1\n"
    );

    let sync_local = h.ok_json(&lens_b, &["sync", "--local", "--json"]);
    assert_eq!(sync_local["ok"], true);
    assert_eq!(sync_local["mode"], "local");
    assert!(fs::read_to_string(lens_b.join("clean.py"))
        .unwrap()
        .contains("return 2"));
    assert_eq!(fs::read_to_string(lens_b.join("pricing.py")).unwrap(), b_pricing);

    let land_out = h.run(&lens_b, &["land", "--json", "-m", "lens B conflict"]);
    assert_eq!(land_out.status.code(), Some(4), "{land_out:?}");
    let land_json: Value = serde_json::from_slice(&land_out.stdout).unwrap();
    assert_eq!(land_json["ok"], false);
    assert_eq!(land_json["status"], "superposition");
    assert_eq!(land_json["errorCode"], "E_CONFLICT");
    assert!(!land_json["superpositions"].as_array().unwrap().is_empty());
    assert_eq!(fs::read_to_string(lens_b.join("pricing.py")).unwrap(), b_pricing);
}

#[test]
fn cli_push_updates_known_remote_freshness_without_claiming_up_to_date() {
    let h = CliHarness::new(&[("mod_a.py", "def value():\n    return 1\n")]);
    let remote_dir = h.tmp.path().join("push-origin.ket");
    fs::create_dir_all(&remote_dir).unwrap();
    h.ok(
        &h.src,
        &["remote", "add", "origin", remote_dir.to_str().unwrap()],
    );

    let before_push = h.ok_json(&h.src, &["status", "--json"]);
    assert_eq!(before_push["remoteFreshness"]["state"], "unknown");
    assert_eq!(before_push["remoteFreshness"]["upToDateConfirmed"], false);

    fs::write(h.src.join("mod_a.py"), "def value():\n    return 42\n").unwrap();
    h.ok(&h.src, &["land", "-m", "update value"]);
    h.ok(&h.src, &["push", ".", "origin"]);

    fs::remove_dir_all(&remote_dir).unwrap();

    let after_push = h.ok_json(&h.src, &["status", "--json"]);
    assert_eq!(after_push["remoteFreshness"]["state"], "unverified");
    assert_eq!(after_push["remoteFreshness"]["fetched"], false);
    assert_eq!(after_push["remoteFreshness"]["upToDateConfirmed"], false);
    assert_eq!(
        after_push["remoteFreshness"]["remotes"][0]["lastSyncedFrontier"],
        "F1"
    );
    assert_eq!(
        after_push["remoteFreshness"]["remotes"][0]["localAheadEntries"],
        0
    );
}
