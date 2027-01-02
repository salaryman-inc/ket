//! Deterministic PR counter and correctness tests for Issue #454:
//! Assert `worker_spawns == 0` for `ket status` on clean initialized workspaces
//! (including trivia differences, module-name collisions, touched clean files,
//! legacy manifests, and 400-file repos) while preserving detection of real edits
//! including same-size edits and restored-mtime edits.

use ket_workspace::LocalLensManifest;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

struct TestRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl TestRepo {
    fn empty() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let ket_home = temp.path().join("ket-home");
        let lenses_root = temp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&ket_home).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        Self {
            _temp: temp,
            root,
            ket_home,
            lenses_root,
        }
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn run_profiled(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env("KET_PROFILE_STARTUP", "1")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_REMOTE_CERT")
            .env_remove("KET_REMOTE_KEY")
            .env_remove("KET_REMOTE_CERT_CHAIN")
            .env_remove("KET_UNSAFE_ALLOW_UNSANDBOXED_WITNESSES")
            .args(args)
            .output()
            .unwrap()
    }

    fn ok_profiled(&self, cwd: &Path, args: &[&str]) -> (String, Vec<Value>) {
        let out = self.run_profiled(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} in {} failed:\nstdout: {}\nstderr: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let spans = parse_profile_spans(&out.stderr);
        (String::from_utf8(out.stdout).unwrap(), spans)
    }

    fn init(&self) {
        let (_, _) = self.ok_profiled(&self.root, &["init", "--actor", "alice"]);
    }
}

fn parse_profile_spans(stderr: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|line| line.strip_prefix("KET_PROFILE "))
        .filter_map(|raw| serde_json::from_str::<Value>(raw).ok())
        .collect()
}

fn worker_spawn_count(spans: &[Value]) -> usize {
    spans
        .iter()
        .filter(|span| span["phase"] == "worker.spawn")
        .count()
}

fn wait_for_next_fs_tick() {
    thread::sleep(Duration::from_millis(25));
}

#[test]
fn clean_initialized_workspace_spawns_zero_workers_across_edge_cases() {
    let repo = TestRepo::empty();
    for i in 0..6 {
        repo.write(
            &format!("src/mod_{i}.rs"),
            &format!(
                "pub fn compute_{i}(x: i64) -> i64 {{\n    let base = x + {};\n    base * 2\n}}\n",
                i + 1
            ),
        );
    }
    repo.write(
        "src/target.rs",
        "// trivia header\npub fn entry_value(x: i64) -> i64 {\r\n    x + 1\r\n}\r\n",
    );
    repo.write("src/foo.rs", "pub fn from_src() -> i32 { 1 }\n");
    repo.write("foo.rs", "pub fn from_root() -> i32 { 2 }\n");
    repo.write("src/a-b.rs", "pub fn dashed() -> i32 { 3 }\n");
    repo.write("src/a_b.rs", "pub fn underscored() -> i32 { 4 }\n");
    repo.write("src/comment_only.rs", "// comment only\n");
    repo.write("src/empty.rs", "");
    repo.write("pricing.py", "def price(x):\r\n    return x + 1\r\n");
    repo.write("README.md", "# Clean Status Fixture\n");
    repo.write("config.json", "{\"enabled\": true}\n");
    repo.write(".gitignore", "*.ignored\n");
    repo.write("scratch.ignored", "ignored content\n");

    wait_for_next_fs_tick();
    repo.init();

    let manifest = LocalLensManifest::load(&repo.root).unwrap();
    for expected in [
        "src/target.rs",
        "src/foo.rs",
        "foo.rs",
        "src/a-b.rs",
        "src/a_b.rs",
        "src/comment_only.rs",
        "src/empty.rs",
        "pricing.py",
        "README.md",
        "config.json",
        ".gitignore",
    ] {
        assert!(
            manifest.file_hashes.contains_key(expected),
            "initialized manifest missing {expected}"
        );
    }
    assert!(
        !manifest.file_hashes.contains_key("scratch.ignored"),
        "ignored file must not enter manifest"
    );
    #[cfg(unix)]
    {
        assert!(
            manifest.stats_recorded_at.is_some(),
            "unix init must record filesystem clock for stat fast-path"
        );
        assert_eq!(
            manifest.file_stats.len(),
            manifest.file_hashes.len(),
            "every clean initialized file should have a cached stat fingerprint"
        );
    }

    let (status_out, status_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(status_out.contains("Working tree clean"), "{status_out}");
    assert_eq!(
        worker_spawn_count(&status_spans),
        0,
        "clean ket status must spawn 0 language workers: {status_spans:?}"
    );

    let (json_out, json_spans) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let payload: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(payload["clean"], true, "{payload}");
    assert_eq!(payload["files"].as_array().unwrap().len(), 0, "{payload}");
    assert_eq!(
        worker_spawn_count(&json_spans),
        0,
        "clean ket status --json must spawn 0 language workers: {json_spans:?}"
    );

    let (watch_out, watch_spans) = repo.ok_profiled(&repo.root, &["watch", "--once"]);
    assert!(watch_out.contains("Frontier F0"), "{watch_out}");
    assert_eq!(
        worker_spawn_count(&watch_spans),
        0,
        "clean ket watch --once must spawn 0 language workers: {watch_spans:?}"
    );

    wait_for_next_fs_tick();
    let untouched_path = repo.root.join("src/target.rs");
    let untouched_bytes = fs::read(&untouched_path).unwrap();
    fs::write(&untouched_path, &untouched_bytes).unwrap();
    let (rewritten_out, rewritten_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(
        rewritten_out.contains("Working tree clean"),
        "rewriting identical bytes must stay clean: {rewritten_out}"
    );
    assert_eq!(
        worker_spawn_count(&rewritten_spans),
        0,
        "identically rewritten file must not spawn workers: {rewritten_spans:?}"
    );

    let mut legacy = LocalLensManifest::load(&repo.root).unwrap();
    legacy.file_stats.clear();
    legacy.stats_recorded_at = None;
    legacy.save(&repo.root).unwrap();
    let (legacy_out, legacy_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(legacy_out.contains("Working tree clean"), "{legacy_out}");
    assert_eq!(
        worker_spawn_count(&legacy_spans),
        0,
        "legacy manifest without fileStats must still spawn 0 workers when clean: {legacy_spans:?}"
    );
}

#[test]
fn real_edits_detected_including_same_size_and_restored_mtime() {
    let repo = TestRepo::empty();
    repo.write(
        "src/target.rs",
        "pub fn entry_value(x: i64) -> i64 {\n    x + 1\n}\n",
    );
    repo.write("src/foo.rs", "pub fn from_src() -> i32 { 1 }\n");
    repo.write("foo.rs", "pub fn from_root() -> i32 { 2 }\n");
    repo.write("pricing.py", "def price(x):\n    return x + 1\n");

    wait_for_next_fs_tick();
    repo.init();

    let target_path = repo.root.join("src/target.rs");
    let original_bytes = fs::read(&target_path).unwrap();
    let original_mtime = fs::metadata(&target_path).unwrap().modified().unwrap();

    let (clean_out, clean_spans) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let clean_json: Value = serde_json::from_str(&clean_out).unwrap();
    assert_eq!(clean_json["clean"], true, "{clean_json}");
    assert_eq!(worker_spawn_count(&clean_spans), 0);

    wait_for_next_fs_tick();
    let same_size_edit = "pub fn entry_value(x: i64) -> i64 {\n    x + 2\n}\n";
    assert_eq!(same_size_edit.len(), original_bytes.len());
    fs::write(&target_path, same_size_edit).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&target_path)
        .unwrap()
        .set_modified(original_mtime)
        .unwrap();
    assert_eq!(
        fs::metadata(&target_path).unwrap().modified().unwrap(),
        original_mtime,
        "test precondition: mtime must be restored to original value"
    );
    assert_eq!(
        fs::metadata(&target_path).unwrap().len(),
        original_bytes.len() as u64,
        "test precondition: byte length must remain identical"
    );

    let manifest = LocalLensManifest::load(&repo.root).unwrap();
    let direct_changes = manifest.changed_paths(&repo.root).unwrap();
    assert!(
        direct_changes.contains_key("src/target.rs"),
        "changed_paths must detect same-size edit with restored mtime: {direct_changes:?}"
    );

    let (dirty_out, dirty_spans) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let dirty_json: Value = serde_json::from_str(&dirty_out).unwrap();
    assert_eq!(dirty_json["clean"], false, "{dirty_json}");
    assert_eq!(dirty_json["files"].as_array().unwrap().len(), 1, "{dirty_json}");
    assert_eq!(dirty_json["files"][0]["path"], "src/target.rs");
    assert_eq!(dirty_json["files"][0]["status"], "M");
    assert!(
        dirty_json["semanticOps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["kind"] == "MutateBody"),
        "dirty status must still compute semantic ops: {dirty_json}"
    );
    assert!(
        worker_spawn_count(&dirty_spans) >= 1,
        "dirty Rust edit must still invoke worker for semantic diff: {dirty_spans:?}"
    );

    fs::write(&target_path, &original_bytes).unwrap();
    let (restored_out, restored_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(restored_out.contains("Working tree clean"), "{restored_out}");
    assert_eq!(worker_spawn_count(&restored_spans), 0);

    repo.write("foo.rs", "pub fn from_root() -> i32 { 9 }\n");
    let (colliding_out, _) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let colliding_json: Value = serde_json::from_str(&colliding_out).unwrap();
    assert_eq!(colliding_json["clean"], false, "{colliding_json}");
    assert_eq!(colliding_json["files"][0]["path"], "foo.rs");
    assert_eq!(colliding_json["files"][0]["status"], "M");

    repo.write("foo.rs", "pub fn from_root() -> i32 { 2 }\n");
    repo.write("src/added.rs", "pub fn added() -> i32 { 42 }\n");
    fs::remove_file(repo.root.join("pricing.py")).unwrap();
    let (add_del_out, _) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let add_del_json: Value = serde_json::from_str(&add_del_out).unwrap();
    let files = add_del_json["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{add_del_json}");
    assert!(files
        .iter()
        .any(|f| f["path"] == "src/added.rs" && f["status"] == "A"));
    assert!(files
        .iter()
        .any(|f| f["path"] == "pricing.py" && f["status"] == "D"));

    let mut tampered = LocalLensManifest::load(&repo.root).unwrap();
    tampered
        .file_hashes
        .insert("src/target.rs".into(), "0".repeat(128));
    let tampered_changes = tampered.changed_paths(&repo.root).unwrap();
    assert!(
        tampered_changes.contains_key("src/target.rs"),
        "in-memory file_hashes mutation must invalidate stat cache match"
    );
}

#[test]
fn immediate_same_tick_same_size_edit_is_detected() {
    let repo = TestRepo::empty();
    repo.write("pricing.py", "def price(x):\n    return x + 1\n");
    repo.init();

    let py_path = repo.root.join("pricing.py");
    let orig_mtime = fs::metadata(&py_path).unwrap().modified().unwrap();
    fs::write(&py_path, "def price(x):\n    return x + 2\n").unwrap();
    OpenOptions::new()
        .write(true)
        .open(&py_path)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    let manifest = LocalLensManifest::load(&repo.root).unwrap();
    let changes = manifest.changed_paths(&repo.root).unwrap();
    assert!(
        changes.contains_key("pricing.py"),
        "racy same-tick same-size edit must be detected: {changes:?}"
    );
}

#[test]
fn post_land_sync_and_spawned_lens_stay_clean_with_zero_workers() {
    let repo = TestRepo::empty();
    repo.write("pricing.py", "def price(x):\n    return x + 1\n");
    repo.write("src/foo.rs", "pub fn from_src() -> i32 { 1 }\n");
    repo.write("foo.rs", "pub fn from_root() -> i32 { 2 }\n");
    repo.write("src/comment_only.rs", "// comment only\n");
    wait_for_next_fs_tick();
    repo.init();

    repo.write("pricing.py", "def price(x):\n    return x + 2\n");
    let (land_out, _) = repo.ok_profiled(&repo.root, &["land", "-m", "update price"]);
    assert!(land_out.contains("-> F1"), "{land_out}");
    assert!(
        repo.root.join("foo.rs").exists(),
        "land reconcile must never delete unprojected colliding file"
    );
    assert!(
        repo.root.join("src/comment_only.rs").exists(),
        "land reconcile must never delete comment-only file"
    );

    wait_for_next_fs_tick();
    let (status_out, status_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(status_out.contains("Working tree clean"), "{status_out}");
    assert_eq!(
        worker_spawn_count(&status_spans),
        0,
        "clean status after land must spawn 0 workers: {status_spans:?}"
    );

    let (sync_out, _) = repo.ok_profiled(&repo.root, &["sync"]);
    assert!(sync_out.contains("F1"), "{sync_out}");
    assert!(
        repo.root.join("foo.rs").exists(),
        "sync reconcile must never delete unprojected colliding file"
    );
    assert!(
        repo.root.join("src/comment_only.rs").exists(),
        "sync reconcile must never delete comment-only file"
    );
    let (post_sync_out, post_sync_spans) = repo.ok_profiled(&repo.root, &["status"]);
    assert!(
        post_sync_out.contains("Working tree clean"),
        "{post_sync_out}"
    );
    assert_eq!(
        worker_spawn_count(&post_sync_spans),
        0,
        "clean status after sync must spawn 0 workers: {post_sync_spans:?}"
    );

    let lens_dir = repo.lenses_root.join("clean-lens");
    let (spawn_out, _) = repo.ok_profiled(
        &repo.root,
        &[
            "lens",
            "spawn",
            "agent-1",
            lens_dir.to_str().unwrap(),
            "--modules",
            "pricing",
        ],
    );
    assert!(spawn_out.contains("Spawned agent lens"), "{spawn_out}");
    let (lens_status_out, lens_status_spans) = repo.ok_profiled(&lens_dir, &["status"]);
    assert!(
        lens_status_out.contains("Working tree clean"),
        "{lens_status_out}"
    );
    assert_eq!(
        worker_spawn_count(&lens_status_spans),
        0,
        "clean status in spawned lens must spawn 0 workers: {lens_status_spans:?}"
    );

    wait_for_next_fs_tick();
    let lens_py = lens_dir.join("pricing.py");
    let orig_mtime = fs::metadata(&lens_py).unwrap().modified().unwrap();
    let orig = fs::read_to_string(&lens_py).unwrap();
    let edited = orig.replace("x + 2", "x + 3");
    assert_eq!(edited.len(), orig.len());
    fs::write(&lens_py, &edited).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&lens_py)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    let (lens_dirty_out, _) = repo.ok_profiled(&lens_dir, &["status", "--json"]);
    let lens_dirty_json: Value = serde_json::from_str(&lens_dirty_out).unwrap();
    assert_eq!(lens_dirty_json["clean"], false, "{lens_dirty_json}");
    assert_eq!(lens_dirty_json["files"][0]["path"], "pricing.py");
}

#[test]
fn four_hundred_file_rust_repo_clean_status_uses_zero_workers_and_detects_single_edit() {
    let repo = TestRepo::empty();
    for i in 0..400 {
        repo.write(
            &format!("src/mod_{i:03}.rs"),
            &format!("pub fn fn_{i:03}(x: i64) -> i64 {{\n    x + {i}\n}}\n"),
        );
    }

    wait_for_next_fs_tick();
    repo.init();

    let (clean_out, clean_spans) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let clean_json: Value = serde_json::from_str(&clean_out).unwrap();
    assert_eq!(clean_json["clean"], true, "{clean_json}");
    assert_eq!(clean_json["files"].as_array().unwrap().len(), 0);
    assert_eq!(
        worker_spawn_count(&clean_spans),
        0,
        "400-file clean repo status must spawn 0 language workers: {clean_spans:?}"
    );

    wait_for_next_fs_tick();
    let target = repo.root.join("src/mod_123.rs");
    let orig_mtime = fs::metadata(&target).unwrap().modified().unwrap();
    let orig = fs::read_to_string(&target).unwrap();
    let edited = orig.replace("x + 123", "x + 456");
    assert_eq!(edited.len(), orig.len());
    fs::write(&target, &edited).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&target)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    let (dirty_out, dirty_spans) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let dirty_json: Value = serde_json::from_str(&dirty_out).unwrap();
    assert_eq!(dirty_json["clean"], false, "{dirty_json}");
    let files = dirty_json["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{dirty_json}");
    assert_eq!(files[0]["path"], "src/mod_123.rs");
    assert_eq!(files[0]["status"], "M");
    assert_eq!(
        worker_spawn_count(&dirty_spans),
        1,
        "single dirty Rust file should spawn at most 1 rust worker: {dirty_spans:?}"
    );
}
