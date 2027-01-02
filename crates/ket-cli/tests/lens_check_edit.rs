use ket_daemon::server::DaemonClient;
use ket_daemon::KetHttpDaemon;
use ket_workspace::{
    load_lens_conflicts_sidecar,
    KetWorkspaceServer,
    LensCheckEditRequest,
    LocalLensManifest,
    McpProfile,
    WorkspaceDirFingerprint,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Harness {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let ket_home = tmp.path().join("ket-home");
        let lenses_root = tmp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        fs::write(
            root.join("pricing.py"),
            "def compute_tax(subtotal):\n    return subtotal * 0.1\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
        )
        .unwrap();
        fs::write(
            root.join("orders.py"),
            "from pricing import compute_tax\n\ndef order_total(x):\n    return x + compute_tax(x)\n",
        )
        .unwrap();
        fs::write(root.join("notes.md"), "initial note\n").unwrap();
        let h = Self {
            _tmp: tmp,
            root,
            ket_home,
            lenses_root,
        };
        h.ket(&h.root, &["init", "--actor", "operator"]);
        h
    }

    fn invoke(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap()
    }

    fn invoke_with_stdin(&self, cwd: &Path, args: &[&str], stdin_payload: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin_payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn ket(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.invoke(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} in {} failed:\nstdout: {}\nstderr: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn spawn_lens(&self, actor: &str, name: &str) -> PathBuf {
        let dir = self.lenses_root.join(name);
        self.ket(&self.root, &["lens", "spawn", actor, dir.to_str().unwrap()]);
        dir
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new(&self.root, None, McpProfile::Full)
            .unwrap()
            .with_key_home(&self.ket_home)
    }
}

#[test]
fn check_edit_clean_emits_zero_output_and_stays_strictly_readonly_without_daemon() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");

    h.ket(&h.root, &["daemon", "stop"]);
    let lock_path = h.root.join(".ket/lock");
    let _ = fs::remove_file(&lock_path);
    assert!(!lock_path.exists());
    let fp_before = WorkspaceDirFingerprint::capture(&h.root);

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.12\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();

    let out = h.invoke(&lens_a, &["lens", "check-edit", "pricing.py"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "clean check-edit must emit zero stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "clean check-edit must emit zero stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json_out: Value =
        serde_json::from_str(&h.ket(&lens_a, &["lens", "check-edit", "pricing.py", "--json"]))
            .unwrap();
    assert_eq!(json_out["ok"], true);
    assert_eq!(json_out["clean"], true);
    assert_eq!(json_out["viaDaemon"], false);
    assert!(json_out.get("concurrentModifications").is_none());
    assert!(json_out.get("contractDrifts").is_none());
    assert!(json_out.get("activeSuperpositions").is_none());

    assert!(
        !lock_path.exists(),
        "check-edit must never create or acquire .ket/lock"
    );
    let fp_after = WorkspaceDirFingerprint::capture(&h.root);
    assert_eq!(fp_before, fp_after, "check-edit must never mutate .ket/");
    assert!(
        !lens_a.join(".ket-lens/conflicts.json").exists(),
        "clean check-edit without prior conflicts should not create conflicts.json"
    );
}

#[test]
fn check_edit_warns_on_concurrent_edit_before_and_after_sync_and_updates_conflicts_sidecar() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.2\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(&lens_a, &["land", "-m", "Agent A tax adjustment"]);

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.1\n\ndef compute_fee(subtotal):\n    return subtotal * 0.08\n",
    )
    .unwrap();
    let disjoint = h.invoke(&lens_b, &["lens", "check-edit", "pricing.py"]);
    assert!(disjoint.status.success());
    assert!(
        disjoint.stdout.is_empty() && disjoint.stderr.is_empty(),
        "disjoint sibling edit must emit zero output: stdout={} stderr={}",
        String::from_utf8_lossy(&disjoint.stdout),
        String::from_utf8_lossy(&disjoint.stderr)
    );

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.3\n\ndef compute_fee(subtotal):\n    return subtotal * 0.08\n",
    )
    .unwrap();
    let warn_out = h.invoke(&lens_b, &["lens", "check-edit", "pricing.py"]);
    assert!(
        warn_out.status.success(),
        "default check-edit should exit 0 so PostToolUse hooks surface warnings without aborting"
    );
    let warn_text = String::from_utf8_lossy(&warn_out.stdout);
    assert!(
        warn_text.contains("pricing::compute_tax")
            && warn_text.contains("F0")
            && warn_text.contains("F1")
            && warn_text.contains("agent-a")
            && warn_text.contains("Agent A tax adjustment")
            && warn_text.contains("ket diff compute_tax")
            && warn_text.contains("ket sync"),
        "{warn_text}"
    );

    let fail_flag = h.invoke(
        &lens_b,
        &["lens", "check-edit", "pricing.py", "--fail-on-conflict"],
    );
    assert!(!fail_flag.status.success());

    let sidecar = load_lens_conflicts_sidecar(&lens_b)
        .unwrap()
        .expect("conflicts.json should be written on warning");
    assert_eq!(sidecar.live_frontier, "F1");
    let file_entry = sidecar
        .files
        .get("pricing.py")
        .expect("pricing.py should be listed in conflicts.json");
    assert_eq!(file_entry.concurrent_modifications.len(), 1);
    assert_eq!(file_entry.concurrent_modifications[0].name, "compute_tax");

    h.ket(&lens_b, &["sync"]);
    let manifest_after_sync = LocalLensManifest::load(&lens_b).unwrap();
    assert_eq!(manifest_after_sync.base_frontier, "F1");
    assert_eq!(
        manifest_after_sync
            .preserved_node_bases
            .get("py_fn_pricing_compute_tax")
            .map(|p| p.base_frontier.as_str()),
        Some("F0")
    );

    let after_sync_json: Value =
        serde_json::from_str(&h.ket(&lens_b, &["lens", "check-edit", "pricing.py", "--json"]))
            .unwrap();
    assert_eq!(after_sync_json["clean"], false, "{after_sync_json}");
    assert_eq!(
        after_sync_json["concurrentModifications"][0]["baseFrontier"],
        "F0"
    );
    assert_eq!(
        after_sync_json["concurrentModifications"][0]["liveFrontier"],
        "F1"
    );
    assert_eq!(
        after_sync_json["concurrentModifications"][0]["changeKind"],
        "body_modified"
    );
    assert_eq!(
        after_sync_json["concurrentModifications"][0]["competingPatch"]["author"],
        "agent-a"
    );

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.2\n\ndef compute_fee(subtotal):\n    return subtotal * 0.08\n",
    )
    .unwrap();
    let resolved_out = h.invoke(&lens_b, &["lens", "check-edit", "pricing.py"]);
    assert!(resolved_out.status.success());
    assert!(
        resolved_out.stdout.is_empty() && resolved_out.stderr.is_empty(),
        "resolved edit must emit zero output: {}",
        String::from_utf8_lossy(&resolved_out.stdout)
    );
    let cleared = load_lens_conflicts_sidecar(&lens_b)
        .unwrap()
        .expect("conflicts.json should remain valid JSON with cleared entries");
    assert!(
        cleared.files.is_empty(),
        "resolved file entry must be cleared from conflicts.json: {cleared:?}"
    );
}

#[test]
fn check_edit_warns_on_callee_contract_drift_and_active_superposition() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");
    let lens_c = h.spawn_lens("agent-c", "agent-c");

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal, region):\n    return subtotal * 0.1\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(
        &lens_a,
        &["land", "-m", "Add region parameter to compute_tax"],
    );

    fs::write(
        lens_b.join("orders.py"),
        "from pricing import compute_tax\n\ndef order_total(x):\n    return x + compute_tax(x) + 1\n",
    )
    .unwrap();
    let drift_text = h.ket(&lens_b, &["lens", "check-edit", "orders.py"]);
    assert!(
        drift_text.contains("Contract drift")
            && drift_text.contains("pricing::compute_tax")
            && drift_text.contains("orders::order_total")
            && drift_text.contains("def compute_tax(subtotal):")
            && drift_text.contains("def compute_tax(subtotal, region):")
            && drift_text.contains("agent-a")
            && drift_text.contains("ket diff compute_tax"),
        "{drift_text}"
    );
    let drift_json: Value =
        serde_json::from_str(&h.ket(&lens_b, &["lens", "check-edit", "orders.py", "--json"]))
            .unwrap();
    assert_eq!(drift_json["clean"], false);
    assert_eq!(drift_json["contractDrifts"].as_array().unwrap().len(), 1);
    assert_eq!(drift_json["contractDrifts"][0]["calleeName"], "compute_tax");

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.25\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    let sup_land = h.invoke(&lens_b, &["land", "-m", "Conflicting tax rate"]);
    assert!(!sup_land.status.success());

    fs::write(
        lens_c.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.33\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    let sup_warn = h.ket(&lens_c, &["lens", "check-edit", "pricing.py"]);
    assert!(
        sup_warn.contains("Active superposition")
            && sup_warn.contains("pricing::compute_tax")
            && sup_warn.contains("ket resolve compute_tax --from-lens"),
        "{sup_warn}"
    );
    let sup_json: Value =
        serde_json::from_str(&h.ket(&lens_c, &["lens", "check-edit", "pricing.py", "--json"]))
            .unwrap();
    assert_eq!(sup_json["clean"], false);
    assert_eq!(
        sup_json["activeSuperpositions"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        sup_json["activeSuperpositions"][0]["variants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn check_edit_via_live_daemon_supports_harness_stdin_payloads() {
    let _ = exercise_daemon_check_edit();
}

#[test]
fn daemon_check_edit_under_50ms() {
    let elapsed = exercise_daemon_check_edit();
    assert!(
        elapsed < Duration::from_millis(50),
        "daemon check-edit took {elapsed:?}, exceeding 50ms budget"
    );
}

fn exercise_daemon_check_edit() -> Duration {
    let h = Harness::new();
    let shared = Arc::new(Mutex::new(h.server()));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();

    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.15\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(&lens_a, &["land", "-m", "Daemon tax update"]);

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.18\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();

    let cli_json: Value =
        serde_json::from_str(&h.ket(&lens_b, &["lens", "check-edit", "pricing.py", "--json"]))
            .unwrap();
    assert_eq!(cli_json["viaDaemon"], true, "{cli_json}");
    assert_eq!(cli_json["clean"], false, "{cli_json}");
    assert_eq!(
        cli_json["concurrentModifications"][0]["competingPatch"]["author"],
        "agent-a"
    );

    let client = DaemonClient::discover(&h.root)
        .unwrap()
        .expect("expected live daemon");
    let manifest = LocalLensManifest::load(&lens_b).unwrap();
    let req = LensCheckEditRequest::from_lens_file(&lens_b, &manifest, "pricing.py").unwrap();
    let _warm = client.check_edit(&req).unwrap();
    let start = Instant::now();
    let fast_report = client.check_edit(&req).unwrap();
    let elapsed = start.elapsed();
    assert!(fast_report.via_daemon);
    assert_eq!(fast_report.concurrent_modifications.len(), 1);

    let pricing_abs = lens_b.join("pricing.py");
    let claude_payload = json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "cwd": lens_b,
        "tool_input": {
            "file_path": pricing_abs,
        }
    })
    .to_string();
    let claude_out =
        h.invoke_with_stdin(&lens_b, &["lens", "check-edit", "--stdin"], &claude_payload);
    assert!(claude_out.status.success());
    assert!(
        String::from_utf8_lossy(&claude_out.stdout).contains("pricing::compute_tax"),
        "{}",
        String::from_utf8_lossy(&claude_out.stdout)
    );

    let cursor_payload = json!({
        "file_path": pricing_abs,
    })
    .to_string();
    let cursor_out =
        h.invoke_with_stdin(&lens_b, &["lens", "check-edit", "--stdin"], &cursor_payload);
    assert!(cursor_out.status.success());
    assert!(
        String::from_utf8_lossy(&cursor_out.stdout).contains("pricing::compute_tax"),
        "{}",
        String::from_utf8_lossy(&cursor_out.stdout)
    );

    let codex_payload = json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "apply_patch",
        "cwd": lens_b,
        "tool_input": {
            "patch": "*** Begin Patch\n*** Update File: pricing.py\n@@\n-    return subtotal * 0.1\n+    return subtotal * 0.18\n*** End Patch\n"
        }
    })
    .to_string();
    let codex_out =
        h.invoke_with_stdin(&lens_b, &["lens", "check-edit", "--stdin"], &codex_payload);
    assert!(codex_out.status.success());
    assert!(
        String::from_utf8_lossy(&codex_out.stdout).contains("pricing::compute_tax"),
        "{}",
        String::from_utf8_lossy(&codex_out.stdout)
    );

    let ignored_payload = json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": lens_b.join(".claude/settings.local.json")
        }
    })
    .to_string();
    let ignored_out = h.invoke_with_stdin(
        &lens_b,
        &["lens", "check-edit", "--stdin"],
        &ignored_payload,
    );
    assert!(ignored_out.status.success());
    assert!(ignored_out.stdout.is_empty() && ignored_out.stderr.is_empty());

    drop(daemon);
    elapsed
}

#[test]
fn watch_sync_updates_and_clears_conflicts_sidecar() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.2\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(&lens_a, &["land", "-m", "Update tax for watch test"]);

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.3\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();

    h.ket(&lens_b, &["watch", "--sync", "--once"]);
    let sidecar = load_lens_conflicts_sidecar(&lens_b)
        .unwrap()
        .expect("watch --sync should write .ket-lens/conflicts.json on preserved overlap");
    assert!(
        sidecar.files.contains_key("pricing.py"),
        "expected pricing.py in conflicts sidecar: {sidecar:?}"
    );
    assert_eq!(
        sidecar.files["pricing.py"].concurrent_modifications.len(),
        1
    );

    fs::write(
        lens_b.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.2\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(&lens_b, &["watch", "--sync", "--once"]);
    let cleared = load_lens_conflicts_sidecar(&lens_b)
        .unwrap()
        .expect("conflicts.json should remain valid JSON after clearing");
    assert!(
        cleared.files.is_empty(),
        "watch --sync should clear resolved conflicts: {cleared:?}"
    );
}

#[test]
fn init_hooks_and_spawn_hooks_generate_valid_ignored_configs_and_merge_idempotently() {
    let h = Harness::new();
    let lens_dir = h.lenses_root.join("agent-hooks");

    let spawn_json: Value = serde_json::from_str(&h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-hooks",
            lens_dir.to_str().unwrap(),
            "--hooks",
            "claude,cursor",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(spawn_json["ok"], true);
    assert_eq!(spawn_json["hookFiles"].as_array().unwrap().len(), 2);

    let claude_path = lens_dir.join(".claude/settings.local.json");
    let cursor_path = lens_dir.join(".cursor/hooks.json");
    let codex_path = lens_dir.join(".codex/hooks.json");
    assert!(claude_path.is_file());
    assert!(cursor_path.is_file());

    let mut claude_val: Value = serde_json::from_slice(&fs::read(&claude_path).unwrap()).unwrap();
    assert_eq!(
        claude_val["hooks"]["PostToolUse"][0]["matcher"],
        "Edit|Write|MultiEdit"
    );
    assert_eq!(
        claude_val["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "ket lens check-edit --stdin"
    );

    claude_val["customSetting"] = json!(true);
    claude_val["hooks"]["PostToolUse"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "matcher": "Bash",
            "hooks": [{ "type": "command", "command": "echo custom" }]
        }));
    fs::write(
        &claude_path,
        serde_json::to_vec_pretty(&claude_val).unwrap(),
    )
    .unwrap();

    h.ket(&lens_dir, &["lens", "init-hooks", "--harness", "claude"]);
    let merged_claude: Value = serde_json::from_slice(&fs::read(&claude_path).unwrap()).unwrap();
    assert_eq!(merged_claude["customSetting"], true);
    let post_hooks = merged_claude["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        post_hooks.len(),
        2,
        "re-running init-hooks must preserve custom hooks and not duplicate ket hook: {merged_claude}"
    );

    let cursor_val: Value = serde_json::from_slice(&fs::read(&cursor_path).unwrap()).unwrap();
    assert_eq!(cursor_val["version"], 1);
    assert_eq!(
        cursor_val["hooks"]["afterFileEdit"][0]["command"],
        "ket lens check-edit --stdin"
    );

    let codex_init: Value = serde_json::from_str(&h.ket(
        &lens_dir,
        &["lens", "init-hooks", "--harness", "codex", "--json"],
    ))
    .unwrap();
    assert_eq!(codex_init["ok"], true);
    assert_eq!(codex_init["harness"], "codex");
    assert!(codex_path.is_file());
    let codex_val: Value = serde_json::from_slice(&fs::read(&codex_path).unwrap()).unwrap();
    assert_eq!(
        codex_val["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "ket lens check-edit --stdin"
    );

    fs::create_dir_all(lens_dir.join(".git")).unwrap();
    h.ket(&lens_dir, &["lens", "init-hooks", "--harness", "claude"]);
    let git_exclude = fs::read_to_string(lens_dir.join(".git/info/exclude")).unwrap();
    assert!(git_exclude.contains(".ket-lens/"), "{git_exclude}");
    assert!(
        git_exclude.contains(".claude/settings.local.json"),
        "{git_exclude}"
    );
    assert!(
        !lens_dir.join(".gitignore").exists(),
        "init-hooks must not dirty lens root by creating .gitignore"
    );

    let status_json: Value =
        serde_json::from_str(&h.ket(&lens_dir, &["status", "--json"])).unwrap();
    assert!(
        status_json["localChanges"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "generated local hook files must not show up in ket status: {status_json}"
    );

    let list_json: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    let row = &list_json["lenses"][0];
    assert_eq!(row["dirtyFiles"], 0, "{row}");
    assert_eq!(row["dirtySymbols"], 0, "{row}");

    h.ket(&h.root, &["lens", "close", lens_dir.to_str().unwrap()]);
    assert!(!lens_dir.exists());
}
