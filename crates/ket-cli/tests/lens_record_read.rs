use ket_daemon::{
    load_lens_reads, KetHttpDaemon, KetWorkspaceServer, McpProfile, WorkspaceDirFingerprint,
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
            root.join("notes.py"),
            "def order_note():\n    return \"tax is 10%\"\n",
        )
        .unwrap();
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
fn record_read_tracks_stale_read_dep_conflict_on_check_and_land_consistent_with_mcp_workflow() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");

    h.ket(&h.root, &["daemon", "stop"]);
    let lock_path = h.root.join(".ket/lock");
    if lock_path.exists() {
        fs::remove_file(&lock_path).unwrap();
    }
    let fp_before = WorkspaceDirFingerprint::capture(&h.root);

    let out = h.invoke(
        &lens_b,
        &[
            "lens",
            "record-read",
            "pricing.py",
            "--symbol",
            "compute_tax",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "record-read without --json must emit zero output for hook silence: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !lock_path.exists(),
        "record-read must not acquire .ket/lock"
    );
    assert_eq!(
        WorkspaceDirFingerprint::capture(&h.root),
        fp_before,
        "record-read must not mutate backing .ket/ workspace"
    );

    let reads = load_lens_reads(&lens_b).unwrap().unwrap();
    assert_eq!(reads.entries.len(), 1);
    assert_eq!(reads.entries[0].symbol.as_deref(), Some("compute_tax"));
    assert_eq!(reads.entries[0].file, "pricing.py");
    assert_eq!(reads.entries[0].base_frontier, "F0");
    let tax_node_id = reads.entries[0].node_id.clone();

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal, rate):\n    return subtotal * rate\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(
        &lens_a,
        &["land", "-m", "Add rate parameter to compute_tax"],
    );

    fs::write(
        lens_b.join("notes.py"),
        "def order_note():\n    return \"tax updated in notes\"\n",
    )
    .unwrap();

    let check_out = h.invoke(&lens_b, &["check", "--json"]);
    assert!(
        !check_out.status.success(),
        "ket check must fail on stale read_dep"
    );
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["ok"], false, "{check_json}");
    let check_conflicts = check_json["prospectiveCausalConflicts"].as_array().unwrap();
    assert_eq!(check_conflicts.len(), 1, "{check_json}");
    assert_eq!(check_conflicts[0]["nodeId"], tax_node_id);
    assert_eq!(check_conflicts[0]["source"], "read_dep");
    assert_eq!(check_conflicts[0]["changeKind"], "contract_changed");
    assert!(
        load_lens_reads(&lens_b).unwrap().is_some(),
        "ket check must not clear .ket-lens/reads.json"
    );

    let land_human = h.invoke(&lens_b, &["land", "-m", "Update note from stale read"]);
    assert!(!land_human.status.success());
    let land_err = String::from_utf8_lossy(&land_human.stderr);
    assert!(land_err.contains("Causal conflict"), "{land_err}");
    assert!(land_err.contains("compute_tax"), "{land_err}");
    assert!(land_err.contains("read_dep"), "{land_err}");
    assert!(land_err.contains("ket diff"), "{land_err}");
    assert!(land_err.contains("ket sync"), "{land_err}");
    assert!(
        load_lens_reads(&lens_b).unwrap().is_some(),
        "failed/conflicting ket land must preserve .ket-lens/reads.json"
    );

    let land_json_out = h.invoke(&lens_b, &["land", "-m", "Update note", "--json"]);
    assert!(!land_json_out.status.success());
    let land_json: Value = serde_json::from_slice(&land_json_out.stdout).unwrap();
    assert_eq!(land_json["ok"], false, "{land_json}");
    assert_eq!(land_json["status"], "causal_conflict");
    assert_eq!(land_json["causalConflicts"][0]["source"], "read_dep");

    h.ket(&lens_b, &["sync"]);
    let check_after_sync_before_reread = h.invoke(&lens_b, &["check", "--json"]);
    assert!(
        !check_after_sync_before_reread.status.success(),
        "sync alone without re-reading X must still flag stale F0 read_dep"
    );

    let claude_read_payload = json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Read",
        "cwd": lens_b,
        "tool_input": {
            "file_path": lens_b.join("pricing.py")
        }
    });
    let hook_out = h.invoke_with_stdin(
        &lens_b,
        &["lens", "record-read", "--stdin"],
        &claude_read_payload.to_string(),
    );
    assert!(hook_out.status.success(), "{hook_out:?}");
    assert!(hook_out.stdout.is_empty() && hook_out.stderr.is_empty());

    let refreshed_reads = load_lens_reads(&lens_b).unwrap().unwrap();
    assert!(
        refreshed_reads
            .entries
            .iter()
            .all(|e| e.base_frontier == "F1"),
        "re-reading after sync must refresh read_dep baseFrontier to F1: {refreshed_reads:?}"
    );

    let check_clean = h.invoke(&lens_b, &["check", "--json"]);
    assert!(
        check_clean.status.success(),
        "after re-reading updated file at F1, check must pass: {}",
        String::from_utf8_lossy(&check_clean.stdout)
    );

    h.ket(
        &lens_b,
        &["land", "-m", "Update note after re-reading pricing"],
    );
    assert!(
        load_lens_reads(&lens_b).unwrap().is_none(),
        "successful ket land must reset .ket-lens/reads.json"
    );

    let ws = h.server();
    let entries = ws.log.entries.try_as_slice().unwrap();
    let last_patch = &entries.last().unwrap().patch;
    assert!(
        last_patch.read_deps.contains(&tax_node_id),
        "signed landed patch must carry recorded read_deps: {:?}",
        last_patch.read_deps
    );
    assert!(last_patch.signature.is_some());
}

#[test]
fn record_read_commutes_on_body_only_change_and_signs_read_deps_through_live_http_daemon() {
    let h = Harness::new();
    let lens_a = h.spawn_lens("agent-a", "agent-a");
    let lens_b = h.spawn_lens("agent-b", "agent-b");

    h.ket(&h.root, &["daemon", "stop"]);
    let ws_arc = Arc::new(Mutex::new(h.server()));
    let daemon = KetHttpDaemon::start(ws_arc, 0).unwrap();
    let start = Instant::now();
    while !h.root.join(".ket/daemon.json").is_file() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }

    let cursor_payload = json!({
        "file_path": lens_b.join("pricing.py")
    });
    let rec_out = h.invoke_with_stdin(
        &lens_b,
        &["lens", "record-read", "--stdin"],
        &cursor_payload.to_string(),
    );
    assert!(rec_out.status.success(), "{rec_out:?}");

    fs::write(
        lens_a.join("pricing.py"),
        "def compute_tax(subtotal):\n    return subtotal * 0.12\n\ndef compute_fee(subtotal):\n    return subtotal * 0.05\n",
    )
    .unwrap();
    h.ket(&lens_a, &["land", "-m", "Body-only tax rate tweak"]);

    fs::write(
        lens_b.join("notes.py"),
        "def order_note():\n    return \"updated note via daemon\"\n",
    )
    .unwrap();
    let land_json: Value =
        serde_json::from_str(&h.ket(&lens_b, &["land", "-m", "Land via daemon", "--json"]))
            .unwrap();
    assert_eq!(
        land_json["ok"], true,
        "body-only change on read_dep must commute and land cleanly through daemon: {land_json}"
    );
    assert!(
        load_lens_reads(&lens_b).unwrap().is_none(),
        "successful daemon land must clear .ket-lens/reads.json"
    );

    drop(daemon);

    let ws = h.server();
    let entries = ws.log.entries.try_as_slice().unwrap();
    let last_patch = &entries.last().unwrap().patch;
    assert_eq!(last_patch.author, "agent-b");
    assert!(
        last_patch.read_deps.len() >= 2,
        "daemon-signed lens patch must persist recorded read_deps: {:?}",
        last_patch.read_deps
    );
}

#[test]
fn init_hooks_and_spawn_wire_record_reads_alongside_check_edit_for_all_harnesses() {
    let h = Harness::new();
    let lens_dir = h.lenses_root.join("agent-read-hooks");

    let spawn_json: Value = serde_json::from_str(&h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-read-hooks",
            lens_dir.to_str().unwrap(),
            "--hooks",
            "claude,cursor,codex",
            "--record-reads",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(spawn_json["ok"], true);
    assert_eq!(spawn_json["hookFiles"].as_array().unwrap().len(), 3);

    let claude_val: Value =
        serde_json::from_slice(&fs::read(lens_dir.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    let claude_post = claude_val["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(claude_post.len(), 2, "{claude_val}");
    assert!(claude_post
        .iter()
        .any(|e| e["hooks"][0]["command"] == "ket lens check-edit --stdin"));
    assert!(claude_post
        .iter()
        .any(|e| e["matcher"] == "Read"
            && e["hooks"][0]["command"] == "ket lens record-read --stdin"));

    let codex_val: Value =
        serde_json::from_slice(&fs::read(lens_dir.join(".codex/hooks.json")).unwrap()).unwrap();
    let codex_post = codex_val["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(codex_post.len(), 2, "{codex_val}");
    assert!(codex_post
        .iter()
        .any(|e| e["hooks"][0]["command"] == "ket lens record-read --stdin"));

    let cursor_val: Value =
        serde_json::from_slice(&fs::read(lens_dir.join(".cursor/hooks.json")).unwrap()).unwrap();
    assert_eq!(
        cursor_val["hooks"]["afterFileEdit"][0]["command"],
        "ket lens check-edit --stdin"
    );
    assert_eq!(
        cursor_val["hooks"]["beforeReadFile"][0]["command"],
        "ket lens record-read --stdin"
    );

    let init_json: Value = serde_json::from_str(&h.ket(
        &lens_dir,
        &[
            "lens",
            "init-hooks",
            "--harness",
            "claude",
            "--record-reads",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["recordReads"], true);
    assert_eq!(
        init_json["recordReadCommand"],
        "ket lens record-read --stdin"
    );
    let claude_after: Value =
        serde_json::from_slice(&fs::read(lens_dir.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    assert_eq!(
        claude_after["hooks"]["PostToolUse"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "re-running init-hooks --record-reads must stay idempotent: {claude_after}"
    );

    let status_json: Value =
        serde_json::from_str(&h.ket(&lens_dir, &["status", "--json"])).unwrap();
    assert!(
        status_json["localChanges"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "hook configs and reads.json must never dirty ket status: {status_json}"
    );
}
