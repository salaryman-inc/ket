//! Integration tests for Issue #426: standardized non-interactive CLI behavior,
//! structured outputs (`--quiet`, `--json`, `--jsonl`), stdout/stderr separation,
//! pipe decoration suppression, plan-bound destructive authorization, stale-plan
//! rejection, all 10 exit categories, redaction, TTY/PTY vs closed stdin, and
//! existing client compatibility.

use ket_crypto::{ActorKeyPair, CapabilityPolicy, LogEntry, PatchLogStore};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

struct Harness {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let ket_home = tmp.path().join("ket-home");
        let lenses_root = tmp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&ket_home).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        fs::write(
            root.join("pricing.py"),
            "def compute_tax(x):\n    return x * 2\n",
        )
        .unwrap();
        fs::write(root.join("notes.py"), "def note():\n    return 1\n").unwrap();
        let h = Self {
            _tmp: tmp,
            root,
            ket_home,
            lenses_root,
        };
        h.ok(&h.root, &["init", "--actor", "alice"]);
        h
    }

    fn cmd(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_SERVER_ADMIN_TOKEN")
            .env_remove("KET_OIDC_TOKEN")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_WEBHOOK_SECRET")
            .args(args);
        cmd
    }

    fn run_null_stdin(&self, cwd: &Path, args: &[&str]) -> Output {
        self.cmd(cwd, args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn run_piped_stdin(&self, cwd: &Path, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .cmd(cwd, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run_null_stdin(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} failed (code={:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new(&self.root, None, McpProfile::Full)
            .unwrap()
            .with_key_home(self.ket_home.clone())
    }
}

fn parse_stderr_error_json(out: &Output) -> Value {
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on JSON error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
        panic!(
            "expected valid JSON error on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn create_superposition(h: &Harness) {
    let mut ws = h.server();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let carol = ActorKeyPair::generate("carol").unwrap();
    for kp in [&bob, &carol] {
        ws.register_public_key_agent(
            &kp.actor_id,
            &kp.public_key_b64,
            CapabilityPolicy::default(),
        );
    }
    let base_frontier = ws.repo.frontier_id();
    let land = |ws: &mut KetWorkspaceServer, kp: &ActorKeyPair, val: i32| {
        let mut args = json!({
            "actorId": kp.actor_id,
            "module": "pricing",
            "symbol": "compute_tax",
            "language": "py",
            "baseFrontier": base_frontier,
            "code": format!("def compute_tax(x):\n    return x * {val}\n"),
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_land", &args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["prepareOnly"] = json!(false);
        args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, kp).unwrap());
        ws.call_tool("ket_land", &args).unwrap()
    };
    let r1 = land(&mut ws, &bob, 3);
    assert_eq!(r1["ok"], true, "{r1}");
    let r2 = land(&mut ws, &carol, 5);
    assert_eq!(r2["status"], "superposition", "{r2}");
    ws.persist_all().unwrap();
}

#[test]
fn all_ten_exit_categories_and_stable_error_codes() {
    let h = Harness::new();

    let ok_out = h.run_null_stdin(&h.root, &["status", "--json"]);
    assert_eq!(ok_out.status.code(), Some(0));
    assert!(ok_out.stderr.is_empty());
    let status_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(status_json["clean"], true);

    let invalid = h.run_null_stdin(&h.root, &["status", "--definitely-not-a-flag", "--json"]);
    assert_eq!(invalid.status.code(), Some(2));
    let invalid_err = parse_stderr_error_json(&invalid);
    assert_eq!(invalid_err["ok"], false);
    assert_eq!(invalid_err["error"]["code"], "E_INVALID_INVOCATION");
    assert_eq!(invalid_err["error"]["category"], "invalid_invocation");
    assert_eq!(invalid_err["error"]["exitCode"], 2);
    assert!(!invalid_err["error"]["nextSteps"]
        .as_array()
        .unwrap()
        .is_empty());

    let bad_jsonl = h.run_null_stdin(&h.root, &["status", "--jsonl"]);
    assert_eq!(bad_jsonl.status.code(), Some(2));
    assert!(bad_jsonl.stdout.is_empty());
    let bad_jsonl_err: Value = serde_json::from_slice(&bad_jsonl.stderr).unwrap();
    assert_eq!(bad_jsonl_err["type"], "error");
    assert_eq!(bad_jsonl_err["error"]["code"], "E_INVALID_INVOCATION");

    let empty_dir = tempfile::tempdir().unwrap();
    let missing = h.run_null_stdin(empty_dir.path(), &["status", "--json"]);
    assert_eq!(missing.status.code(), Some(8));
    let missing_err = parse_stderr_error_json(&missing);
    assert_eq!(missing_err["error"]["code"], "E_MISSING_DEPENDENCY");
    assert_eq!(missing_err["error"]["category"], "missing_dependency");
    assert_eq!(missing_err["error"]["exitCode"], 8);

    fs::write(h.root.join("pricing.py"), "def compute_tax(x):\n    return (\n").unwrap();
    let verify_fail = h.run_null_stdin(&h.root, &["check", "--json"]);
    assert_eq!(verify_fail.status.code(), Some(3), "{verify_fail:?}");
    assert!(verify_fail.stderr.is_empty());
    let verify_json: Value = serde_json::from_slice(&verify_fail.stdout).unwrap();
    assert_eq!(verify_json["ok"], false);
    assert_eq!(verify_json["errorCode"], "E_VERIFICATION_FAILED");
    assert_eq!(verify_json["exitCategory"], "verification_failed");
    assert_eq!(verify_json["exitCode"], 3);

    fs::write(
        h.root.join("pricing.py"),
        "def compute_tax(x):\n    return x * 2\n",
    )
    .unwrap();
    fs::write(h.root.join("big.bin"), vec![0x42u8; 1024 * 1024 + 64]).unwrap();
    h.ok(&h.root, &["land", "-m", "Add binary asset"]);
    let git_export_dir = tempfile::tempdir().unwrap();
    let resource_fail = h.run_null_stdin(
        &h.root,
        &[
            "git-export",
            ".",
            git_export_dir.path().to_str().unwrap(),
            "--max-blob-bytes",
            "16",
            "--oversized-blob-mode",
            "fail-closed",
            "--json",
        ],
    );
    assert_eq!(resource_fail.status.code(), Some(10), "{resource_fail:?}");
    let resource_err = parse_stderr_error_json(&resource_fail);
    assert_eq!(resource_err["error"]["code"], "E_RESOURCE_LIMIT");
    assert_eq!(resource_err["error"]["category"], "resource_limit");
    assert_eq!(resource_err["error"]["exitCode"], 10);
    fs::remove_file(h.root.join("big.bin")).unwrap();
    h.ok(&h.root, &["land", "-m", "Remove binary asset"]);

    let conflict_init = h.run_null_stdin(&h.root, &["init", "--json"]);
    assert_eq!(conflict_init.status.code(), Some(4));
    let conflict_err = parse_stderr_error_json(&conflict_init);
    assert_eq!(conflict_err["error"]["code"], "E_CONFLICT");
    assert_eq!(conflict_err["error"]["category"], "conflict");
    assert_eq!(conflict_err["error"]["exitCode"], 4);

    let service_fail = h.run_null_stdin(
        &h.root,
        &[
            "sync",
            "--remote",
            "http://127.0.0.1:1/v1/repos/acme/app",
            "--json",
        ],
    );
    assert_eq!(service_fail.status.code(), Some(7), "{service_fail:?}");
    let service_err = parse_stderr_error_json(&service_fail);
    assert_eq!(service_err["error"]["code"], "E_SERVICE_UNAVAILABLE");
    assert_eq!(service_err["error"]["category"], "service_unavailable");
    assert_eq!(service_err["error"]["exitCode"], 7);

    fs::write(
        h.root.join("notes.py"),
        "def note():\n    return 2\n",
    )
    .unwrap();
    h.ok(&h.root, &["land", "-m", "Update note"]);
    let perm_self = h.run_null_stdin(&h.root, &["excise", "alice", "--json"]);
    assert_eq!(perm_self.status.code(), Some(6), "{perm_self:?}");
    let perm_err = parse_stderr_error_json(&perm_self);
    assert_eq!(perm_err["error"]["code"], "E_PERMISSION_DENIED");
    assert_eq!(perm_err["error"]["category"], "permission_denied");
    assert_eq!(perm_err["error"]["exitCode"], 6);

    h.ok(&h.root, &["daemon", "stop"]);
    let shared = Arc::new(Mutex::new(h.server()));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let daemon_json_path = h.root.join(".ket/daemon.json");
    let orig_daemon = fs::read(&daemon_json_path).unwrap();
    let mut bad_desc: Value = serde_json::from_slice(&orig_daemon).unwrap();
    bad_desc["token"] = json!("invalid-token");
    fs::write(&daemon_json_path, bad_desc.to_string()).unwrap();
    let auth_fail = h.run_null_stdin(&h.root, &["sync", "--local", "--json"]);
    assert_eq!(auth_fail.status.code(), Some(6), "{auth_fail:?}");
    let auth_err = parse_stderr_error_json(&auth_fail);
    assert_eq!(auth_err["error"]["code"], "E_PERMISSION_DENIED");
    fs::write(&daemon_json_path, orig_daemon).unwrap();
    daemon.stop();

    let stale_preview: Value =
        serde_json::from_str(&h.ok(&h.root, &["actor", "revoke", "alice", "--dry-run", "--json"]))
            .unwrap();
    let old_plan = stale_preview["planId"].as_str().unwrap().to_owned();
    fs::write(h.root.join("notes.py"), "def note():\n    return 3\n").unwrap();
    h.ok(&h.root, &["land", "-m", "Advance frontier"]);
    let stale_out = h.run_null_stdin(
        &h.root,
        &["actor", "revoke", "alice", "--plan", &old_plan, "--json"],
    );
    assert_eq!(stale_out.status.code(), Some(5), "{stale_out:?}");
    let stale_err = parse_stderr_error_json(&stale_out);
    assert_eq!(stale_err["error"]["code"], "E_STALE_PLAN");
    assert_eq!(stale_err["error"]["category"], "stale_state");
    assert_eq!(stale_err["error"]["exitCode"], 5);

    let log_path = h.root.join(".ket/log.jsonl");
    let raw_log = fs::read_to_string(&log_path).unwrap();
    let first_line = raw_log.lines().next().unwrap();
    let mut entry: LogEntry = serde_json::from_str(first_line).unwrap();
    entry.patch.signature = Some("forged-signature".into());
    entry.entry_hash = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch).unwrap();
    fs::write(&log_path, serde_json::to_vec(&entry).unwrap()).unwrap();
    let integrity_fail = h.run_null_stdin(&h.root, &["fsck", "--json"]);
    assert_eq!(integrity_fail.status.code(), Some(9), "{integrity_fail:?}");
    let integrity_err = parse_stderr_error_json(&integrity_fail);
    assert_eq!(integrity_err["error"]["code"], "E_INTEGRITY_ERROR");
    assert_eq!(integrity_err["error"]["category"], "integrity_error");
    assert_eq!(integrity_err["error"]["exitCode"], 9);
}

#[test]
fn output_modes_quiet_json_jsonl_and_pipe_decoration_suppression() {
    let h = Harness::new();
    fs::write(h.root.join("notes.py"), "def note():\n    return 42\n").unwrap();

    let status_human = h.ok(&h.root, &["status"]);
    assert!(status_human.contains("Next:"), "{status_human}");
    assert!(!status_human.contains('\x1b'));

    let status_quiet = h.ok(&h.root, &["status", "--quiet"]);
    assert!(status_quiet.contains("M notes.py"), "{status_quiet}");
    assert!(!status_quiet.contains("Next:"), "{status_quiet}");
    assert!(!status_quiet.contains("Frontier"), "{status_quiet}");

    let land_quiet = h.ok(&h.root, &["land", "-q", "-m", "Quiet land"]);
    assert!(land_quiet.is_empty(), "expected empty stdout on quiet land: {land_quiet}");

    let clean_status_quiet = h.ok(&h.root, &["status", "-q"]);
    assert!(
        clean_status_quiet.is_empty(),
        "expected empty stdout on clean quiet status: {clean_status_quiet}"
    );

    let log_jsonl = h.ok(&h.root, &["log", "--jsonl"]);
    let log_lines: Vec<Value> = log_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(log_lines.len() >= 2, "{log_jsonl}");
    assert_eq!(log_lines[0]["type"], "entry");
    assert_eq!(log_lines.last().unwrap()["type"], "summary");
    assert_eq!(log_lines.last().unwrap()["auditVerified"], true);

    let watch_jsonl = h.ok(&h.root, &["watch", "--once", "--jsonl"]);
    let watch_lines: Vec<Value> = watch_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(watch_lines.len(), 1);
    assert_eq!(watch_lines[0]["type"], "snapshot");
    assert_eq!(watch_lines[0]["frontier"], "F1");

    let watch_cont_json = h.run_null_stdin(&h.root, &["watch", "--json"]);
    assert_eq!(watch_cont_json.status.code(), Some(2));
    let watch_err = parse_stderr_error_json(&watch_cont_json);
    assert_eq!(watch_err["error"]["code"], "E_INVALID_INVOCATION");

    let doctor_jsonl = h.ok(&h.root, &["doctor", "--jsonl"]);
    let doctor_lines: Vec<Value> = doctor_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(doctor_lines.len() >= 2);
    assert_eq!(doctor_lines[0]["type"], "check");
    assert_eq!(doctor_lines.last().unwrap()["type"], "summary");

    let doctor_json: Value = serde_json::from_str(&h.ok(&h.root, &["doctor", "--json"])).unwrap();
    assert!(doctor_json["checks"].is_array());

    let lens_list_jsonl = h.ok(&h.root, &["lens", "list", "--jsonl"]);
    let lens_lines: Vec<Value> = lens_list_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lens_lines.last().unwrap()["type"], "summary");

    let help_out = h.run_null_stdin(&h.root, &["--help"]);
    assert_eq!(help_out.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&help_out.stdout).contains('\x1b'),
        "help output in pipe must suppress ANSI escapes"
    );

    create_superposition(&h);
    let diff_pipe = h.ok(&h.root, &["diff", "compute_tax"]);
    assert!(
        diff_pipe.contains("## Superposition:")
            && diff_pipe.contains("### Variant 1")
            && !diff_pipe.contains("[1]"),
        "piped diff should suppress side-by-side table decorations: {diff_pipe}"
    );
}

#[test]
fn destructive_plan_preview_authorization_and_stale_plan_rejection() {
    let h = Harness::new();

    let mut ws = h.server();
    let bot = ActorKeyPair::generate("bot").unwrap();
    ws.register_public_key_agent("bot", &bot.public_key_b64, CapabilityPolicy::default());
    let mut args = json!({
        "actorId": "bot",
        "module": "notes",
        "symbol": "note",
        "language": "py",
        "code": "def note():\n    return 99\n",
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &args).unwrap();
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &bot).unwrap());
    let landed = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    ws.persist_all().unwrap();

    let bare_excise = h.run_null_stdin(&h.root, &["excise", "bot", "--json"]);
    assert_eq!(bare_excise.status.code(), Some(2), "{bare_excise:?}");
    let bare_err = parse_stderr_error_json(&bare_excise);
    assert_eq!(bare_err["error"]["code"], "E_CONFIRMATION_REQUIRED");
    let initial_plan = bare_err["error"]["details"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(initial_plan.starts_with("plan:"));
    assert!(h.server().excised_patch_ids.is_empty());

    let interactive_pipe = h.run_piped_stdin(
        &h.root,
        &["excise", "bot", "--interactive", "--json"],
        format!("{initial_plan}\n").as_bytes(),
    );
    assert_eq!(interactive_pipe.status.code(), Some(2), "{interactive_pipe:?}");
    let interactive_err = parse_stderr_error_json(&interactive_pipe);
    assert_eq!(interactive_err["error"]["code"], "E_INTERACTIVE_REQUIRED");
    assert!(h.server().excised_patch_ids.is_empty());

    fs::write(
        h.root.join("pricing.py"),
        "def compute_tax(x):\n    return x * 10\n",
    )
    .unwrap();
    h.ok(&h.root, &["land", "-m", "Move frontier before stale excise"]);

    let stale_excise = h.run_null_stdin(
        &h.root,
        &["excise", "bot", "--plan", &initial_plan, "--json"],
    );
    assert_eq!(stale_excise.status.code(), Some(5), "{stale_excise:?}");
    let stale_err = parse_stderr_error_json(&stale_excise);
    assert_eq!(stale_err["error"]["code"], "E_STALE_PLAN");
    assert!(h.server().excised_patch_ids.is_empty());

    let fresh_preview: Value =
        serde_json::from_str(&h.ok(&h.root, &["excise", "bot", "--dry-run", "--json"])).unwrap();
    let fresh_plan = fresh_preview["planId"].as_str().unwrap();
    assert_ne!(fresh_plan, initial_plan);
    let excised: Value = serde_json::from_str(&h.ok(
        &h.root,
        &["excise", "bot", "--plan", fresh_plan, "--json"],
    ))
    .unwrap();
    assert_eq!(excised["ok"], true);
    assert_eq!(excised["planId"], fresh_plan);
    assert!(
        h.server().excised_patch_ids.contains("p_1_bot"),
        "expected bot patch to be excised"
    );
    h.ok(&h.root, &["sync"]);

    let set_out = h.run_piped_stdin(
        &h.root,
        &["secret", "set", "secrets/prod", "API_KEY"],
        b"super-secret-value\n",
    );
    assert!(set_out.status.success(), "{set_out:?}");

    let bare_shred = h.run_null_stdin(
        &h.root,
        &["gc", "--shred-scope", "secrets/prod", "--json"],
    );
    assert_eq!(bare_shred.status.code(), Some(2), "{bare_shred:?}");
    let shred_err = parse_stderr_error_json(&bare_shred);
    assert_eq!(shred_err["error"]["code"], "E_CONFIRMATION_REQUIRED");

    let shred_preview: Value = serde_json::from_str(&h.ok(
        &h.root,
        &["gc", "--shred-scope", "secrets/prod", "--dry-run", "--json"],
    ))
    .unwrap();
    let shred_plan = shred_preview["planId"].as_str().unwrap().to_owned();

    fs::write(
        h.root.join("pricing.py"),
        "def compute_tax(x):\n    return x * 11\n",
    )
    .unwrap();
    h.ok(&h.root, &["land", "-m", "Invalidate gc plan"]);
    let stale_shred = h.run_null_stdin(
        &h.root,
        &[
            "gc",
            "--shred-scope",
            "secrets/prod",
            "--plan",
            &shred_plan,
            "--json",
        ],
    );
    assert_eq!(stale_shred.status.code(), Some(5), "{stale_shred:?}");
    assert_eq!(
        parse_stderr_error_json(&stale_shred)["error"]["code"],
        "E_STALE_PLAN"
    );

    let fresh_shred_preview: Value = serde_json::from_str(&h.ok(
        &h.root,
        &["gc", "--shred-scope", "secrets/prod", "--dry-run", "--json"],
    ))
    .unwrap();
    let fresh_shred_plan = fresh_shred_preview["planId"].as_str().unwrap();
    let shredded: Value = serde_json::from_str(&h.ok(
        &h.root,
        &[
            "gc",
            "--shred-scope",
            "secrets/prod",
            "--plan",
            fresh_shred_plan,
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(shredded["shreddedScopes"][0]["scopeId"], "secrets/prod");

    let lens_dir = h.lenses_root.join("agent-a");
    h.ok(
        &h.root,
        &["lens", "spawn", "agent-a", lens_dir.to_str().unwrap()],
    );
    fs::write(
        lens_dir.join("notes.py"),
        "def note():\n    return 500\n",
    )
    .unwrap();
    let close_refused =
        h.run_null_stdin(&h.root, &["lens", "close", lens_dir.to_str().unwrap(), "--json"]);
    assert_eq!(close_refused.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error_json(&close_refused)["error"]["code"],
        "E_CONFLICT"
    );
    let close_preview: Value = serde_json::from_str(&h.ok(
        &h.root,
        &[
            "lens",
            "close",
            lens_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let close_plan = close_preview["planId"].as_str().unwrap().to_owned();
    fs::write(
        lens_dir.join("notes.py"),
        "def note():\n    return 501\n",
    )
    .unwrap();
    let stale_close = h.run_null_stdin(
        &h.root,
        &[
            "lens",
            "close",
            lens_dir.to_str().unwrap(),
            "--plan",
            &close_plan,
            "--json",
        ],
    );
    assert_eq!(stale_close.status.code(), Some(5));
    assert_eq!(
        parse_stderr_error_json(&stale_close)["error"]["code"],
        "E_STALE_PLAN"
    );
    assert!(lens_dir.exists());

    let fresh_close_preview: Value = serde_json::from_str(&h.ok(
        &h.root,
        &[
            "lens",
            "close",
            lens_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let fresh_close_plan = fresh_close_preview["planId"].as_str().unwrap();
    h.ok(
        &h.root,
        &[
            "lens",
            "close",
            lens_dir.to_str().unwrap(),
            "--plan",
            fresh_close_plan,
            "--json",
        ],
    );
    assert!(!lens_dir.exists());
}

#[test]
fn closed_stdin_never_hangs_and_redacts_secrets_across_formats() {
    let h = Harness::new();
    create_superposition(&h);

    let resolve_null = h.run_null_stdin(&h.root, &["resolve", "compute_tax", "--json"]);
    assert_eq!(resolve_null.status.code(), Some(2));
    let resolve_err = parse_stderr_error_json(&resolve_null);
    assert_eq!(resolve_err["error"]["code"], "E_INTERACTIVE_REQUIRED");

    let secret_null = h.run_null_stdin(&h.root, &["secret", "set", "secrets/prod", "EMPTY_KEY", "--json"]);
    assert_eq!(secret_null.status.code(), Some(2));
    let secret_err = parse_stderr_error_json(&secret_null);
    assert_eq!(secret_err["error"]["code"], "E_INVALID_INVOCATION");

    let custom_env_secret = "ket-custom-secret-token-xyz-987654";
    let ghp_token = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
    let bad_arg = format!("Bearer {custom_env_secret} {ghp_token}");

    for extra_flag in [&[][..], &["--json"][..], &["--jsonl"][..]] {
        let mut args = if extra_flag == ["--jsonl"] {
            vec!["watch", "--interval-ms", bad_arg.as_str(), "--once"]
        } else {
            vec!["show", bad_arg.as_str()]
        };
        args.extend_from_slice(extra_flag);
        let out = h
            .cmd(&h.root, &args)
            .env("KET_REMOTE_TOKEN", custom_env_secret)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(!out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(custom_env_secret),
            "env secret leaked in {extra_flag:?}: {combined}"
        );
        assert!(
            !combined.contains(&ghp_token),
            "ghp token leaked in {extra_flag:?}: {combined}"
        );
        assert!(
            combined.contains("<REDACTED:secret>"),
            "redaction marker missing in {extra_flag:?}: {combined}"
        );
    }
}

#[cfg(unix)]
#[test]
fn real_pty_enforces_explicit_interactive_opt_in_and_respects_no_color() {
    let h = Harness::new();
    create_superposition(&h);

    let run_pty = |args: &[&str], input: &str, extra_env: &[(&str, &str)]| -> (i32, String) {
        let script = r#"
import os, pty, select, subprocess, sys, time

ket = sys.argv[1]
cwd = sys.argv[2]
payload = sys.argv[3].encode("utf-8")
cmd = [ket] + sys.argv[4:]

master, slave = pty.openpty()
proc = subprocess.Popen(cmd, cwd=cwd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)

chunks = []
sent = False
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            data = os.read(master, 4096)
            if not data:
                break
            chunks.append(data)
        except OSError:
            break
    if payload and not sent and (chunks or proc.poll() is None):
        time.sleep(0.2)
        try:
            os.write(master, payload)
        except OSError:
            pass
        sent = True
    if proc.poll() is not None:
        while True:
            r2, _, _ = select.select([master], [], [], 0.05)
            if not r2:
                break
            try:
                data = os.read(master, 4096)
                if not data:
                    break
                chunks.append(data)
            except OSError:
                break
        break

if proc.poll() is None:
    proc.kill()
    proc.wait()
os.close(master)
sys.stdout.buffer.write(b"".join(chunks))
sys.exit(proc.returncode if proc.returncode is not None else 124)
"#;
        let mut cmd = Command::new("python3");
        cmd.arg("-c")
            .arg(script)
            .arg(env!("CARGO_BIN_EXE_ket"))
            .arg(&h.root)
            .arg(input)
            .args(args)
            .env("KET_HOME", &h.ket_home)
            .env("TERM", "xterm-256color")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };

    let (code_no_flag, out_no_flag) = run_pty(&["resolve", "compute_tax"], "", &[]);
    assert_eq!(code_no_flag, 2, "TTY resolve without --interactive must fail fast: {out_no_flag}");
    assert!(
        out_no_flag.contains("E_INTERACTIVE_REQUIRED"),
        "{out_no_flag}"
    );

    let (code_secret_no_flag, out_secret_no_flag) =
        run_pty(&["secret", "set", "secrets/prod", "TTY_KEY"], "", &[]);
    assert_eq!(
        code_secret_no_flag, 2,
        "TTY secret set without --interactive must fail fast: {out_secret_no_flag}"
    );
    assert!(
        out_secret_no_flag.contains("E_INTERACTIVE_REQUIRED"),
        "{out_secret_no_flag}"
    );

    let (code_diff_tty, out_diff_tty) = run_pty(&["diff", "compute_tax"], "", &[]);
    assert_eq!(code_diff_tty, 0, "{out_diff_tty}");
    assert!(
        out_diff_tty.contains("[1]") && out_diff_tty.contains(" | "),
        "TTY diff should default to side-by-side: {out_diff_tty}"
    );

    let (code_diff_nocolor, out_diff_nocolor) =
        run_pty(&["diff", "compute_tax"], "", &[("NO_COLOR", "1")]);
    assert_eq!(code_diff_nocolor, 0, "{out_diff_nocolor}");
    assert!(
        out_diff_nocolor.contains("## Superposition:")
            && out_diff_nocolor.contains("### Variant 1")
            && !out_diff_nocolor.contains("[1]"),
        "NO_COLOR=1 should suppress side-by-side table decorations even on TTY: {out_diff_nocolor}"
    );

    let (code_interactive, out_interactive) =
        run_pty(&["resolve", "compute_tax", "--interactive"], "2\n", &[]);
    assert_eq!(
        code_interactive, 0,
        "TTY resolve --interactive should accept variant choice: {out_interactive}"
    );
    assert!(h
        .server()
        .repo
        .graph
        .find_by_name("compute_tax")[0]
        .body
        .contains("x * 5"));

    let (code_excise_cancel, out_excise_cancel) =
        run_pty(&["excise", "bob", "--interactive"], "wrong-plan\n", &[]);
    assert_eq!(
        code_excise_cancel, 2,
        "TTY excise --interactive with mismatched plan must cancel: {out_excise_cancel}"
    );
    assert!(
        out_excise_cancel.contains("E_CONFIRMATION_REQUIRED"),
        "{out_excise_cancel}"
    );
    assert!(h.server().excised_patch_ids.is_empty());

    let preview: Value =
        serde_json::from_str(&h.ok(&h.root, &["excise", "bob", "--dry-run", "--json"])).unwrap();
    let plan_id = preview["planId"].as_str().unwrap();
    let (code_excise_ok, out_excise_ok) =
        run_pty(&["excise", "bob", "--interactive"], &format!("{plan_id}\n"), &[]);
    assert_eq!(
        code_excise_ok, 0,
        "TTY excise --interactive with exact planId must succeed: {out_excise_ok}"
    );
    assert!(h.server().excised_patch_ids.contains("p_1_bob"));
}

#[test]
fn daemon_unavailable_on_ports_45401_and_40312_returns_service_unavailable() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::thread;

    for port in [45401u16, 40312u16] {
        let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
            continue;
        };
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
            }
        });
        let h = Harness::new();
        let ket_dir = h.root.join(".ket");
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(ket_dir.join("daemon.lock"))
            .unwrap();
        lock.lock().unwrap();
        let addr = format!("http://127.0.0.1:{port}");
        fs::write(
            ket_dir.join("daemon.json"),
            json!({
                "schemaVersion": 1,
                "addr": addr,
                "token": "test-token",
                "pid": std::process::id(),
            })
            .to_string(),
        )
        .unwrap();

        let out = h.run_null_stdin(&h.root, &["sync", "--local", "--json"]);
        assert_eq!(out.status.code(), Some(7), "{out:?}");
        let err = parse_stderr_error_json(&out);
        assert_eq!(err["error"]["code"], "E_SERVICE_UNAVAILABLE");
        assert_eq!(err["error"]["category"], "service_unavailable");
        assert_eq!(err["error"]["exitCode"], 7);
        assert!(
            err["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!("http://127.0.0.1:{port}")),
            "expected daemon address in error message: {err}"
        );
        drop(lock);
        handle.join().unwrap();
    }
}
