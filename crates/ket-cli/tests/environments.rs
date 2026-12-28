//! CLI end-to-end tests for Issue #211: `ket init --envs`, `ket env {create,update,set-default,delete,list,show}`,
//! `canManagePolicy` + ML-DSA-87 enforcement, unsafe deletion refusal, and `ket secret set`/`run --env` wiring.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

fn ket_cmd(root: &Path, key_home: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(ket_bin());
    cmd.current_dir(root)
        .env("KET_HOME", key_home)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn ket");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("wait ket")
}

fn ket_ok(root: &Path, key_home: &Path, args: &[&str]) -> String {
    let out = ket_cmd(root, key_home, args, None);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "ket {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}",
    );
    stdout
}

#[test]
fn cli_single_env_init_and_custom_dag_lifecycle_with_secret_run_wiring() {
    let tmp = tempdir().unwrap();
    let single_root = tmp.path().join("single");
    let single_home = tmp.path().join("single-home");
    fs::create_dir_all(&single_root).unwrap();
    fs::write(single_root.join("app.py"), "def version():\n    return 1\n").unwrap();

    ket_ok(
        &single_root,
        &single_home,
        &["init", "--actor", "alice", "--envs", "main"],
    );
    let single_list = ket_ok(&single_root, &single_home, &["env", "list"]);
    assert!(
        single_list.contains("defaults: landing=main  proposalBase=main"),
        "{single_list}"
    );
    assert!(single_list.contains("main@F0"), "{single_list}");
    assert!(!single_list.contains("prod@F0"), "{single_list}");

    let root = tmp.path().join("dag");
    let key_home = tmp.path().join("dag-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("svc.py"),
        "import os\n\ndef token():\n    return os.environ['API_TOKEN']\n",
    )
    .unwrap();

    ket_ok(
        &root,
        &key_home,
        &["init", "--actor", "alice", "--envs", "dev,qa"],
    );

    ket_ok(
        &root,
        &key_home,
        &[
            "env",
            "create",
            "eu-prod",
            "--promote-from",
            "qa",
            "--require-approval",
            "--min-verification-tier",
            "runner_attested",
            "--secret-scope",
            "vault/eu",
            "--protected",
            "--init-secret-scope",
        ],
    );

    let show_out = ket_ok(&root, &key_home, &["env", "show", "eu-prod"]);
    assert!(show_out.contains("eu-prod@F0"), "{show_out}");
    assert!(show_out.contains("promoteFrom:         qa"), "{show_out}");
    assert!(
        show_out.contains("minVerificationTier: runner_attested"),
        "{show_out}"
    );
    assert!(
        show_out.contains("secretScope:         vault/eu"),
        "{show_out}"
    );
    assert!(show_out.contains("protected:           true"), "{show_out}");

    ket_ok(
        &root,
        &key_home,
        &["env", "set-default", "dev", "--proposal-base", "eu-prod"],
    );
    ket_ok(
        &root,
        &key_home,
        &[
            "env",
            "update",
            "qa",
            "--min-verification-tier",
            "self_attested",
        ],
    );

    let unpriv_key: PathBuf = tmp.path().join("bob-key.json");
    let unpriv_pub: PathBuf = tmp.path().join("bob-pub.json");
    ket_ok(
        &root,
        &key_home,
        &[
            "actor",
            "keygen",
            "bob",
            "--key",
            unpriv_key.to_str().unwrap(),
            "--public-out",
            unpriv_pub.to_str().unwrap(),
        ],
    );
    ket_ok(
        &root,
        &key_home,
        &[
            "actor",
            "add",
            "bob",
            "--role",
            "agent",
            "--public-key",
            unpriv_pub.to_str().unwrap(),
        ],
    );
    let denied = ket_cmd(
        &root,
        &key_home,
        &[
            "env",
            "create",
            "unauth-env",
            "--key-file",
            unpriv_key.to_str().unwrap(),
        ],
        None,
    );
    assert!(!denied.status.success());
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("canManagePolicy"), "{denied_err}");

    let del_protected = ket_cmd(&root, &key_home, &["env", "delete", "eu-prod"], None);
    assert!(!del_protected.status.success());
    assert!(String::from_utf8_lossy(&del_protected.stderr).contains("protected"));

    ket_ok(&root, &key_home, &["env", "create", "temp-env"]);
    ket_ok(&root, &key_home, &["env", "delete", "temp-env"]);
    let list_after = ket_ok(&root, &key_home, &["env", "list"]);
    assert!(!list_after.contains("temp-env@"), "{list_after}");

    let set_out = ket_cmd(
        &root,
        &key_home,
        &[
            "secret",
            "set",
            "vault/eu",
            "API_TOKEN",
            "--required-envs",
            "eu-prod",
        ],
        Some("eu-secret-token-42\n"),
    );
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_stdout = String::from_utf8_lossy(&set_out.stdout);
    assert!(
        set_stdout.contains("(vault/eu / eu-prod)"),
        "expected secret set to infer eu-prod from configured secretScope vault/eu: {set_stdout}"
    );

    let run_out = ket_ok(
        &root,
        &key_home,
        &[
            "secret",
            "run",
            "--env",
            "eu-prod",
            "--",
            "python3",
            "-c",
            "import os; print(os.environ['API_TOKEN'])",
        ],
    );
    assert_eq!(run_out.trim(), "eu-secret-token-42");
}
