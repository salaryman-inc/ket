//! CLI end-to-end tests for Issue #211: `ket init --tracks`, `ket track {create,update,set-default,delete,list,show}`,
//! `ket integrate`, `canManagePolicy` + ML-DSA-87 enforcement, unsafe deletion refusal, and
//! `ket secret set`/`run --track` wiring.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

fn ket_cmd(root: &Path, key_home: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(ket_bin());
    cmd.current_dir(root)
        .env("KET_HOME", key_home)
        .env_remove("KET_SIGNING_KEY")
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
fn cli_single_track_init_and_custom_dag_lifecycle_with_secret_run_wiring() {
    let tmp = tempdir().unwrap();
    let single_root = tmp.path().join("single");
    let single_home = tmp.path().join("single-home");
    fs::create_dir_all(&single_root).unwrap();
    fs::write(single_root.join("app.py"), "def version():\n    return 1\n").unwrap();

    ket_ok(
        &single_root,
        &single_home,
        &["init", "--actor", "alice", "--tracks", "main"],
    );
    let single_list = ket_ok(&single_root, &single_home, &["track", "list"]);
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
        &["init", "--actor", "alice", "--tracks", "dev,qa"],
    );

    ket_ok(
        &root,
        &key_home,
        &[
            "track",
            "create",
            "eu-prod",
            "--integrate-from",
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

    let show_out = ket_ok(&root, &key_home, &["track", "show", "eu-prod"]);
    assert!(show_out.contains("eu-prod@F0"), "{show_out}");
    assert!(show_out.contains("integrateFrom:       qa"), "{show_out}");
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
        &["track", "set-default", "dev", "--proposal-base", "eu-prod"],
    );

    ket_ok(
        &root,
        &key_home,
        &[
            "track",
            "create",
            "scratch",
            "--from",
            "dev",
            "--secret-scope",
            "none",
        ],
    );
    let scratch_show = ket_ok(&root, &key_home, &["track", "show", "scratch"]);
    assert!(
        scratch_show.contains("secretScope:         disabled"),
        "{scratch_show}"
    );

    let set_secret = ket_cmd(
        &root,
        &key_home,
        &[
            "secret",
            "set",
            "vault/eu",
            "API_TOKEN",
            "--type",
            "secret",
            "--required-tracks",
            "eu-prod",
        ],
        Some("eu-secret-token-211\n"),
    );
    assert!(
        set_secret.status.success(),
        "ket secret set failed: {}",
        String::from_utf8_lossy(&set_secret.stderr)
    );

    let run_out = ket_ok(
        &root,
        &key_home,
        &[
            "secret",
            "run",
            "--track",
            "eu-prod",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$API_TOKEN\"",
        ],
    );
    assert_eq!(run_out, "eu-secret-token-211");

    fs::write(
        root.join("svc.py"),
        "import os\n\ndef token():\n    return os.environ['API_TOKEN'].strip()\n",
    )
    .unwrap();
    ket_ok(&root, &key_home, &["land"]);

    let skip_eu = ket_cmd(&root, &key_home, &["integrate", "dev", "eu-prod"], None);
    assert!(
        !skip_eu.status.success(),
        "direct dev -> eu-prod must fail integrateFrom check"
    );

    ket_ok(
        &root,
        &key_home,
        &[
            "track",
            "update",
            "qa",
            "--require-approval",
            "false",
            "--secret-scope",
            "none",
        ],
    );
    let qa_int = ket_ok(&root, &key_home, &["integrate", "dev", "qa"]);
    assert!(qa_int.contains("qa@F1"), "{qa_int}");

    let del_protected = ket_cmd(&root, &key_home, &["track", "delete", "eu-prod"], None);
    assert!(
        !del_protected.status.success(),
        "deleting protected eu-prod track must fail"
    );

    let del_default = ket_cmd(&root, &key_home, &["track", "delete", "dev"], None);
    assert!(
        !del_default.status.success(),
        "deleting defaultLanding dev track must fail"
    );

    ket_ok(&root, &key_home, &["track", "delete", "scratch"]);
    let list_after = ket_ok(&root, &key_home, &["track", "list"]);
    assert!(!list_after.contains("scratch@F"), "{list_after}");

    let bot_home = tmp.path().join("bot-home");
    fs::create_dir_all(&bot_home).unwrap();
    let bot_key = bot_home.join("bot.key.json");
    let bot_pub = tmp.path().join("bot.pub.json");
    ket_ok(
        &root,
        &key_home,
        &[
            "actor",
            "keygen",
            "bot",
            "--key",
            bot_key.to_str().unwrap(),
            "--public-out",
            bot_pub.to_str().unwrap(),
        ],
    );
    ket_ok(
        &root,
        &key_home,
        &[
            "actor",
            "add",
            "bot",
            "--role",
            "agent",
            "--public-key",
            bot_pub.to_str().unwrap(),
        ],
    );
    let unpriv_create = Command::new(ket_bin())
        .current_dir(&root)
        .env("KET_HOME", &bot_home)
        .env("KET_SIGNING_KEY", &bot_key)
        .args(["track", "create", "rogue"])
        .output()
        .unwrap();
    assert!(
        !unpriv_create.status.success(),
        "actor without canManagePolicy must not create tracks"
    );
}

#[test]
fn cli_rejects_legacy_env_and_promote_commands_and_help_uses_track_and_integrate() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    for legacy_args in [
        vec!["env", "list"],
        vec!["promote", "dev", "prod"],
        vec!["cert", "issue", "bot", "--allowed-envs", "dev"],
        vec!["policy", "set", "bot", "--can-approve-envs", "prod"],
    ] {
        let out = ket_cmd(tmp.path(), &home, &legacy_args, None);
        assert!(
            !out.status.success(),
            "legacy CLI invocation {legacy_args:?} must fail closed"
        );
    }

    let help = ket_ok(tmp.path(), &home, &["--help"]);
    assert!(help.contains("track"), "{help}");
    assert!(help.contains("integrate"), "{help}");
    assert!(!help.contains("\n  env "), "{help}");
    assert!(!help.contains("\n  promote "), "{help}");
}
