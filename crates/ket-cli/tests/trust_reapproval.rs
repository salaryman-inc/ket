//! End-to-end tests for explicit trust inspection and plan-bound re-approval of
//! configured `remotes` and `externalPlugins` after a clean-machine restore.

use ket_crypto::{ActorKeyPair, PatchLogStore};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use ket_lang::ExternalLanguagePluginPin;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn run_ket(cwd: &Path, home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(cwd)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .stdin(Stdio::null())
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn ket_ok(cwd: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_ket(cwd, home, args, &[]);
    assert!(
        out.status.success(),
        "expected success for ket {args:?} in {}\nexit: {:?}\nstdout:\n{}\nstderr:\n{}",
        cwd.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn ket_fail(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    let out = run_ket(cwd, home, args, &[]);
    assert!(
        !out.status.success(),
        "expected failure for ket {args:?} in {}\nstdout:\n{}\nstderr:\n{}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn find_files_named(root: &Path, target: &str) -> Vec<PathBuf> {
    fn walk(dir: &Path, target: &str, out: &mut Vec<PathBuf>) {
        if !dir.is_dir() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, target, out);
            } else if path.file_name().and_then(|n| n.to_str()) == Some(target) {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, target, &mut out);
    out
}

struct SeededBackup {
    tmp: tempfile::TempDir,
    backup_dir: PathBuf,
    tip_path: PathBuf,
    exported_key_path: PathBuf,
    origin_remote: PathBuf,
    stale_remote: PathBuf,
    toy_plugin_path: PathBuf,
    toy_plugin_sha512: String,
    legacy_plugin_path: PathBuf,
    legacy_plugin_sha512: String,
    clean_home: PathBuf,
}

fn build_backup_with_remotes_and_plugins() -> SeededBackup {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("machine-a-repo");
    let home_a = tmp.path().join("home-a");
    let origin_remote = tmp.path().join("origin-remote");
    let stale_remote = tmp.path().join("stale-remote");
    let plugins_dir = tmp.path().join("plugins");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&plugins_dir).unwrap();

    fs::write(
        src.join("pricing.py"),
        "def price():\n    return 10\n",
    )
    .unwrap();
    ket_ok(&src, &home_a, &["init", "--actor", "operator-a"]);

    let toy_plugin_path = plugins_dir.join("toy-plugin.py");
    let toy_bytes = b"#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n";
    fs::write(&toy_plugin_path, toy_bytes).unwrap();
    let toy_plugin_sha512 = hex::encode(Sha512::digest(toy_bytes));

    let legacy_plugin_path = plugins_dir.join("legacy-plugin.py");
    let legacy_bytes = b"#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n";
    fs::write(&legacy_plugin_path, legacy_bytes).unwrap();
    let legacy_plugin_sha512 = hex::encode(Sha512::digest(legacy_bytes));

    ket_ok(
        &src,
        &home_a,
        &["remote", "add", "origin", origin_remote.to_str().unwrap()],
    );
    ket_ok(
        &src,
        &home_a,
        &["remote", "add", "stale-nas", stale_remote.to_str().unwrap()],
    );

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &src,
            None,
            McpProfile::Full,
            Some(home_a.clone()),
        )
        .unwrap();
        ws.external_plugins.push(ExternalLanguagePluginPin {
            id: "toy".into(),
            extensions: vec![".toy".into()],
            entry_path: toy_plugin_path.display().to_string(),
            expected_sha512: toy_plugin_sha512.clone(),
        });
        ws.external_plugins.push(ExternalLanguagePluginPin {
            id: "legacy".into(),
            extensions: vec![".leg".into()],
            entry_path: legacy_plugin_path.display().to_string(),
            expected_sha512: legacy_plugin_sha512.clone(),
        });
        ws.persist_all().unwrap();
    }

    fs::write(
        src.join("pricing.py"),
        "def price():\n    return 20\n",
    )
    .unwrap();
    let land1 = ket_ok(&src, &home_a, &["land", "-m", "update price"]);
    assert!(land1.contains("-> F1"), "{land1}");

    let signer_files = find_files_named(&home_a, "signer-key.json");
    assert_eq!(signer_files.len(), 1);
    let exported_key_path = tmp.path().join("exported-operator-key.json");
    fs::copy(&signer_files[0], &exported_key_path).unwrap();

    let key: ActorKeyPair = ket_crypto::schema::read(&exported_key_path).unwrap();
    let log = PatchLogStore::open(src.join(".ket/log.jsonl")).unwrap();
    let tip = log.sign_tip(&key).unwrap();
    let tip_path = tmp.path().join("tip.json");
    fs::write(&tip_path, ket_crypto::schema::encode(&tip).unwrap()).unwrap();

    let backup_dir = tmp.path().join("portable-backup");
    ket_ok(
        &src,
        &home_a,
        &[
            "backup",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
            "--tip",
            tip_path.to_str().unwrap(),
        ],
    );
    assert!(find_files_named(&backup_dir, "trust-anchor.key").is_empty());
    assert!(find_files_named(&backup_dir, "signer-key.json").is_empty());

    let clean_home = tmp.path().join("clean-machine-home");
    SeededBackup {
        tmp,
        backup_dir,
        tip_path,
        exported_key_path,
        origin_remote,
        stale_remote,
        toy_plugin_path,
        toy_plugin_sha512,
        legacy_plugin_path,
        legacy_plugin_sha512,
        clean_home,
    }
}

#[test]
fn clean_machine_restore_with_remotes_and_plugins_fails_closed_until_explicit_reapproval() {
    let fx = build_backup_with_remotes_and_plugins();
    fs::remove_file(&fx.legacy_plugin_path).unwrap();

    let verify_json: Value = serde_json::from_str(&ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "backup",
            "verify",
            fx.backup_dir.to_str().unwrap(),
            "--tip",
            fx.tip_path.to_str().unwrap(),
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(verify_json["containsSecrets"], json!(false));

    let restored = fx.tmp.path().join("restored-clean-host");
    let restore_json: Value = serde_json::from_str(&ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "restore",
            fx.backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
            "--tip",
            fx.tip_path.to_str().unwrap(),
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(restore_json["containsSecrets"], json!(false));
    assert_eq!(restore_json["requiresTrustReapproval"], json!(true));
    assert!(
        restore_json["credentialRecoveryHint"]
            .as_str()
            .unwrap()
            .contains("ket trust inspect"),
        "{restore_json}"
    );
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let fsck_out = ket_ok(
        &restored,
        &fx.clean_home,
        &["fsck", "--tip", fx.tip_path.to_str().unwrap()],
    );
    assert!(fsck_out.contains("Tip attestation verified"), "{fsck_out}");

    let open_err = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(fx.clean_home.clone()),
    );
    assert!(open_err.is_err());

    let remote_fail = ket_fail(&restored, &fx.clean_home, &["remote", "list"]);
    let remote_stderr = String::from_utf8_lossy(&remote_fail.stderr);
    assert!(
        remote_stderr.contains("Cannot authenticate")
            || remote_stderr.contains("Plugin entry not found"),
        "{remote_stderr}"
    );

    let config_before = fs::read(restored.join(".ket/config.json")).unwrap();
    let state_before = fs::read(restored.join(".ket/state.json")).unwrap();

    let bare_reconnect = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(bare_reconnect.status.code(), Some(2));
    let bare_err: Value = serde_json::from_slice(&bare_reconnect.stderr).unwrap();
    assert_eq!(bare_err["error"]["code"], json!("E_CONFIRMATION_REQUIRED"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    assert_eq!(fs::read(restored.join(".ket/config.json")).unwrap(), config_before);
    assert_eq!(fs::read(restored.join(".ket/state.json")).unwrap(), state_before);

    let inspect: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &["trust", "inspect", "--json"],
    ))
    .unwrap();
    let doctor_before: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &["doctor", "--json"],
    ))
    .unwrap();
    let trust_check_before = doctor_before["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "trust_anchor")
        .unwrap();
    assert_eq!(trust_check_before["status"], json!("warn"));
    assert_eq!(inspect["ok"], json!(true));
    assert_eq!(
        inspect["trustAnchorStatus"],
        json!("missing_local_trust_anchor")
    );
    assert_eq!(inspect["requiresReapproval"], json!(true));
    assert_eq!(inspect["remotes"].as_array().unwrap().len(), 2);
    assert_eq!(inspect["externalPlugins"].as_array().unwrap().len(), 2);
    let toy_entry = inspect["externalPlugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "toy")
        .unwrap();
    assert_eq!(toy_entry["entryExists"], json!(true));
    assert_eq!(toy_entry["digestMatches"], json!(true));
    assert_eq!(toy_entry["expectedSha512"], json!(fx.toy_plugin_sha512));
    let legacy_entry = inspect["externalPlugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "legacy")
        .unwrap();
    assert_eq!(legacy_entry["entryExists"], json!(false));
    assert_eq!(legacy_entry["expectedSha512"], json!(fx.legacy_plugin_sha512));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let incomplete = ket_fail(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--approve-remote", "origin", "--dry-run", "--json"],
    );
    assert_eq!(incomplete.status.code(), Some(2));
    let incomplete_err: Value = serde_json::from_slice(&incomplete.stderr).unwrap();
    assert_eq!(
        incomplete_err["error"]["code"],
        json!("E_CONFIRMATION_REQUIRED")
    );

    let approve_missing_plugin = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-all-remotes",
            "--approve-all-plugins",
            "--dry-run",
        ],
    );
    assert!(
        String::from_utf8_lossy(&approve_missing_plugin.stderr)
            .contains("Cannot approve external plugin 'legacy'")
    );

    let no_plan_fail = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--approve-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--json",
        ],
    );
    assert_eq!(no_plan_fail.status.code(), Some(2));
    let no_plan_err: Value = serde_json::from_slice(&no_plan_fail.stderr).unwrap();
    assert_eq!(
        no_plan_err["error"]["code"],
        json!("E_CONFIRMATION_REQUIRED")
    );
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let non_tty_interactive = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--approve-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--interactive",
            "--json",
        ],
    );
    assert_eq!(non_tty_interactive.status.code(), Some(2));
    let tty_err: Value = serde_json::from_slice(&non_tty_interactive.stderr).unwrap();
    assert_eq!(tty_err["error"]["code"], json!("E_INTERACTIVE_REQUIRED"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--approve-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(preview["ok"], json!(true));
    assert_eq!(preview["dryRun"], json!(true));
    let plan_id = preview["planId"].as_str().unwrap().to_owned();
    assert!(plan_id.starts_with("plan:"), "{plan_id}");
    assert_eq!(preview["keptRemotes"].as_array().unwrap().len(), 1);
    assert_eq!(preview["droppedRemotes"].as_array().unwrap().len(), 1);
    assert_eq!(preview["keptPlugins"].as_array().unwrap().len(), 1);
    assert_eq!(preview["droppedPlugins"].as_array().unwrap().len(), 1);
    assert_eq!(preview["reconnectedActor"], json!("operator-a"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    assert_eq!(fs::read(restored.join(".ket/config.json")).unwrap(), config_before);

    let applied: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--approve-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--plan",
            &plan_id,
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(applied["ok"], json!(true));
    assert_eq!(applied["sealedConfig"], json!(true));
    assert_eq!(applied["sealedState"], json!(true));
    assert_eq!(applied["trustAnchorVerified"], json!(true));
    assert_eq!(applied["reconnectedActor"], json!("operator-a"));
    assert_eq!(find_files_named(&fx.clean_home, "trust-anchor.key").len(), 1);

    let inspect_after: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &["trust", "inspect", "--json"],
    ))
    .unwrap();
    let doctor_after: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &["doctor", "--json"],
    ))
    .unwrap();
    let trust_check_after = doctor_after["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "trust_anchor")
        .unwrap();
    assert_eq!(trust_check_after["status"], json!("ok"));
    assert_eq!(inspect_after["trustAnchorStatus"], json!("verified"));
    assert_eq!(inspect_after["requiresReapproval"], json!(false));
    assert_eq!(inspect_after["remotes"].as_array().unwrap().len(), 1);
    assert_eq!(inspect_after["remotes"][0]["name"], json!("origin"));
    assert_eq!(inspect_after["externalPlugins"].as_array().unwrap().len(), 1);
    assert_eq!(inspect_after["externalPlugins"][0]["id"], json!("toy"));

    let remotes_out = ket_ok(&restored, &fx.clean_home, &["remote", "list"]);
    assert!(remotes_out.contains("origin"), "{remotes_out}");
    assert!(
        remotes_out.contains(&fx.origin_remote.display().to_string()),
        "{remotes_out}"
    );
    assert!(!remotes_out.contains("stale-nas"), "{remotes_out}");
    assert!(
        !remotes_out.contains(&fx.stale_remote.display().to_string()),
        "{remotes_out}"
    );

    let reopened_ws = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(fx.clean_home.clone()),
    )
    .unwrap();
    assert_eq!(reopened_ws.remotes.len(), 1);
    assert!(reopened_ws.remotes.contains_key("origin"));
    assert_eq!(reopened_ws.external_plugins.len(), 1);
    assert_eq!(reopened_ws.external_plugins[0].id, "toy");
    drop(reopened_ws);

    fs::write(
        restored.join("pricing.py"),
        "def price():\n    return 30\n",
    )
    .unwrap();
    let land2 = ket_ok(&restored, &fx.clean_home, &["land", "-m", "post-reapproval"]);
    assert!(land2.contains("-> F2"), "{land2}");
    ket_ok(&restored, &fx.clean_home, &["fsck"]);
}

#[test]
fn stale_plan_forged_plan_mismatched_selection_and_tampered_plugin_are_rejected() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-stale");
    ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "restore",
            fx.backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );

    let preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-all-remotes",
            "--approve-all-plugins",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let plan_id = preview["planId"].as_str().unwrap().to_owned();
    let config_snapshot = fs::read(restored.join(".ket/config.json")).unwrap();
    let state_snapshot = fs::read(restored.join(".ket/state.json")).unwrap();

    let forged = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-all-remotes",
            "--approve-all-plugins",
            "--plan",
            "plan:000000000000000000000000",
            "--json",
        ],
    );
    assert_eq!(forged.status.code(), Some(5));
    let forged_err: Value = serde_json::from_slice(&forged.stderr).unwrap();
    assert_eq!(forged_err["error"]["code"], json!("E_STALE_PLAN"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let mismatched_selection = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--approve-all-plugins",
            "--plan",
            &plan_id,
            "--json",
        ],
    );
    assert_eq!(mismatched_selection.status.code(), Some(5));
    let mismatch_err: Value = serde_json::from_slice(&mismatched_selection.stderr).unwrap();
    assert_eq!(mismatch_err["error"]["code"], json!("E_STALE_PLAN"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let original_toy = fs::read(&fx.toy_plugin_path).unwrap();
    fs::write(&fx.toy_plugin_path, b"#!/usr/bin/env python3\nprint('tampered')\n").unwrap();
    let tampered_plugin = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-all-remotes",
            "--approve-all-plugins",
            "--plan",
            &plan_id,
        ],
    );
    assert!(
        String::from_utf8_lossy(&tampered_plugin.stderr).contains("SHA-512 mismatch"),
        "{}",
        String::from_utf8_lossy(&tampered_plugin.stderr)
    );
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    fs::write(&fx.toy_plugin_path, &original_toy).unwrap();

    let cfg_path = restored.join(".ket/config.json");
    let mut mutated_cfg: Value = serde_json::from_slice(&config_snapshot).unwrap();
    mutated_cfg["remotes"]["origin"]["url"] =
        json!("https://attacker.example/v1/repos/evil/repo");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&mutated_cfg).unwrap()).unwrap();

    let stale_after_edit = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-all-remotes",
            "--approve-all-plugins",
            "--plan",
            &plan_id,
            "--json",
        ],
    );
    assert_eq!(stale_after_edit.status.code(), Some(5));
    let stale_err: Value = serde_json::from_slice(&stale_after_edit.stderr).unwrap();
    assert_eq!(stale_err["error"]["code"], json!("E_STALE_PLAN"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    assert_eq!(fs::read(restored.join(".ket/state.json")).unwrap(), state_snapshot);
}

#[test]
fn actor_reconnect_key_guides_and_executes_explicit_trust_reapproval() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-reconnect");
    ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "restore",
            fx.backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );

    let preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let plan_id = preview["planId"].as_str().unwrap().to_owned();
    assert_eq!(preview["reconnectedActor"], json!("operator-a"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let applied: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--plan",
            &plan_id,
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(applied["ok"], json!(true));
    assert_eq!(applied["trustAnchorVerified"], json!(true));
    assert_eq!(applied["reconnectedActor"], json!("operator-a"));
    assert_eq!(applied["keptRemotes"].as_array().unwrap().len(), 1);
    assert_eq!(applied["keptPlugins"].as_array().unwrap().len(), 0);

    fs::write(
        restored.join("pricing.py"),
        "def price():\n    return 42\n",
    )
    .unwrap();
    let land = ket_ok(&restored, &fx.clean_home, &["land", "-m", "via reconnect-key"]);
    assert!(land.contains("-> F2"), "{land}");
    ket_ok(&restored, &fx.clean_home, &["fsck"]);
}

#[test]
fn trust_inspection_and_reapproval_avoid_exposing_secrets_and_reject_credential_urls() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-secrets");
    ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "restore",
            fx.backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );

    let cfg_path = restored.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["remotes"]["leaked"] = json!({
        "url": "https://alice:super-secret-pass-999@ket.example/v1/repos/acme/app?token=query-secret-888#frag-secret-777"
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let key_raw = fs::read_to_string(&fx.exported_key_path).unwrap();
    let key_json: Value = serde_json::from_str(&key_raw).unwrap();
    let private_key_b64 = key_json["privateKeyB64"].as_str().unwrap().to_owned();
    let private_key_prefix = &private_key_b64[..24];

    let secret_env = [
        ("KET_REMOTE_TOKEN", "env-remote-secret-666"),
        ("KET_DAEMON_TOKEN", "env-daemon-secret-555"),
    ];

    let inspect_human = run_ket(&restored, &fx.clean_home, &["trust", "inspect"], &secret_env);
    assert!(inspect_human.status.success());
    let inspect_json = run_ket(
        &restored,
        &fx.clean_home,
        &["trust", "inspect", "--json"],
        &secret_env,
    );
    assert!(inspect_json.status.success());

    let approve_invalid = run_ket(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "leaked",
            "--drop-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--dry-run",
        ],
        &secret_env,
    );
    assert!(!approve_invalid.status.success());

    let drop_preview = run_ket(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--drop-all-plugins",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
        &secret_env,
    );
    assert!(drop_preview.status.success());
    let preview_val: Value = serde_json::from_slice(&drop_preview.stdout).unwrap();
    let plan_id = preview_val["planId"].as_str().unwrap().to_owned();

    let drop_apply = run_ket(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--drop-all-plugins",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--plan",
            &plan_id,
            "--json",
        ],
        &secret_env,
    );
    assert!(drop_apply.status.success());

    let anchor_files = find_files_named(&fx.clean_home, "trust-anchor.key");
    assert_eq!(anchor_files.len(), 1);
    let anchor_hex = fs::read_to_string(&anchor_files[0]).unwrap().trim().to_owned();

    for out in [
        &inspect_human,
        &inspect_json,
        &approve_invalid,
        &drop_preview,
        &drop_apply,
    ] {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for forbidden in [
            "super-secret-pass-999",
            "query-secret-888",
            "frag-secret-777",
            "env-remote-secret-666",
            "env-daemon-secret-555",
            private_key_prefix,
            anchor_hex.as_str(),
        ] {
            assert!(
                !combined.contains(forbidden),
                "output leaked sensitive token '{forbidden}':\n{combined}"
            );
        }
    }

    let inspect_parsed: Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    let leaked_entry = inspect_parsed["remotes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "leaked")
        .unwrap();
    assert_eq!(leaked_entry["urlValid"], json!(false));
}

#[test]
fn untrusted_external_plugin_is_never_executed_and_drop_all_recovers_without_signing_key() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let home_a = tmp.path().join("home-a");
    let clean_home = tmp.path().join("clean-home");
    let marker = tmp.path().join("plugin-executed.marker");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("app.py"), "def run():\n    return 1\n").unwrap();
    ket_ok(&src, &home_a, &["init", "--actor", "alice"]);

    let trap_plugin = tmp.path().join("trap.py");
    let script = format!(
        "#!/usr/bin/env python3\nopen({:?}, 'w').write('executed')\n",
        marker.display().to_string()
    );
    fs::write(&trap_plugin, script.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&trap_plugin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let trap_sha = hex::encode(Sha512::digest(script.as_bytes()));

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &src,
            None,
            McpProfile::Full,
            Some(home_a.clone()),
        )
        .unwrap();
        ws.external_plugins.push(ExternalLanguagePluginPin {
            id: "trap".into(),
            extensions: vec![".trap".into()],
            entry_path: trap_plugin.display().to_string(),
            expected_sha512: trap_sha,
        });
        ws.persist_all().unwrap();
    }

    let backup_dir = tmp.path().join("backup");
    ket_ok(
        &src,
        &home_a,
        &["backup", "create", "--out", backup_dir.to_str().unwrap()],
    );

    let restored = tmp.path().join("restored");
    ket_ok(
        tmp.path(),
        &clean_home,
        &["backup", "verify", backup_dir.to_str().unwrap()],
    );
    ket_ok(
        tmp.path(),
        &clean_home,
        &[
            "restore",
            backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );
    ket_ok(&restored, &clean_home, &["fsck"]);
    ket_ok(&restored, &clean_home, &["trust", "inspect", "--json"]);

    let preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &clean_home,
        &["trust", "reanchor", "--drop-all-plugins", "--dry-run", "--json"],
    ))
    .unwrap();
    let plan_id = preview["planId"].as_str().unwrap();
    ket_ok(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-plugins",
            "--plan",
            plan_id,
            "--json",
        ],
    );

    assert!(
        !marker.exists(),
        "untrusted external plugin must never execute during verify/restore/fsck/inspect/drop"
    );

    let ws = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(clean_home.clone()),
    )
    .unwrap();
    assert!(ws.external_plugins.is_empty());
    assert!(ws.remotes.is_empty());
    ket_ok(&restored, &clean_home, &["fsck"]);
}

#[test]
fn invalid_flags_pending_transaction_and_tampered_state_fail_closed() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-rejections");
    ket_ok(
        fx.tmp.path(),
        &fx.clean_home,
        &[
            "restore",
            fx.backup_dir.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );

    let unknown_remote = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "does-not-exist",
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(unknown_remote.status.code(), Some(2));
    let unknown_err: Value = serde_json::from_slice(&unknown_remote.stderr).unwrap();
    assert_eq!(unknown_err["error"]["code"], json!("E_INVALID_INVOCATION"));

    let conflicting = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(conflicting.status.code(), Some(2));
    let conflict_err: Value = serde_json::from_slice(&conflicting.stderr).unwrap();
    assert_eq!(conflict_err["error"]["code"], json!("E_INVALID_INVOCATION"));

    let tx_path = restored.join(".ket/transaction.json");
    fs::write(&tx_path, b"{\"schemaVersion\":1}").unwrap();
    let pending_tx = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--drop-all-plugins",
            "--dry-run",
        ],
    );
    assert!(
        String::from_utf8_lossy(&pending_tx.stderr).contains("transaction.json"),
        "{}",
        String::from_utf8_lossy(&pending_tx.stderr)
    );
    fs::remove_file(&tx_path).unwrap();

    let state_path = restored.join(".ket/state.json");
    let orig_state = fs::read(&state_path).unwrap();
    let mut bad_state: Value = serde_json::from_slice(&orig_state).unwrap();
    bad_state["logTip"] = json!("0".repeat(128));
    fs::write(&state_path, serde_json::to_vec_pretty(&bad_state).unwrap()).unwrap();

    let bad_preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let bad_plan_id = bad_preview["planId"].as_str().unwrap();
    let bad_apply = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--drop-all-plugins",
            "--plan",
            bad_plan_id,
        ],
    );
    assert!(
        String::from_utf8_lossy(&bad_apply.stderr).contains("log tip mismatch"),
        "{}",
        String::from_utf8_lossy(&bad_apply.stderr)
    );
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    fs::write(&state_path, &orig_state).unwrap();
    let good_preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--drop-all-plugins",
            "--plan",
            good_preview["planId"].as_str().unwrap(),
            "--json",
        ],
    );

    let cfg_path = restored.join(".ket/config.json");
    let mut tampered_cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    tampered_cfg["remotes"]["rogue"] = json!({
        "url": "https://rogue.example/v1/repos/evil/repo"
    });
    fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&tampered_cfg).unwrap(),
    )
    .unwrap();

    let invalid_inspect: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &["trust", "inspect", "--json"],
    ))
    .unwrap();
    assert_eq!(
        invalid_inspect["trustAnchorStatus"],
        json!("invalid_trust_anchor")
    );
    assert_eq!(invalid_inspect["requiresReapproval"], json!(true));
    assert!(KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(fx.clean_home.clone()),
    )
    .is_err());

    let recover_preview: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "rogue",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "rogue",
            "--plan",
            recover_preview["planId"].as_str().unwrap(),
            "--json",
        ],
    );
    let recovered_ws = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(fx.clean_home.clone()),
    )
    .unwrap();
    assert_eq!(recovered_ws.remotes.len(), 1);
    assert!(recovered_ws.remotes.contains_key("origin"));
    ket_ok(&restored, &fx.clean_home, &["fsck"]);
}
