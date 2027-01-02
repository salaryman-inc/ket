//! End-to-end tests for explicit trust inspection and plan-bound re-approval of
//! configured `remotes` and `externalPlugins` after a clean-machine restore.

use ket_crypto::{ActorKeyPair, PatchLogStore};
use ket_workspace::{KetWorkspaceServer, McpProfile};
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

fn run_ket_with_piped_stdin(
    cwd: &Path,
    home: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> Output {
    use std::io::Write as _;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(cwd)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn run_ket_in_pty(
    cwd: &Path,
    home: &Path,
    args: &[&str],
    script_steps: &Value,
    extra_env: &[(&str, &str)],
) -> (i32, String) {
    let helper = r#"
import json, os, pty, re, select, subprocess, sys, time

cfg = json.loads(sys.argv[1])
master_fd, slave_fd = pty.openpty()
env = os.environ.copy()
env.pop("KET_SIGNING_KEY", None)
for k, v in cfg["env"].items():
    env[k] = v

proc = subprocess.Popen(
    [cfg["bin"]] + cfg["args"],
    cwd=cfg["cwd"],
    env=env,
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    close_fds=True,
)
os.close(slave_fd)

buf = ""
plan_id = None
deadline = time.monotonic() + 30.0

def drain(timeout_s=0.1):
    global buf, plan_id
    r, _, _ = select.select([master_fd], [], [], timeout_s)
    if master_fd in r:
        try:
            chunk = os.read(master_fd, 65536)
        except OSError:
            return False
        if not chunk:
            return False
        buf += chunk.decode("utf-8", errors="replace")
        m = re.search(r"plan:[0-9a-f]{24}", buf)
        if m:
            plan_id = m.group(0)
        return True
    return True

cursor = 0
for step in cfg["steps"]:
    wait_for = step["waitFor"]
    while True:
        idx = buf.find(wait_for, cursor)
        if idx != -1:
            cursor = idx + len(wait_for)
            break
        if time.monotonic() > deadline:
            proc.kill()
            sys.stderr.write(f"PTY timeout waiting for {wait_for!r}\nOUTPUT:\n{buf}\n")
            sys.exit(99)
        if not drain(0.1):
            break
    if "mutateConfig" in step:
        path = step["mutateConfig"]
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        doc["remotes"]["origin"]["url"] = "https://mutated-mid-tty.example/v1/repos/acme/evil"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
    send = step.get("send")
    if send is not None:
        if send == "__PLAN_ID__":
            if not plan_id:
                proc.kill()
                sys.stderr.write(f"No planId found in output:\n{buf}\n")
                sys.exit(98)
            payload = plan_id + "\n"
        else:
            payload = send
        os.write(master_fd, payload.encode("utf-8"))

while proc.poll() is None:
    if time.monotonic() > deadline:
        proc.kill()
        sys.stderr.write(f"PTY timeout waiting for process exit\nOUTPUT:\n{buf}\n")
        sys.exit(97)
    if not drain(0.1):
        break

while drain(0.05):
    if not select.select([master_fd], [], [], 0.02)[0]:
        break

os.close(master_fd)
rc = proc.wait()
print(json.dumps({"exitCode": rc, "output": buf}))
"#;

    let mut env_map = serde_json::Map::new();
    env_map.insert("KET_HOME".into(), json!(home.display().to_string()));
    for (k, v) in extra_env {
        env_map.insert((*k).to_owned(), json!(*v));
    }
    let payload = json!({
        "bin": env!("CARGO_BIN_EXE_ket"),
        "cwd": cwd.display().to_string(),
        "args": args,
        "env": env_map,
        "steps": script_steps,
    });
    let out = Command::new("python3")
        .arg("-c")
        .arg(helper)
        .arg(payload.to_string())
        .output()
        .expect("python3 must be available for Unix PTY tests");
    assert!(
        out.status.success(),
        "PTY runner failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    (
        parsed["exitCode"].as_i64().unwrap() as i32,
        parsed["output"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn remapped_plugin_path_preserves_sha512_shows_both_paths_and_never_executes_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("machine-a");
    let home_a = tmp.path().join("home-a");
    let clean_home = tmp.path().join("clean-home");
    let origin_remote = tmp.path().join("origin-remote");
    let stale_remote = tmp.path().join("stale-remote");
    let marker = tmp.path().join("remapped-trap-executed.marker");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("pricing.py"), "def price():\n    return 10\n").unwrap();
    ket_ok(&src, &home_a, &["init", "--actor", "operator-a"]);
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

    let orig_plugin_dir = tmp.path().join("machine-a-plugins");
    let new_plugin_dir = tmp.path().join("machine-b-opt=plugins");
    fs::create_dir_all(&orig_plugin_dir).unwrap();
    fs::create_dir_all(&new_plugin_dir).unwrap();
    let orig_toy_path = orig_plugin_dir.join("toy-plugin.py");
    let relocated_toy_path = new_plugin_dir.join("toy-plugin.py");
    let trap_script = format!(
        "#!/usr/bin/env python3\nopen({:?}, 'w').write('executed')\n",
        marker.display().to_string()
    );
    fs::write(&orig_toy_path, trap_script.as_bytes()).unwrap();
    fs::write(&relocated_toy_path, trap_script.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&orig_toy_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&relocated_toy_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let toy_sha512 = hex::encode(Sha512::digest(trap_script.as_bytes()));

    let legacy_path = orig_plugin_dir.join("legacy.py");
    let legacy_bytes = b"#!/usr/bin/env python3\n";
    fs::write(&legacy_path, legacy_bytes).unwrap();
    let legacy_sha512 = hex::encode(Sha512::digest(legacy_bytes));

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
            entry_path: orig_toy_path.display().to_string(),
            expected_sha512: toy_sha512.clone(),
        });
        ws.external_plugins.push(ExternalLanguagePluginPin {
            id: "legacy".into(),
            extensions: vec![".leg".into()],
            entry_path: legacy_path.display().to_string(),
            expected_sha512: legacy_sha512,
        });
        ws.persist_all().unwrap();
    }

    let signer_files = find_files_named(&home_a, "signer-key.json");
    let exported_key = tmp.path().join("exported-key.json");
    fs::copy(&signer_files[0], &exported_key).unwrap();

    let backup_dir = tmp.path().join("backup");
    ket_ok(
        &src,
        &home_a,
        &["backup", "create", "--out", backup_dir.to_str().unwrap()],
    );

    fs::remove_file(&orig_toy_path).unwrap();
    fs::remove_file(&legacy_path).unwrap();

    let restored = tmp.path().join("restored");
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

    let canonical_relocated = fs::canonicalize(&relocated_toy_path)
        .unwrap()
        .display()
        .to_string();
    let remap_arg = format!("toy={}", relocated_toy_path.display());

    let no_plan = ket_fail(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--remap-plugin",
            &remap_arg,
            "--drop-plugin",
            "legacy",
            "--json",
        ],
    );
    assert_eq!(no_plan.status.code(), Some(2));
    let no_plan_err: Value = serde_json::from_slice(&no_plan.stderr).unwrap();
    assert_eq!(
        no_plan_err["error"]["code"],
        json!("E_CONFIRMATION_REQUIRED")
    );
    assert!(find_files_named(&clean_home, "trust-anchor.key").is_empty());

    let preview_human = ket_ok(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--remap-plugin",
            &remap_arg,
            "--drop-plugin",
            "legacy",
            "--key",
            exported_key.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(
        preview_human.contains(&orig_toy_path.display().to_string()),
        "preview must show original path:\n{preview_human}"
    );
    assert!(
        preview_human.contains(&canonical_relocated),
        "preview must show remapped path:\n{preview_human}"
    );
    assert!(
        preview_human.contains("remapped from"),
        "preview must label remapping clearly:\n{preview_human}"
    );
    assert!(
        preview_human.contains(&toy_sha512),
        "preview must retain original expected SHA-512:\n{preview_human}"
    );

    let preview_json: Value = serde_json::from_str(&ket_ok(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--remap-plugin",
            &remap_arg,
            "--drop-plugin",
            "legacy",
            "--key",
            exported_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let plan_id = preview_json["planId"].as_str().unwrap().to_owned();
    assert_eq!(preview_json["keptPlugins"].as_array().unwrap().len(), 1);
    assert_eq!(
        preview_json["keptPlugins"][0]["entryPath"],
        json!(canonical_relocated)
    );
    assert_eq!(
        preview_json["keptPlugins"][0]["previousEntryPath"],
        json!(orig_toy_path.display().to_string())
    );
    assert_eq!(
        preview_json["keptPlugins"][0]["expectedSha512"],
        json!(toy_sha512)
    );
    assert_eq!(preview_json["keptPlugins"][0]["digestMatches"], json!(true));
    assert!(
        preview_json["nextSteps"][0]
            .as_str()
            .unwrap()
            .contains("--remap-plugin"),
        "{preview_json}"
    );
    assert!(find_files_named(&clean_home, "trust-anchor.key").is_empty());

    let rel_remap_arg = "toy=../machine-b-opt=plugins/toy-plugin.py";
    let preview_with_approve_and_rel: Value = serde_json::from_str(&ket_ok(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--approve-plugin",
            "toy",
            "--remap-plugin",
            rel_remap_arg,
            "--drop-plugin",
            "legacy",
            "--key",
            exported_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(preview_with_approve_and_rel["planId"], json!(plan_id));

    let applied: Value = serde_json::from_str(&ket_ok(
        &restored,
        &clean_home,
        &[
            "trust",
            "reanchor",
            "--approve-remote",
            "origin",
            "--drop-remote",
            "stale-nas",
            "--remap-plugin",
            &remap_arg,
            "--drop-plugin",
            "legacy",
            "--key",
            exported_key.to_str().unwrap(),
            "--plan",
            &plan_id,
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(applied["ok"], json!(true));
    assert_eq!(applied["trustAnchorVerified"], json!(true));
    assert_eq!(
        applied["keptPlugins"][0]["entryPath"],
        json!(canonical_relocated)
    );
    assert_eq!(
        applied["keptPlugins"][0]["previousEntryPath"],
        json!(orig_toy_path.display().to_string())
    );
    assert_eq!(applied["keptPlugins"][0]["expectedSha512"], json!(toy_sha512));
    assert!(
        !marker.exists(),
        "remapped external plugin must never execute during inspect/dry-run/reanchor"
    );

    let inspect_after: Value = serde_json::from_str(&ket_ok(
        &restored,
        &clean_home,
        &["trust", "inspect", "--json"],
    ))
    .unwrap();
    assert_eq!(inspect_after["trustAnchorStatus"], json!("verified"));
    assert_eq!(inspect_after["requiresReapproval"], json!(false));
    assert_eq!(
        inspect_after["externalPlugins"][0]["entryPath"],
        json!(canonical_relocated)
    );
    assert_eq!(
        inspect_after["externalPlugins"][0]["expectedSha512"],
        json!(toy_sha512)
    );
    assert_eq!(
        inspect_after["externalPlugins"][0]["digestMatches"],
        json!(true)
    );

    let ws = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(clean_home.clone()),
    )
    .unwrap();
    assert_eq!(ws.external_plugins.len(), 1);
    assert_eq!(ws.external_plugins[0].entry_path, canonical_relocated);
    assert_eq!(ws.external_plugins[0].expected_sha512, toy_sha512);
    drop(ws);

    ket_ok(&restored, &clean_home, &["fsck"]);
    fs::write(restored.join("pricing.py"), "def price():\n    return 25\n").unwrap();
    let landed = ket_ok(&restored, &clean_home, &["land", "-m", "after remap"]);
    assert!(landed.contains("-> F1"), "{landed}");
    assert!(
        !marker.exists(),
        "remapped external plugin must remain unexecuted when untouched by .py edits"
    );
}

#[test]
fn remap_plugin_rejects_mismatches_symlinks_drop_conflicts_and_stale_plans() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-remap-errors");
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

    let relocated_a = fx.tmp.path().join("relocated-a.py");
    let relocated_b = fx.tmp.path().join("relocated-b.py");
    let wrong_bytes_path = fx.tmp.path().join("wrong-toy.py");
    let original_bytes = fs::read(&fx.toy_plugin_path).unwrap();
    fs::write(&relocated_a, &original_bytes).unwrap();
    fs::write(&relocated_b, &original_bytes).unwrap();
    fs::write(&wrong_bytes_path, b"#!/usr/bin/env python3\nprint('tampered')\n").unwrap();
    fs::remove_file(&fx.toy_plugin_path).unwrap();
    fs::remove_file(&fx.legacy_plugin_path).unwrap();

    for bad_arg in ["toy", "=missing-id.py", "toy="] {
        let bad = ket_fail(
            &restored,
            &fx.clean_home,
            &[
                "trust",
                "reanchor",
                "--drop-all-remotes",
                "--remap-plugin",
                bad_arg,
                "--drop-plugin",
                "legacy",
                "--dry-run",
                "--json",
            ],
        );
        assert_eq!(bad.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&bad.stderr).unwrap();
        assert_eq!(err["error"]["code"], json!("E_INVALID_INVOCATION"));
    }

    let dup_remap = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--remap-plugin",
            &format!("toy={}", relocated_b.display()),
            "--drop-plugin",
            "legacy",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(dup_remap.status.code(), Some(2));
    let dup_err: Value = serde_json::from_slice(&dup_remap.stderr).unwrap();
    assert_eq!(dup_err["error"]["code"], json!("E_INVALID_INVOCATION"));

    let unknown_remap = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("nope={}", relocated_a.display()),
            "--drop-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(unknown_remap.status.code(), Some(2));
    let unknown_err: Value = serde_json::from_slice(&unknown_remap.stderr).unwrap();
    assert_eq!(unknown_err["error"]["code"], json!("E_INVALID_INVOCATION"));

    let remap_and_drop_one = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--drop-plugin",
            "toy",
            "--drop-plugin",
            "legacy",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(remap_and_drop_one.status.code(), Some(2));
    let drop_one_err: Value = serde_json::from_slice(&remap_and_drop_one.stderr).unwrap();
    assert_eq!(drop_one_err["error"]["code"], json!("E_INVALID_INVOCATION"));
    assert!(
        drop_one_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot both remap and drop"),
        "{drop_one_err}"
    );

    let remap_and_drop_all = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--drop-all-plugins",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(remap_and_drop_all.status.code(), Some(2));
    let drop_all_err: Value = serde_json::from_slice(&remap_and_drop_all.stderr).unwrap();
    assert_eq!(drop_all_err["error"]["code"], json!("E_INVALID_INVOCATION"));

    let missing_remap = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", fx.tmp.path().join("does-not-exist.py").display()),
            "--drop-plugin",
            "legacy",
            "--dry-run",
        ],
    );
    assert!(
        String::from_utf8_lossy(&missing_remap.stderr).contains("Plugin entry not found"),
        "{}",
        String::from_utf8_lossy(&missing_remap.stderr)
    );

    let dir_remap = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", fx.tmp.path().display()),
            "--drop-plugin",
            "legacy",
            "--dry-run",
        ],
    );
    assert!(
        String::from_utf8_lossy(&dir_remap.stderr).contains("not a regular file"),
        "{}",
        String::from_utf8_lossy(&dir_remap.stderr)
    );

    let mismatch_remap = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", wrong_bytes_path.display()),
            "--drop-plugin",
            "legacy",
            "--dry-run",
        ],
    );
    assert!(
        String::from_utf8_lossy(&mismatch_remap.stderr).contains("SHA-512 mismatch"),
        "{}",
        String::from_utf8_lossy(&mismatch_remap.stderr)
    );

    #[cfg(unix)]
    {
        let symlink_path = fx.tmp.path().join("toy-symlink.py");
        std::os::unix::fs::symlink(&relocated_a, &symlink_path).unwrap();
        let symlink_remap = ket_fail(
            &restored,
            &fx.clean_home,
            &[
                "trust",
                "reanchor",
                "--drop-all-remotes",
                "--remap-plugin",
                &format!("toy={}", symlink_path.display()),
                "--drop-plugin",
                "legacy",
                "--dry-run",
            ],
        );
        assert!(
            String::from_utf8_lossy(&symlink_remap.stderr).contains("Refusing symlink"),
            "{}",
            String::from_utf8_lossy(&symlink_remap.stderr)
        );
    }

    let preview_a: Value = serde_json::from_str(&ket_ok(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--drop-plugin",
            "legacy",
            "--dry-run",
            "--json",
        ],
    ))
    .unwrap();
    let plan_a = preview_a["planId"].as_str().unwrap().to_owned();

    let switched_target = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_b.display()),
            "--drop-plugin",
            "legacy",
            "--plan",
            &plan_a,
            "--json",
        ],
    );
    assert_eq!(switched_target.status.code(), Some(5));
    let switched_err: Value = serde_json::from_slice(&switched_target.stderr).unwrap();
    assert_eq!(switched_err["error"]["code"], json!("E_STALE_PLAN"));

    fs::write(&relocated_a, b"#!/usr/bin/env python3\nprint('changed')\n").unwrap();
    let changed_bytes = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--drop-plugin",
            "legacy",
            "--plan",
            &plan_a,
        ],
    );
    assert!(
        String::from_utf8_lossy(&changed_bytes.stderr).contains("SHA-512 mismatch"),
        "{}",
        String::from_utf8_lossy(&changed_bytes.stderr)
    );

    #[cfg(unix)]
    {
        fs::remove_file(&relocated_a).unwrap();
        std::os::unix::fs::symlink(&relocated_b, &relocated_a).unwrap();
        let swapped_symlink = ket_fail(
            &restored,
            &fx.clean_home,
            &[
                "trust",
                "reanchor",
                "--drop-all-remotes",
                "--remap-plugin",
                &format!("toy={}", relocated_a.display()),
                "--drop-plugin",
                "legacy",
                "--plan",
                &plan_a,
            ],
        );
        assert!(
            String::from_utf8_lossy(&swapped_symlink.stderr).contains("Refusing symlink"),
            "{}",
            String::from_utf8_lossy(&swapped_symlink.stderr)
        );
        fs::remove_file(&relocated_a).unwrap();
    }

    fs::write(&relocated_a, &original_bytes).unwrap();
    let cfg_path = restored.join(".ket/config.json");
    let orig_cfg = fs::read(&cfg_path).unwrap();
    let mut edited_cfg: Value = serde_json::from_slice(&orig_cfg).unwrap();
    edited_cfg["remotes"]["origin"]["url"] =
        json!("https://mutated.example/v1/repos/acme/app");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&edited_cfg).unwrap()).unwrap();

    let stale_after_cfg_change = ket_fail(
        &restored,
        &fx.clean_home,
        &[
            "trust",
            "reanchor",
            "--drop-all-remotes",
            "--remap-plugin",
            &format!("toy={}", relocated_a.display()),
            "--drop-plugin",
            "legacy",
            "--plan",
            &plan_a,
            "--json",
        ],
    );
    assert_eq!(stale_after_cfg_change.status.code(), Some(5));
    let stale_err: Value = serde_json::from_slice(&stale_after_cfg_change.stderr).unwrap();
    assert_eq!(stale_err["error"]["code"], json!("E_STALE_PLAN"));
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
}

#[test]
fn interactive_non_tty_fails_closed_even_with_piped_stdin_and_undecided_entries() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-non-tty");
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
    let cfg_before = fs::read(restored.join(".ket/config.json")).unwrap();

    let undecided_null = ket_fail(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--interactive", "--json"],
    );
    assert_eq!(undecided_null.status.code(), Some(2));
    let err_null: Value = serde_json::from_slice(&undecided_null.stderr).unwrap();
    assert_eq!(err_null["error"]["code"], json!("E_INTERACTIVE_REQUIRED"));

    let undecided_piped = run_ket_with_piped_stdin(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--interactive", "--json"],
        b"a\nd\na\nd\nplan:000000000000000000000000\n",
        &[],
    );
    assert_eq!(undecided_piped.status.code(), Some(2));
    let err_piped: Value = serde_json::from_slice(&undecided_piped.stderr).unwrap();
    assert_eq!(err_piped["error"]["code"], json!("E_INTERACTIVE_REQUIRED"));

    let reconnect_piped = run_ket_with_piped_stdin(
        &restored,
        &fx.clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--interactive",
            "--json",
        ],
        b"d\nd\nd\nd\n",
        &[],
    );
    assert_eq!(reconnect_piped.status.code(), Some(2));
    let err_reconnect: Value = serde_json::from_slice(&reconnect_piped.stderr).unwrap();
    assert_eq!(
        err_reconnect["error"]["code"],
        json!("E_INTERACTIVE_REQUIRED")
    );

    let non_interactive_bare = ket_fail(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--json"],
    );
    assert_eq!(non_interactive_bare.status.code(), Some(2));
    let err_bare: Value = serde_json::from_slice(&non_interactive_bare.stderr).unwrap();
    assert_eq!(err_bare["error"]["code"], json!("E_CONFIRMATION_REQUIRED"));

    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    assert_eq!(fs::read(restored.join(".ket/config.json")).unwrap(), cfg_before);
}

#[cfg(unix)]
#[test]
fn interactive_tty_wizard_supports_per_item_decisions_remapping_cancellation_and_drift_rejection() {
    let fx = build_backup_with_remotes_and_plugins();
    let restored = fx.tmp.path().join("restored-tty");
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
        "url": "https://bob:tty-secret-pass-999@ket.example/v1/repos/acme/app?token=tty-query-888#tty-frag-777"
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let relocated_toy = fx.tmp.path().join("tty-relocated-toy.py");
    let wrong_toy = fx.tmp.path().join("tty-wrong-toy.py");
    fs::copy(&fx.toy_plugin_path, &relocated_toy).unwrap();
    fs::write(&wrong_toy, b"#!/usr/bin/env python3\nprint('wrong')\n").unwrap();
    fs::remove_file(&fx.toy_plugin_path).unwrap();
    fs::remove_file(&fx.legacy_plugin_path).unwrap();

    let canonical_relocated = fs::canonicalize(&relocated_toy)
        .unwrap()
        .display()
        .to_string();
    let cfg_snapshot = fs::read(&cfg_path).unwrap();
    let secret_env = [("KET_REMOTE_TOKEN", "tty-env-secret-666")];

    let (cancel_rc, cancel_out) = run_ket_in_pty(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--interactive"],
        &json!([
            {"waitFor": "Decision for invalid remote 'leaked'", "send": "c\n"}
        ]),
        &secret_env,
    );
    assert_eq!(cancel_rc, 2, "{cancel_out}");
    assert!(cancel_out.contains("E_CONFIRMATION_REQUIRED"), "{cancel_out}");
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    let (reject_plan_rc, reject_plan_out) = run_ket_in_pty(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--interactive"],
        &json!([
            {"waitFor": "Decision for invalid remote 'leaked'", "send": "d\n"},
            {"waitFor": "Decision for remote 'origin'", "send": "a\n"},
            {"waitFor": "Decision for remote 'stale-nas'", "send": "d\n"},
            {"waitFor": "Decision for external plugin 'toy'", "send": "r\n"},
            {"waitFor": "New regular-file path for plugin 'toy'", "send": format!("{}\n", relocated_toy.display())},
            {"waitFor": "Decision for external plugin 'legacy'", "send": "d\n"},
            {"waitFor": "Type plan ID 'plan:", "send": "plan:000000000000000000000000\n"}
        ]),
        &secret_env,
    );
    assert_eq!(reject_plan_rc, 2, "{reject_plan_out}");
    assert!(
        reject_plan_out.contains("E_CONFIRMATION_REQUIRED"),
        "{reject_plan_out}"
    );
    assert!(
        reject_plan_out.contains(&fx.toy_plugin_path.display().to_string()),
        "{reject_plan_out}"
    );
    assert!(
        reject_plan_out.contains(&canonical_relocated),
        "{reject_plan_out}"
    );
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());
    assert_eq!(fs::read(&cfg_path).unwrap(), cfg_snapshot);

    let (drift_rc, drift_out) = run_ket_in_pty(
        &restored,
        &fx.clean_home,
        &["trust", "reanchor", "--interactive"],
        &json!([
            {"waitFor": "Decision for invalid remote 'leaked'", "send": "d\n"},
            {"waitFor": "Decision for remote 'origin'", "send": "a\n"},
            {"waitFor": "Decision for remote 'stale-nas'", "send": "d\n"},
            {"waitFor": "Decision for external plugin 'toy'", "send": "r\n"},
            {"waitFor": "New regular-file path for plugin 'toy'", "send": format!("{}\n", relocated_toy.display())},
            {"waitFor": "Decision for external plugin 'legacy'", "send": "d\n"},
            {
                "waitFor": "Type plan ID 'plan:",
                "mutateConfig": cfg_path.display().to_string(),
                "send": "__PLAN_ID__"
            }
        ]),
        &secret_env,
    );
    assert_eq!(drift_rc, 5, "{drift_out}");
    assert!(drift_out.contains("E_STALE_PLAN"), "{drift_out}");
    assert!(find_files_named(&fx.clean_home, "trust-anchor.key").is_empty());

    fs::write(&cfg_path, &cfg_snapshot).unwrap();

    let (ok_rc, ok_out) = run_ket_in_pty(
        &restored,
        &fx.clean_home,
        &[
            "actor",
            "reconnect-key",
            "--key",
            fx.exported_key_path.to_str().unwrap(),
            "--interactive",
        ],
        &json!([
            {"waitFor": "Decision for invalid remote 'leaked'", "send": "a\n"},
            {"waitFor": "Cannot approve invalid remote 'leaked'", "send": "d\n"},
            {"waitFor": "Decision for remote 'origin'", "send": "a\n"},
            {"waitFor": "Decision for remote 'stale-nas'", "send": "d\n"},
            {"waitFor": "Decision for external plugin 'toy'", "send": "a\n"},
            {"waitFor": "Cannot approve external plugin 'toy'", "send": "r\n"},
            {"waitFor": "New regular-file path for plugin 'toy'", "send": format!("{}\n", wrong_toy.display())},
            {"waitFor": "Remap rejected:", "send": "r\n"},
            {"waitFor": "New regular-file path for plugin 'toy'", "send": format!("{}\n", relocated_toy.display())},
            {"waitFor": "Decision for external plugin 'legacy'", "send": "d\n"},
            {"waitFor": "Type plan ID 'plan:", "send": "__PLAN_ID__"}
        ]),
        &secret_env,
    );
    assert_eq!(ok_rc, 0, "{ok_out}");
    assert!(ok_out.contains("remapped from"), "{ok_out}");
    assert!(ok_out.contains(&canonical_relocated), "{ok_out}");
    assert!(
        ok_out.contains(&fx.toy_plugin_path.display().to_string()),
        "{ok_out}"
    );
    for forbidden in [
        "tty-secret-pass-999",
        "tty-query-888",
        "tty-frag-777",
        "tty-env-secret-666",
    ] {
        assert!(
            !ok_out.contains(forbidden)
                && !cancel_out.contains(forbidden)
                && !reject_plan_out.contains(forbidden),
            "PTY output leaked sensitive token '{forbidden}'"
        );
    }

    assert_eq!(find_files_named(&fx.clean_home, "trust-anchor.key").len(), 1);
    let ws = KetWorkspaceServer::new_with_key_home(
        &restored,
        None,
        McpProfile::Full,
        Some(fx.clean_home.clone()),
    )
    .unwrap();
    assert_eq!(ws.remotes.len(), 1);
    assert!(ws.remotes.contains_key("origin"));
    assert_eq!(ws.external_plugins.len(), 1);
    assert_eq!(ws.external_plugins[0].id, "toy");
    assert_eq!(ws.external_plugins[0].entry_path, canonical_relocated);
    assert_eq!(ws.external_plugins[0].expected_sha512, fx.toy_plugin_sha512);
    drop(ws);

    fs::write(restored.join("pricing.py"), "def price():\n    return 55\n").unwrap();
    let land = ket_ok(&restored, &fx.clean_home, &["land", "-m", "after tty wizard"]);
    assert!(land.contains("-> F2"), "{land}");
    ket_ok(&restored, &fx.clean_home, &["fsck"]);
}
