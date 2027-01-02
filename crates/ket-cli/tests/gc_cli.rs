//! End-to-end CLI tests for `ket gc`, `ket server gc`, and `ket server org/repo retention`.

use ket_crypto::{
    ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, KeyRegistry, KeyringManifest,
    OrgCapabilityPolicy, RepoCapabilityOverride,
};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_lang::sha512_hex;
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn run_ket_raw(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(ket_bin());
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_ket_json(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let output = run_ket_raw(args, envs);
    assert!(
        output.status.success(),
        "ket {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "ket {:?} returned non-JSON ({e}):\n{}",
            args,
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn ket_gc_and_ket_server_gc_cli_subcommands_work_end_to_end() {
    let ws_dir = tempdir().unwrap();
    let key_home = tempdir().unwrap();
    init_ket_workspace_in(ws_dir.path(), "dev", Some(key_home.path())).unwrap();
    fs::write(ws_dir.path().join("app.ts"), "export const v = 1;\n").unwrap();
    let ws = KetWorkspaceServer::new(ws_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let orphan_bytes = vec![0xABu8; 4096];
    let orphan_hash = sha512_hex(&orphan_bytes);
    ws.object_store
        .chunk_store()
        .put_chunk(&orphan_hash, &orphan_bytes)
        .unwrap();
    drop(ws);

    let root_str = ws_dir.path().to_str().unwrap();
    let dry = run_ket_json(&["gc", root_str, "--dry-run", "--json"], &[]);
    assert_eq!(dry["dryRun"], true);
    assert_eq!(dry["reclaimable"]["orphanedChunks"]["objects"], 1);
    assert_eq!(dry["sweptObjects"], 0);

    let swept = run_ket_json(&["gc", root_str, "--grace-secs", "0", "--json"], &[]);
    assert_eq!(swept["dryRun"], false);
    assert_eq!(swept["sweptObjects"], 1);
    assert_eq!(swept["swept"]["orphanedChunks"]["bytes"], 4096);

    let srv_dir = tempdir().unwrap();
    let admin_token = "ket_admin_gc_cli_test";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let mut handle = KetServerHandle::start(cfg).unwrap();
    let dev_key = ActorKeyPair::generate("dev").unwrap();
    handle
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    handle
        .manager
        .create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();
    handle
        .manager
        .enroll_repo_actor(
            "acme",
            "app",
            "dev",
            &dev_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();

    let srv_orphan = vec![0xCDu8; 2048];
    let srv_orphan_key = format!("chunk-{}.bin", sha512_hex(&srv_orphan));
    handle
        .manager
        .objects
        .put_object("acme/app", &srv_orphan_key, &srv_orphan)
        .unwrap();

    let envs = [
        ("KET_SERVER_URL", handle.addr.as_str()),
        ("KET_SERVER_ADMIN_TOKEN", admin_token),
    ];

    let org_ret = run_ket_json(
        &[
            "server",
            "org",
            "retention",
            "acme",
            "--max-storage-bytes",
            "100000",
            "--gc-grace-secs",
            "30",
        ],
        &envs,
    );
    assert_eq!(org_ret["retentionPolicy"]["maxStorageBytes"], 100_000);
    assert_eq!(org_ret["retentionPolicy"]["gcGraceSecs"], 30);

    let repo_ret = run_ket_json(
        &[
            "server",
            "repo",
            "retention",
            "acme",
            "app",
            "--max-storage-bytes",
            "50000",
        ],
        &envs,
    );
    assert_eq!(repo_ret["effectivePolicy"]["maxStorageBytes"], 50_000);

    let srv_dry = run_ket_json(&["server", "gc", "acme", "app", "--dry-run"], &envs);
    assert_eq!(srv_dry["dryRun"], true);
    assert_eq!(srv_dry["reclaimable"]["orphanedChunks"]["objects"], 1);
    assert_eq!(srv_dry["sweptObjects"], 0);
    assert!(srv_dry["planId"]
        .as_str()
        .is_some_and(|p| p.starts_with("plan:")));

    let srv_shred_dry = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/retired-ephemeral",
            "--reason",
            "incident cleanup",
            "--dry-run",
        ],
        &envs,
    );
    let shred_plan = srv_shred_dry["planId"].as_str().unwrap().to_string();
    assert!(shred_plan.starts_with("plan:"));

    let srv_sweep = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/retired-ephemeral",
            "--reason",
            "incident cleanup",
            "--plan",
            &shred_plan,
        ],
        &envs,
    );
    assert_eq!(srv_sweep["dryRun"], false);
    assert_eq!(srv_sweep["planId"], shred_plan);
    assert_eq!(srv_sweep["sweptObjects"], 1);
    assert_eq!(
        srv_sweep["shreddedScopes"][0]["scopeId"],
        "secrets/retired-ephemeral"
    );

    handle.stop();
}

#[test]
fn ket_server_gc_shred_scope_requires_plan_and_rejects_stale_plan_atomically() {
    let srv_dir = tempdir().unwrap();
    let admin_token = "ket_admin_gc_plan_secret_token_999";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let mut handle = KetServerHandle::start(cfg).unwrap();
    let dev_key = ActorKeyPair::generate("dev").unwrap();
    let dev_enc = ActorEncryptionKeyPair::generate_bound(&dev_key).unwrap();
    handle
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    handle
        .manager
        .create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();
    handle
        .manager
        .enroll_repo_actor(
            "acme",
            "app",
            "dev",
            &dev_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();

    let mut reg = KeyRegistry::default();
    reg.register_public_key("dev", &dev_key.public_key_b64);
    let mut keyring = KeyringManifest::new("ket-tenant-v1:acme/app", 1_900_000_000);
    keyring
        .register_encryption_key(&dev_enc.public_only(), &dev_key.public_only())
        .unwrap();
    keyring
        .create_or_rotate_scope(
            "secrets/ephemeral-ci",
            &["dev".to_string()],
            vec![],
            "dev",
            1_900_000_000,
            &reg,
        )
        .unwrap();
    keyring.sign(&dev_key).unwrap();
    handle
        .manager
        .objects
        .put_object(
            "acme/app",
            "keyring.json",
            &serde_json::to_vec(&keyring).unwrap(),
        )
        .unwrap();

    let orphan_one = vec![0xE1u8; 1024];
    let orphan_one_key = format!("chunk-{}.bin", sha512_hex(&orphan_one));
    handle
        .manager
        .objects
        .put_object("acme/app", &orphan_one_key, &orphan_one)
        .unwrap();

    let envs = [
        ("KET_SERVER_URL", handle.addr.as_str()),
        ("KET_SERVER_ADMIN_TOKEN", admin_token),
    ];

    let unconfirmed = run_ket_raw(
        &[
            "--json",
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
        ],
        &envs,
    );
    assert_eq!(unconfirmed.status.code(), Some(2));
    assert!(unconfirmed.stdout.is_empty());
    let unconfirmed_err: Value = serde_json::from_slice(&unconfirmed.stderr).unwrap();
    assert_eq!(unconfirmed_err["error"]["code"], "E_CONFIRMATION_REQUIRED");
    assert_eq!(unconfirmed_err["error"]["exitCode"], 2);
    assert!(!String::from_utf8_lossy(&unconfirmed.stderr).contains(admin_token));
    assert!(handle
        .manager
        .objects
        .has_object("acme/app", &orphan_one_key)
        .unwrap());

    let non_tty_interactive = run_ket_raw(
        &[
            "--json",
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--interactive",
        ],
        &envs,
    );
    assert_eq!(non_tty_interactive.status.code(), Some(2));
    let interactive_err: Value = serde_json::from_slice(&non_tty_interactive.stderr).unwrap();
    assert_eq!(interactive_err["error"]["code"], "E_INTERACTIVE_REQUIRED");

    let preview_a = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--dry-run",
        ],
        &envs,
    );
    let preview_b = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--dry-run",
        ],
        &envs,
    );
    let stale_plan = preview_a["planId"].as_str().unwrap().to_string();
    assert_eq!(stale_plan, preview_b["planId"].as_str().unwrap());
    assert!(preview_a["nextSteps"][0]
        .as_str()
        .unwrap()
        .contains(&format!("--plan {stale_plan}")));

    let orphan_two = vec![0xE2u8; 512];
    let orphan_two_key = format!("chunk-{}.bin", sha512_hex(&orphan_two));
    handle
        .manager
        .objects
        .put_object("acme/app", &orphan_two_key, &orphan_two)
        .unwrap();

    let stale_run = run_ket_raw(
        &[
            "--json",
            "server",
            "gc",
            "--token",
            admin_token,
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--plan",
            &stale_plan,
        ],
        &[("KET_SERVER_URL", handle.addr.as_str())],
    );
    assert_eq!(stale_run.status.code(), Some(5));
    assert!(stale_run.stdout.is_empty());
    let stale_stderr = String::from_utf8_lossy(&stale_run.stderr);
    assert!(!stale_stderr.contains(admin_token));
    let stale_err: Value = serde_json::from_str(&stale_stderr).unwrap();
    assert_eq!(stale_err["error"]["code"], "E_STALE_PLAN");
    assert_eq!(stale_err["error"]["exitCode"], 5);
    assert_eq!(stale_err["error"]["details"]["suppliedPlanId"], stale_plan);
    assert!(handle
        .manager
        .objects
        .has_object("acme/app", &orphan_one_key)
        .unwrap());
    let kr_before: KeyringManifest = serde_json::from_slice(
        &handle
            .manager
            .objects
            .get_object("acme/app", "keyring.json")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(!kr_before.is_scope_shredded("secrets/ephemeral-ci"));

    let refreshed = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--dry-run",
        ],
        &envs,
    );
    let fresh_plan = refreshed["planId"].as_str().unwrap().to_string();
    assert_ne!(fresh_plan, stale_plan);

    let applied = run_ket_json(
        &[
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--plan",
            &fresh_plan,
        ],
        &envs,
    );
    assert_eq!(applied["dryRun"], false);
    assert_eq!(applied["planId"], fresh_plan);
    assert_eq!(applied["sweptObjects"], 2);
    assert_eq!(
        applied["shreddedScopes"][0]["scopeId"],
        "secrets/ephemeral-ci"
    );
    let kr_after: KeyringManifest = serde_json::from_slice(
        &handle
            .manager
            .objects
            .get_object("acme/app", "keyring.json")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(kr_after.is_scope_shredded("secrets/ephemeral-ci"));

    let replay = run_ket_raw(
        &[
            "--json",
            "server",
            "gc",
            "acme",
            "app",
            "--grace-secs",
            "0",
            "--shred-scope",
            "secrets/ephemeral-ci",
            "--plan",
            &fresh_plan,
        ],
        &envs,
    );
    assert_eq!(replay.status.code(), Some(5));
    let replay_err: Value = serde_json::from_slice(&replay.stderr).unwrap();
    assert_eq!(replay_err["error"]["code"], "E_STALE_PLAN");

    handle.stop();
}
