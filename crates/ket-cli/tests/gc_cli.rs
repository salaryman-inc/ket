//! End-to-end CLI tests for `ket gc`, `ket server gc`, and `ket server org/repo retention`.

use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_lang::sha512_hex;
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn run_ket_json(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let mut cmd = Command::new(ket_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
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
        ],
        &envs,
    );
    assert_eq!(srv_sweep["dryRun"], false);
    assert_eq!(srv_sweep["sweptObjects"], 1);
    assert_eq!(
        srv_sweep["shreddedScopes"][0]["scopeId"],
        "secrets/retired-ephemeral"
    );

    handle.stop();
}
