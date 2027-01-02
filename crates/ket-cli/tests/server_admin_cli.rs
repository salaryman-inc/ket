//! End-to-end CLI tests for `ket server` admin subcommands (#173) and `ket sync --remote` (#172).

use ket_crypto::{
    ActorKeyPair, CapabilityPolicy, LmsReleaseKeyPair, OrgCapabilityPolicy, ReleaseTrustRoot,
    RepoCapabilityOverride,
};
use ket_server::{
    open_metadata_store_from_url, KetServerConfig, KetServerHandle, LocalFsObjectStore,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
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

fn run_ket(args: &[&str], envs: &[(&str, &str)]) -> Value {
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
            "ket {:?} did not return valid JSON ({e}):\n{}",
            args,
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn ket_server_admin_cli_provisions_orgs_repos_actors_policies_tokens_and_release_roots() {
    let dir = tempdir().unwrap();
    let admin_token = "ket_admin_cli_e2e_token_12345";
    let db_url = format!("sqlite://{}", dir.path().join("meta.sqlite").display());
    let ca_key = ActorKeyPair::generate("ket-cli-test-ca").unwrap();
    let cfg = KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
        metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
        ca_keys: ca_key,
        oidc_providers: vec![],
        telemetry: ket_core::TelemetryCollector::new("ket-server-cli-test"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    };
    let mut server = KetServerHandle::start(cfg).unwrap();
    let env = [
        ("KET_SERVER_URL", server.addr.as_str()),
        ("KET_SERVER_ADMIN_TOKEN", admin_token),
    ];

    let health = run_ket(&["server", "health"], &[("KET_SERVER_URL", server.addr.as_str())]);
    assert_eq!(health["ok"].as_bool(), Some(true));

    let org = run_ket(
        &[
            "server",
            "org",
            "create",
            "acme",
            "--display-name",
            "Acme Inc",
            "--allow-sync-remote",
        ],
        &env,
    );
    assert_eq!(org["orgId"], "acme");
    let shown = run_ket(&["server", "org", "show", "acme"], &env);
    assert_eq!(shown["displayName"], "Acme Inc");

    let updated_baseline = CapabilityPolicy {
        can_sync_remote: true,
        ..CapabilityPolicy::default()
    };
    let org_pol_path = dir.path().join("org-policy.json");
    fs::write(
        &org_pol_path,
        serde_json::to_vec_pretty(&OrgCapabilityPolicy::new("acme", updated_baseline)).unwrap(),
    )
    .unwrap();
    let updated_org = run_ket(
        &[
            "server",
            "org",
            "policy",
            "acme",
            "--policy-file",
            org_pol_path.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(updated_org["orgId"], "acme");

    let created_repo = run_ket(&["server", "repo", "create", "acme", "payments"], &env);
    assert_eq!(created_repo["repo"], "payments");

    let listed = run_ket(&["server", "repo", "list", "acme"], &env);
    assert_eq!(listed["repos"].as_array().unwrap().len(), 1);
    assert_eq!(listed["repos"][0]["repo"], "payments");

    let repo_override_path = dir.path().join("repo-override.json");
    fs::write(
        &repo_override_path,
        serde_json::to_vec_pretty(&RepoCapabilityOverride::default()).unwrap(),
    )
    .unwrap();
    let updated_repo = run_ket(
        &[
            "server",
            "repo",
            "policy",
            "acme",
            "payments",
            "--override-file",
            repo_override_path.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(updated_repo["repo"], "payments");

    let alice = ActorKeyPair::generate("alice").unwrap();
    let alice_key_path = dir.path().join("alice.json");
    fs::write(&alice_key_path, serde_json::to_vec_pretty(&alice).unwrap()).unwrap();

    let enrolled = run_ket(
        &[
            "server",
            "actor",
            "enroll",
            "acme",
            "payments",
            "--key-file",
            alice_key_path.to_str().unwrap(),
            "--allow-sync-remote",
        ],
        &env,
    );
    assert!(enrolled["enrolledKeys"]["alice"].as_str().is_some());

    let issued = run_ket(
        &[
            "server",
            "token",
            "issue",
            "acme",
            "payments",
            "--actor",
            "alice",
            "--write",
            "--ttl-secs",
            "3600",
        ],
        &env,
    );
    let token_id = issued["tokenId"].as_str().unwrap().to_string();
    assert!(issued["token"].as_str().is_some());

    let revoked_tok = run_ket(
        &[
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-id",
            &token_id,
        ],
        &env,
    );
    assert_eq!(revoked_tok["revoked"].as_bool(), Some(true));

    let lms = LmsReleaseKeyPair::generate("rel-root-2026").unwrap();
    let trust_root =
        ReleaseTrustRoot::active_from_public(&lms.public, 1_700_000_000, None).unwrap();
    let root_path = dir.path().join("release-root.json");
    fs::write(&root_path, serde_json::to_vec_pretty(&trust_root).unwrap()).unwrap();
    let pinned = run_ket(
        &[
            "server",
            "release-root",
            "pin",
            "acme",
            "payments",
            "--root-file",
            root_path.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(pinned["keyId"], "rel-root-2026");

    let rev_root = run_ket(
        &[
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-2026",
        ],
        &env,
    );
    assert_eq!(rev_root["status"], "revoked");

    let rev_actor = run_ket(
        &["server", "actor", "revoke", "acme", "payments", "alice"],
        &env,
    );
    assert!(rev_actor["enrolledKeys"].get("alice").is_none());

    server.stop();
}

#[test]
fn ket_server_admin_destructive_commands_enforce_plan_digests_and_redact_secrets() {
    let dir = tempdir().unwrap();
    let admin_token = "ket_admin_plan_e2e_secret_000111";
    let db_url = format!("sqlite://{}", dir.path().join("meta.sqlite").display());
    let ca_key = ActorKeyPair::generate("ket-cli-plan-ca").unwrap();
    let cfg = KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
        metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
        ca_keys: ca_key,
        oidc_providers: vec![],
        telemetry: ket_core::TelemetryCollector::new("ket-server-plan-cli-test"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    };
    let mut server = KetServerHandle::start(cfg).unwrap();
    let env = [
        ("KET_SERVER_URL", server.addr.as_str()),
        ("KET_SERVER_ADMIN_TOKEN", admin_token),
    ];

    run_ket(
        &["server", "org", "create", "acme", "--allow-sync-remote"],
        &env,
    );
    run_ket(&["server", "repo", "create", "acme", "payments"], &env);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let alice_key_path = dir.path().join("alice.json");
    fs::write(&alice_key_path, serde_json::to_vec_pretty(&alice).unwrap()).unwrap();
    run_ket(
        &[
            "server",
            "actor",
            "enroll",
            "acme",
            "payments",
            "--key-file",
            alice_key_path.to_str().unwrap(),
            "--allow-sync-remote",
        ],
        &env,
    );

    let issued = run_ket(
        &[
            "server",
            "token",
            "issue",
            "acme",
            "payments",
            "--actor",
            "alice",
            "--write",
            "--ttl-secs",
            "3600",
        ],
        &env,
    );
    let token_id = issued["tokenId"].as_str().unwrap().to_string();
    let token_secret = issued["token"].as_str().unwrap().to_string();

    let lms = LmsReleaseKeyPair::generate("rel-root-plan-2026").unwrap();
    let trust_root =
        ReleaseTrustRoot::active_from_public(&lms.public, 1_700_000_000, None).unwrap();
    let root_path = dir.path().join("release-root.json");
    fs::write(&root_path, serde_json::to_vec_pretty(&trust_root).unwrap()).unwrap();
    run_ket(
        &[
            "server",
            "release-root",
            "pin",
            "acme",
            "payments",
            "--root-file",
            root_path.to_str().unwrap(),
        ],
        &env,
    );

    let tok_dry_id = run_ket(
        &[
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-id",
            &token_id,
            "--dry-run",
        ],
        &env,
    );
    let tok_dry_val_out = run_ket_raw(
        &[
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-value",
            &token_secret,
            "--dry-run",
        ],
        &env,
    );
    assert!(tok_dry_val_out.status.success());
    let tok_dry_val_stdout = String::from_utf8_lossy(&tok_dry_val_out.stdout);
    assert!(
        !tok_dry_val_stdout.contains(&token_secret),
        "raw token value must never be echoed in dry-run preview or nextSteps"
    );
    let tok_dry_val: Value = serde_json::from_str(&tok_dry_val_stdout).unwrap();
    let stale_tok_plan = tok_dry_id["planId"].as_str().unwrap().to_string();
    assert_eq!(stale_tok_plan, tok_dry_val["planId"].as_str().unwrap());
    assert!(tok_dry_val["nextSteps"][0]
        .as_str()
        .unwrap()
        .contains(&format!("--token-id {token_id} --plan {stale_tok_plan}")));

    let actor_dry = run_ket(
        &[
            "server",
            "actor",
            "revoke",
            "acme",
            "payments",
            "alice",
            "--dry-run",
        ],
        &env,
    );
    let stale_actor_plan = actor_dry["planId"].as_str().unwrap().to_string();
    assert_eq!(actor_dry["dryRun"], true);
    assert_eq!(actor_dry["activeTokenCount"], 1);

    let root_dry = run_ket(
        &[
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-plan-2026",
            "--dry-run",
        ],
        &env,
    );
    let stale_root_plan = root_dry["planId"].as_str().unwrap().to_string();
    assert_eq!(root_dry["dryRun"], true);

    let bob = ActorKeyPair::generate("bob").unwrap();
    let bob_key_path = dir.path().join("bob.json");
    fs::write(&bob_key_path, serde_json::to_vec_pretty(&bob).unwrap()).unwrap();
    run_ket(
        &[
            "server",
            "actor",
            "enroll",
            "acme",
            "payments",
            "--key-file",
            bob_key_path.to_str().unwrap(),
        ],
        &env,
    );

    let stale_tok_out = run_ket_raw(
        &[
            "--json",
            "server",
            "token",
            "revoke",
            "--token",
            admin_token,
            "acme",
            "payments",
            "--token-value",
            &token_secret,
            "--plan",
            &stale_tok_plan,
        ],
        &[("KET_SERVER_URL", server.addr.as_str())],
    );
    assert_eq!(stale_tok_out.status.code(), Some(5));
    assert!(stale_tok_out.stdout.is_empty());
    let stale_tok_stderr = String::from_utf8_lossy(&stale_tok_out.stderr);
    assert!(!stale_tok_stderr.contains(&token_secret));
    assert!(!stale_tok_stderr.contains(admin_token));
    let stale_tok_err: Value = serde_json::from_str(&stale_tok_stderr).unwrap();
    assert_eq!(stale_tok_err["error"]["code"], "E_STALE_PLAN");
    assert_eq!(stale_tok_err["error"]["exitCode"], 5);

    let stale_actor_out = run_ket_raw(
        &[
            "--json",
            "server",
            "actor",
            "revoke",
            "acme",
            "payments",
            "alice",
            "--plan",
            &stale_actor_plan,
        ],
        &env,
    );
    assert_eq!(stale_actor_out.status.code(), Some(5));
    let stale_actor_err: Value = serde_json::from_slice(&stale_actor_out.stderr).unwrap();
    assert_eq!(stale_actor_err["error"]["code"], "E_STALE_PLAN");

    let stale_root_out = run_ket_raw(
        &[
            "--json",
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-plan-2026",
            "--plan",
            &stale_root_plan,
        ],
        &env,
    );
    assert_eq!(stale_root_out.status.code(), Some(5));
    let stale_root_err: Value = serde_json::from_slice(&stale_root_out.stderr).unwrap();
    assert_eq!(stale_root_err["error"]["code"], "E_STALE_PLAN");

    let fresh_tok_plan = run_ket(
        &[
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-id",
            &token_id,
            "--dry-run",
        ],
        &env,
    )["planId"]
        .as_str()
        .unwrap()
        .to_string();
    let rev_tok = run_ket(
        &[
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-id",
            &token_id,
            "--plan",
            &fresh_tok_plan,
        ],
        &env,
    );
    assert_eq!(rev_tok["revoked"], true);
    assert_eq!(rev_tok["planId"], fresh_tok_plan);
    let replay_tok = run_ket_raw(
        &[
            "--json",
            "server",
            "token",
            "revoke",
            "acme",
            "payments",
            "--token-id",
            &token_id,
            "--plan",
            &fresh_tok_plan,
        ],
        &env,
    );
    assert_eq!(replay_tok.status.code(), Some(5));

    let fresh_root_plan = run_ket(
        &[
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-plan-2026",
            "--dry-run",
        ],
        &env,
    )["planId"]
        .as_str()
        .unwrap()
        .to_string();
    let rev_root = run_ket(
        &[
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-plan-2026",
            "--plan",
            &fresh_root_plan,
        ],
        &env,
    );
    assert_eq!(rev_root["status"], "revoked");
    assert_eq!(rev_root["planId"], fresh_root_plan);
    let replay_root = run_ket_raw(
        &[
            "--json",
            "server",
            "release-root",
            "revoke",
            "acme",
            "payments",
            "rel-root-plan-2026",
            "--plan",
            &fresh_root_plan,
        ],
        &env,
    );
    assert_eq!(replay_root.status.code(), Some(5));

    let fresh_actor_plan = run_ket(
        &[
            "server",
            "actor",
            "revoke",
            "acme",
            "payments",
            "alice",
            "--dry-run",
        ],
        &env,
    )["planId"]
        .as_str()
        .unwrap()
        .to_string();
    let rev_actor = run_ket(
        &[
            "server",
            "actor",
            "revoke",
            "acme",
            "payments",
            "alice",
            "--plan",
            &fresh_actor_plan,
        ],
        &env,
    );
    assert!(rev_actor["enrolledKeys"].get("alice").is_none());
    assert_eq!(rev_actor["planId"], fresh_actor_plan);
    let replay_actor = run_ket_raw(
        &[
            "--json",
            "server",
            "actor",
            "revoke",
            "acme",
            "payments",
            "alice",
            "--plan",
            &fresh_actor_plan,
        ],
        &env,
    );
    assert_eq!(replay_actor.status.code(), Some(5));
    let replay_actor_err: Value = serde_json::from_slice(&replay_actor.stderr).unwrap();
    assert_eq!(replay_actor_err["error"]["code"], "E_STALE_PLAN");

    server.stop();
}

#[test]
fn ket_server_cli_supports_plan_bound_org_repo_policy_retention_and_ca_revoke() {
    let dir = tempdir().unwrap();
    let admin_token = "ket_admin_cli_488_secret_777";
    let db_url = format!("sqlite://{}", dir.path().join("meta-488.sqlite").display());
    let ca_key = ActorKeyPair::generate("ket-cli-488-ca").unwrap();
    let cfg = KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
        metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
        ca_keys: ca_key,
        oidc_providers: vec![],
        telemetry: ket_core::TelemetryCollector::new("ket-server-cli-488-test"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    };
    let mut server = KetServerHandle::start(cfg).unwrap();
    let env = [
        ("KET_SERVER_URL", server.addr.as_str()),
        ("KET_SERVER_ADMIN_TOKEN", admin_token),
    ];

    let created_org = run_ket(
        &[
            "server",
            "org",
            "create",
            "acme",
            "--display-name",
            "Acme Corp",
            "--allow-sync-remote",
        ],
        &env,
    );
    assert_eq!(created_org["version"], 0);
    let _ = run_ket(&["server", "repo", "create", "acme", "payments"], &env);

    let mut next_org_policy = OrgCapabilityPolicy::new(
        "acme",
        CapabilityPolicy {
            can_sync_remote: true,
            ..CapabilityPolicy::default()
        },
    );
    next_org_policy.max_cert_ttl_secs = 900;
    let org_pol_path = dir.path().join("org-policy-v1.json");
    fs::write(
        &org_pol_path,
        serde_json::to_vec_pretty(&next_org_policy).unwrap(),
    )
    .unwrap();
    let org_pol_preview = run_ket(
        &[
            "server",
            "org",
            "policy",
            "acme",
            "--policy-file",
            org_pol_path.to_str().unwrap(),
            "--dry-run",
        ],
        &env,
    );
    let org_pol_plan = org_pol_preview["planId"].as_str().unwrap().to_string();
    assert!(org_pol_plan.starts_with("plan:"));
    assert_eq!(org_pol_preview["dryRun"], true);
    assert!(org_pol_preview["nextSteps"][0]
        .as_str()
        .unwrap()
        .contains(&format!("--plan {org_pol_plan}")));

    let org_pol_applied = run_ket(
        &[
            "server",
            "org",
            "policy",
            "acme",
            "--policy-file",
            org_pol_path.to_str().unwrap(),
            "--plan",
            &org_pol_plan,
        ],
        &env,
    );
    assert_eq!(org_pol_applied["version"], 1);
    assert_eq!(org_pol_applied["planId"], org_pol_plan);

    let org_pol_replay = run_ket_raw(
        &[
            "--json",
            "server",
            "org",
            "policy",
            "acme",
            "--policy-file",
            org_pol_path.to_str().unwrap(),
            "--plan",
            &org_pol_plan,
        ],
        &env,
    );
    assert_eq!(org_pol_replay.status.code(), Some(5));
    let org_pol_replay_err: Value = serde_json::from_slice(&org_pol_replay.stderr).unwrap();
    assert_eq!(org_pol_replay_err["error"]["code"], "E_STALE_PLAN");

    let empty_org_ret_dry = run_ket_raw(
        &["--json", "server", "org", "retention", "acme", "--dry-run"],
        &env,
    );
    assert_eq!(empty_org_ret_dry.status.code(), Some(2));

    let org_ret_preview = run_ket(
        &[
            "server",
            "org",
            "retention",
            "acme",
            "--max-storage-bytes",
            "100000",
            "--gc-grace-secs",
            "600",
            "--dry-run",
        ],
        &env,
    );
    let org_ret_plan = org_ret_preview["planId"].as_str().unwrap().to_string();
    assert!(org_ret_preview["nextSteps"][0]
        .as_str()
        .unwrap()
        .contains("--max-storage-bytes 100000"));
    let org_ret_applied = run_ket(
        &[
            "server",
            "org",
            "retention",
            "acme",
            "--max-storage-bytes",
            "100000",
            "--gc-grace-secs",
            "600",
            "--plan",
            &org_ret_plan,
        ],
        &env,
    );
    assert_eq!(org_ret_applied["version"], 2);
    assert_eq!(org_ret_applied["planId"], org_ret_plan);
    let org_ret_replay = run_ket_raw(
        &[
            "--json",
            "server",
            "org",
            "retention",
            "acme",
            "--max-storage-bytes",
            "100000",
            "--gc-grace-secs",
            "600",
            "--plan",
            &org_ret_plan,
        ],
        &env,
    );
    assert_eq!(org_ret_replay.status.code(), Some(5));
    let org_ret_replay_err: Value = serde_json::from_slice(&org_ret_replay.stderr).unwrap();
    assert_eq!(org_ret_replay_err["error"]["code"], "E_STALE_PLAN");

    let repo_override = RepoCapabilityOverride {
        require_approval: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let repo_ov_path = dir.path().join("repo-override.json");
    fs::write(
        &repo_ov_path,
        serde_json::to_vec_pretty(&repo_override).unwrap(),
    )
    .unwrap();
    let repo_pol_preview = run_ket(
        &[
            "server",
            "repo",
            "policy",
            "acme",
            "payments",
            "--override-file",
            repo_ov_path.to_str().unwrap(),
            "--dry-run",
        ],
        &env,
    );
    let repo_pol_plan = repo_pol_preview["planId"].as_str().unwrap().to_string();
    let repo_pol_applied = run_ket(
        &[
            "server",
            "repo",
            "policy",
            "acme",
            "payments",
            "--override-file",
            repo_ov_path.to_str().unwrap(),
            "--plan",
            &repo_pol_plan,
        ],
        &env,
    );
    assert_eq!(repo_pol_applied["planId"], repo_pol_plan);
    let repo_pol_replay = run_ket_raw(
        &[
            "--json",
            "server",
            "repo",
            "policy",
            "acme",
            "payments",
            "--override-file",
            repo_ov_path.to_str().unwrap(),
            "--plan",
            &repo_pol_plan,
        ],
        &env,
    );
    assert_eq!(repo_pol_replay.status.code(), Some(5));

    let empty_repo_ret_plan = run_ket_raw(
        &[
            "--json",
            "server",
            "repo",
            "retention",
            "acme",
            "payments",
            "--plan",
            "plan:000000000000000000000000",
        ],
        &env,
    );
    assert_eq!(empty_repo_ret_plan.status.code(), Some(2));

    let repo_ret_preview = run_ket(
        &[
            "server",
            "repo",
            "retention",
            "acme",
            "payments",
            "--max-storage-bytes",
            "50000",
            "--gc-grace-secs",
            "180",
            "--dry-run",
        ],
        &env,
    );
    let repo_ret_plan = repo_ret_preview["planId"].as_str().unwrap().to_string();
    let repo_ret_applied = run_ket(
        &[
            "server",
            "repo",
            "retention",
            "acme",
            "payments",
            "--max-storage-bytes",
            "50000",
            "--gc-grace-secs",
            "180",
            "--plan",
            &repo_ret_plan,
        ],
        &env,
    );
    assert_eq!(repo_ret_applied["planId"], repo_ret_plan);
    let repo_ret_replay = run_ket_raw(
        &[
            "--json",
            "server",
            "repo",
            "retention",
            "acme",
            "payments",
            "--max-storage-bytes",
            "50000",
            "--gc-grace-secs",
            "180",
            "--plan",
            &repo_ret_plan,
        ],
        &env,
    );
    assert_eq!(repo_ret_replay.status.code(), Some(5));

    let ca_preview = run_ket(
        &[
            "server",
            "ca",
            "revoke",
            "cert-cli-488",
            "--actor-id",
            "ci-bot",
            "--org",
            "acme",
            "--reason",
            "key_compromise",
            "--dry-run",
        ],
        &env,
    );
    let ca_plan = ca_preview["planId"].as_str().unwrap().to_string();
    assert!(ca_plan.starts_with("plan:"));
    assert_eq!(ca_preview["dryRun"], true);
    assert_eq!(ca_preview["certId"], "cert-cli-488");
    assert!(ca_preview["nextSteps"][0]
        .as_str()
        .unwrap()
        .contains(&format!("--plan {ca_plan}")));

    let ca_widened = run_ket_raw(
        &[
            "--json",
            "server",
            "ca",
            "revoke",
            "cert-cli-488",
            "--actor-id",
            "ci-bot",
            "--org",
            "acme",
            "--reason",
            "key_compromise",
            "--excise-history",
            "--plan",
            &ca_plan,
        ],
        &env,
    );
    assert_eq!(ca_widened.status.code(), Some(5));
    let ca_widened_err: Value = serde_json::from_slice(&ca_widened.stderr).unwrap();
    assert_eq!(ca_widened_err["error"]["code"], "E_STALE_PLAN");

    let ca_applied = run_ket(
        &[
            "server",
            "ca",
            "revoke",
            "cert-cli-488",
            "--actor-id",
            "ci-bot",
            "--org",
            "acme",
            "--reason",
            "key_compromise",
            "--plan",
            &ca_plan,
        ],
        &env,
    );
    assert_eq!(ca_applied["planId"], ca_plan);
    assert!(ca_applied["sequence"].as_u64().unwrap() >= 2);

    let ca_replay = run_ket_raw(
        &[
            "--json",
            "server",
            "ca",
            "revoke",
            "cert-cli-488",
            "--actor-id",
            "ci-bot",
            "--org",
            "acme",
            "--reason",
            "key_compromise",
            "--plan",
            &ca_plan,
        ],
        &env,
    );
    assert_eq!(ca_replay.status.code(), Some(5));
    let ca_replay_err: Value = serde_json::from_slice(&ca_replay.stderr).unwrap();
    assert_eq!(ca_replay_err["error"]["code"], "E_STALE_PLAN");

    server.stop();
}
