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
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn run_ket(args: &[&str], envs: &[(&str, &str)]) -> Value {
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

    // 1. Health check (unauthenticated)
    let health = run_ket(&["server", "health"], &[("KET_SERVER_URL", server.addr.as_str())]);
    assert_eq!(health["ok"].as_bool(), Some(true));

    // 2. Create & show org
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

    // 3. Update org policy from file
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

    // 4. Create, list, and update repo policy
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

    // 5. Enroll actor from key file (public key only transmitted), then revoke actor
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

    // 6. Issue and revoke repo token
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

    // 7. Pin and revoke release trust root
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

    // 8. Revoke enrolled actor
    let rev_actor = run_ket(
        &["server", "actor", "revoke", "acme", "payments", "alice"],
        &env,
    );
    assert!(rev_actor["enrolledKeys"].get("alice").is_none());

    server.stop();
}
