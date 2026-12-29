use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_server::{KetServerConfig, KetServerHandle};
use std::process::Command;
#[test]
fn hosted_advisory_status() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("work");
    std::fs::create_dir(&root).unwrap();
    let server = KetServerHandle::start(
        KetServerConfig::local(tmp.path().join("server"), "127.0.0.1:0", "test-admin").unwrap(),
    )
    .unwrap();
    server
        .manager
        .create_or_update_org(
            "org",
            "Org",
            OrgCapabilityPolicy::new("org", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo(
            "org",
            "app",
            RepoCapabilityOverride {
                advisory_lease_globs: vec!["**/*.blend".into()],
                ..Default::default()
            },
        )
        .unwrap();
    let token = server
        .manager
        .issue_tenant_token("org", "app", "artist", true)
        .unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(&root)
            .env("KET_HOME", tmp.path().join("home"))
            .env("KET_REMOTE_TOKEN", &token)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["init", "--actor", "artist"]);
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join(".ket/config.json")).unwrap()).unwrap();
    server
        .manager
        .enroll_repo_actor(
            "org",
            "app",
            "artist",
            config["publicKeys"]["artist"].as_str().unwrap(),
            None,
        )
        .unwrap();
    run(&[
        "remote",
        "add",
        "origin",
        &format!("{}/v1/repos/org/app", server.addr),
    ]);
    run(&["lease", "acquire", "art/model.blend"]);
    assert!(run(&["lease", "list"]).contains("artist"));
    assert!(run(&["status"]).contains("art/model.blend"));
    assert!(run(&["status", "--json"]).contains("artist"));
    run(&["lease", "release", "art/model.blend"]);
    assert!(!run(&["status"]).contains("art/model.blend"));
}
