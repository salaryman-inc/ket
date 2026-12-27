//! CLI integration test for `ket push` / `ket pull` over HTTP(S) against a live `ket-server`
//! and `ket provenance export` / `ket provenance verify`.

use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_server::{KetServerConfig, KetServerHandle};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

fn run_ket(args: &[&str], ket_home: &Path) -> String {
    let out = Command::new(ket_bin())
        .args(args)
        .env("KET_HOME", ket_home)
        .output()
        .expect("run ket cli");
    assert!(
        out.status.success(),
        "ket {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn cli_push_pull_and_provenance_export_against_hosted_ket_server() {
    let srv_dir = tempdir().unwrap();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "cli-admin").unwrap();
    let mut server = KetServerHandle::start(cfg).unwrap();

    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "cli-app", RepoCapabilityOverride::default())
        .unwrap();
    let token = server
        .manager
        .issue_tenant_token("acme", "cli-app", "dev-cli", true)
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/cli-app", server.addr);

    let client_a = tempdir().unwrap();
    let proj_a = client_a.path().join("app");
    let home_a = client_a.path().join("home");
    fs::create_dir_all(&proj_a).unwrap();
    fs::write(
        proj_a.join("calc.py"),
        "def compute(x):\n    return x + 1\n",
    )
    .unwrap();

    run_ket(
        &["init", proj_a.to_str().unwrap(), "--actor", "dev-cli"],
        &home_a,
    );
    let cfg_a: serde_json::Value =
        serde_json::from_slice(&fs::read(proj_a.join(".ket/config.json")).unwrap()).unwrap();
    let dev_cli_pk = cfg_a["publicKeys"]["dev-cli"]
        .as_str()
        .unwrap()
        .to_string();
    server
        .manager
        .enroll_repo_actor("acme", "cli-app", "dev-cli", &dev_cli_pk, None)
        .unwrap();
    let dev_cli_pub_path = client_a.path().join("dev-cli-pub.json");
    fs::write(
        &dev_cli_pub_path,
        serde_json::to_vec_pretty(&ket_crypto::ActorKeyPair {
            actor_id: "dev-cli".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: dev_cli_pk,
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        proj_a.join("calc.py"),
        "def compute(x):\n    return x + 42\n",
    )
    .unwrap();
    run_ket(
        &[
            "land",
            proj_a.to_str().unwrap(),
            "-m",
            "Update compute constant",
            "--unsafe-unsandboxed-witnesses",
        ],
        &home_a,
    );

    let push_out = run_ket(
        &[
            "push",
            proj_a.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
        ],
        &home_a,
    );
    let push_json: serde_json::Value = serde_json::from_str(push_out.trim()).unwrap();
    assert_eq!(push_json["frontier"], "F1");
    assert_eq!(push_json["new_entries"], 1);

    let client_b = tempdir().unwrap();
    let proj_b = client_b.path().join("app");
    let home_b = client_b.path().join("home");
    fs::create_dir_all(&proj_b).unwrap();
    let tofu_pull = Command::new(ket_bin())
        .args([
            "pull",
            proj_b.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
        ])
        .env("KET_HOME", &home_b)
        .output()
        .expect("run untrusted ket pull");
    assert!(
        !tofu_pull.status.success(),
        "expected TOFU pull without trusted key or CA to fail closed"
    );

    let pull_out = run_ket(
        &[
            "pull",
            proj_b.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
            "--trusted-key",
            dev_cli_pub_path.to_str().unwrap(),
        ],
        &home_b,
    );
    let pull_json: serde_json::Value = serde_json::from_str(pull_out.trim()).unwrap();
    assert_eq!(pull_json["frontier"], "F1");
    assert_eq!(pull_json["new_entries"], 1);

    let bundle_path = client_a.path().join("slsa-bundle.json");
    run_ket(
        &[
            "provenance",
            "export",
            "--remote",
            &remote_url,
            "--token",
            &token,
            "--out",
            bundle_path.to_str().unwrap(),
        ],
        &home_a,
    );
    assert!(bundle_path.is_file());

    let outside_dir = tempdir().unwrap();
    let fail_outside = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            outside_dir.path().to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify outside repo");
    assert!(
        !fail_outside.status.success(),
        "expected provenance verify outside repo without trusted keys to fail closed"
    );
    assert!(
        !outside_dir.path().join(".ket").exists(),
        "provenance verify must not initialize .ket in an uninitialized directory"
    );

    let fail_untrusted_ca = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify without server CA key");
    assert!(
        !fail_untrusted_ca.status.success(),
        "expected provenance verify without trusted server CA key to fail closed"
    );

    let ca_key_path = client_a.path().join("server-ca-pub.json");
    fs::write(
        &ca_key_path,
        serde_json::to_vec_pretty(&server.manager.ca.ca_public_key()).unwrap(),
    )
    .unwrap();
    let verify_out = run_ket(
        &[
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
            "--trusted-key",
            ca_key_path.to_str().unwrap(),
        ],
        &home_a,
    );
    let verify_json: serde_json::Value = serde_json::from_str(verify_out.trim()).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["auditChainValid"], true);
    assert_eq!(verify_json["auditSignaturesVerified"], true);
    assert_eq!(verify_json["statementSignatureVerified"], true);
    assert_eq!(verify_json["tipAttestationVerified"], true);
    assert_eq!(verify_json["checkedAuditEntries"], 1);

    let local_bundle_path = client_a.path().join("local-slsa-bundle.json");
    run_ket(
        &[
            "provenance",
            "export",
            proj_a.to_str().unwrap(),
            "--out",
            local_bundle_path.to_str().unwrap(),
        ],
        &home_a,
    );
    let local_verify_out = run_ket(
        &[
            "provenance",
            "verify",
            local_bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ],
        &home_a,
    );
    let local_verify_json: serde_json::Value =
        serde_json::from_str(local_verify_out.trim()).unwrap();
    assert_eq!(local_verify_json["ok"], true);
    assert_eq!(local_verify_json["auditChainValid"], true);
    assert_eq!(local_verify_json["auditSignaturesVerified"], true);
    assert_eq!(local_verify_json["statementSignatureVerified"], true);
    assert_eq!(local_verify_json["checkedAuditEntries"], 1);

    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&local_bundle_path).unwrap()).unwrap();
    tampered["subject"][0]["digest"]["merkle_sha512"] = serde_json::Value::String("0".repeat(128));
    let tampered_path = client_a.path().join("tampered-slsa-bundle.json");
    fs::write(&tampered_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let fail_tampered = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            tampered_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify on tampered bundle");
    assert!(
        !fail_tampered.status.success(),
        "expected tampered bundle to fail CLI verification"
    );

    server.stop();
}
