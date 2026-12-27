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
    let pull_out = run_ket(
        &[
            "pull",
            proj_b.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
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

    let verify_out = run_ket(
        &[
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ],
        &home_a,
    );
    let verify_json: serde_json::Value = serde_json::from_str(verify_out.trim()).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["auditChainValid"], true);
    assert_eq!(verify_json["checkedAuditEntries"], 1);

    server.stop();
}
