//! Exercise the actual command parser, external keys, checkout and split release.
use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy};
use ket_workspace::init_ket_workspace_in;
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn private_checkout_checkpoint_rebase_and_split_release() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("source");
    let home = tmp.path().join("home");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("a.py"), "def one():\n    return 1\n").unwrap();
    fs::write(root.join("b.py"), "def two():\n    return 2\n").unwrap();
    let (_, _, key) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let admin = "synthetic-cli-test-admin";
    let mut server = KetServerHandle::start(
        KetServerConfig::local(tmp.path().join("service"), "127.0.0.1:0", admin).unwrap(),
    )
    .unwrap();
    let post = |path: &str, body: Value| -> Value {
        ureq::post(format!("{}{path}", server.addr))
            .header("Authorization", format!("Bearer {admin}"))
            .send_json(body)
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    };
    post(
        "/v1/orgs",
        json!({"orgId":"org","displayName":"Example","policy":OrgCapabilityPolicy::new("org",CapabilityPolicy::operator_full())}),
    );
    post("/v1/orgs/org/repos", json!({"repo":"app"}));
    post(
        "/v1/repos/org/app/actors",
        json!({"actorId":"alice","publicKeyB64":key.public_key_b64,"policy":CapabilityPolicy::operator_full()}),
    );
    let token = post(
        "/v1/repos/org/app/tokens",
        json!({"actorId":"alice","canWrite":true}),
    );
    let url = format!("{}/v1/repos/org/app", server.addr);
    let run = |args: &[&str], ok: bool| -> Value {
        let result = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(&root)
            .env("KET_HOME", &home)
            .env("KET_REMOTE_TOKEN", token["token"].as_str().unwrap())
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_ENCRYPTION_KEY")
            .env_remove("KET_REMOTE_CERT")
            .args(["private-lens", "--url", &url])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            ok,
            "{args:?} {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if !ok || result.stdout.is_empty() {
            return Value::Null;
        }
        serde_json::from_slice(&result.stdout).unwrap()
    };
    let draft = tmp.path().join("draft.json");
    fs::write(
        &draft,
        json!({"name":"release","intent":"scratch","changes":[
        {"file":"a.py","code":"def one():\n    return 10\n"},
        {"file":"b.py","code":"def two():\n    return 20\n"}]})
        .to_string(),
    )
    .unwrap();
    let created = run(&["create", draft.to_str().unwrap()], true);
    let scope = created["scope"].as_str().unwrap();
    let view = tmp.path().join("view");
    run(&["checkout", scope, view.to_str().unwrap()], true);
    fs::write(view.join("a.py"), "def one():\n    return 100\n").unwrap();
    run(&["checkpoint", scope, view.to_str().unwrap()], true);
    let revision = run(&["rebase", scope], true);
    run(
        &[
            "integrate",
            scope,
            "--expected",
            created["revision"].as_str().unwrap(),
        ],
        false,
    );
    let result = run(
        &[
            "integrate",
            scope,
            "--expected",
            revision["revision"].as_str().unwrap(),
            "--no-squash",
        ],
        true,
    );
    assert_eq!(result["patchIds"].as_array().unwrap().len(), 2);
    server.stop();
}
