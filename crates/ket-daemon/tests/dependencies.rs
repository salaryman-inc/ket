#![cfg(unix)]
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_daemon::{sign_rpc_action, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn daemon_requires_capability_and_proof_before_running_a_proposed_install() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("home");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("package.json"), "{}").unwrap();
    fs::write(root.join("app.py"), "def run(): return 1\n").unwrap();
    let (_, _, key) = ket_daemon::init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let file = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    cfg["deps"] = json!({"commands":{"npm":["/bin/sh","-c","mkdir node_modules && cp package.json node_modules/installed"]},"autoUpdateOnCheck":true});
    fs::write(file, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let agent = ActorKeyPair::generate("agent").unwrap();
    ws.register_public_key_agent("agent", &agent.public_key_b64, CapabilityPolicy::default());
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
    let mut args = json!({"actorId":"agent","file":"package.json","code":"{\"name\":\"new\"}"});
    let denied = ws.call_tool("ket_check", &args).unwrap();
    assert!(
        denied.to_string().contains("allowNewNetworkEffect"),
        "{denied}"
    );
    args["actorId"] = json!("alice");
    let unsigned = ws.call_tool("ket_check", &args).unwrap();
    assert!(unsigned.to_string().contains("depsSignature"), "{unsigned}");
    assert!(!root.join(".ket/deps").exists());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sig = sign_rpc_action(
        "ket_check_deps",
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        &key,
        &args,
        "install-1",
        now,
    )
    .unwrap();
    args["timestamp"] = json!(now);
    args["nonce"] = json!("install-1");
    args["depsSignature"] = json!(sig);
    let verified = ws.call_tool("ket_check", &args).unwrap();
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(fs::read_to_string(root.join("package.json")).unwrap(), "{}");
    let installed = fs::read_dir(root.join(".ket/deps"))
        .unwrap()
        .flatten()
        .find(|e| e.path().is_dir())
        .unwrap();
    assert_eq!(
        fs::read_to_string(installed.path().join("node_modules/installed")).unwrap(),
        args["code"]
    );
}
