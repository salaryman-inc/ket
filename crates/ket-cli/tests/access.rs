use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, LmsReleaseAttestation};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

fn command(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("private"))
        .env_remove("KET_SIGNING_KEY");
    cmd
}

fn run(root: &Path, args: &[&str], success: bool) -> String {
    let output = command(root).args(args).output().unwrap();
    assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    String::from_utf8(if success {
        output.stdout
    } else {
        output.stderr
    })
    .unwrap()
}

fn ket(root: &Path, args: &[&str]) -> String {
    run(root, args, true)
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def pay():\n    return 1\n").unwrap();
    fs::write(root.join("n.py"), "def tax():\n    return 2\n").unwrap();
    ket(&root, &["init", "--actor", "alice"]);
    tmp
}

#[test]
fn persistence_init_private_key_is_external_and_still_signs() {
    let tmp = workspace();
    let root = tmp.path().join("project");
    let dir = tmp.path().join("private/keys");
    let key = fs::read_dir(dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("human-key.json");
    assert_eq!(read(&key)["schemaVersion"], 1);
    assert!(read(&key)["privateKeyB64"].is_string());
    assert!(!root.join(".ket/human-key.json").exists());
    let cfg = fs::read_to_string(root.join(".ket/config.json")).unwrap();
    assert!(!cfg.contains("privateKey"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(key.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    #[cfg(windows)]
    {
        let acl = Command::new("icacls.exe").arg(&key).output().unwrap();
        let text = String::from_utf8_lossy(&acl.stdout);
        assert!(
            acl.status.success() && !text.contains("(I)") && text.contains("(F)"),
            "{text}"
        );
    }
    fs::write(root.join("m.py"), "def pay():\n    return 4\n").unwrap();
    let original = fs::read(&key).unwrap();
    let mut future = read(&key);
    future["schemaVersion"] = 99.into();
    fs::write(&key, future.to_string()).unwrap();
    assert!(run(&root, &["land"], false).contains("Unsupported schemaVersion"));
    fs::write(&key, original).unwrap();
    assert!(ket(&root, &["land"]).contains("p_1_alice"));
    ket(&root, &["actor", "revoke", "alice"]);
    assert!(ket(&root, &["log"]).contains("signature=verified"));
    assert!(run(&root, &["land"], false).contains("enrolled human"));
    let nested = root.join("inside");
    fs::create_dir(&nested).unwrap();
    let denied = command(&nested)
        .env("KET_HOME", nested.join("keys"))
        .arg("init")
        .output()
        .unwrap();
    assert!(!denied.status.success());
}

#[test]
fn enrollment_policies_and_revocation_are_durable() {
    let tmp = workspace();
    let root = tmp.path().join("project");
    for role in ["agent", "ci", "human"] {
        let id = format!("{role}-1");
        let private = format!("../{id}.key");
        let public = format!("../{id}.pub");
        ket(
            &root,
            &[
                "actor",
                "keygen",
                &id,
                "--key",
                &private,
                "--public-out",
                &public,
            ],
        );
        run(
            &root,
            &[
                "actor",
                "add",
                &id,
                "--role",
                role,
                "--public-key",
                &private,
            ],
            false,
        );
        let add = ["actor", "add", &id, "--role", role, "--public-key", &public];
        ket(&root, &add);
        run(&root, &add, false);
        let actors: Vec<Value> = serde_json::from_str(&ket(&root, &["actor", "list"])).unwrap();
        assert!(actors
            .iter()
            .any(|a| a["actorId"] == id && a["role"] == role));
    }
    ket(
        &root,
        &[
            "policy",
            "set",
            "ci-1",
            "--allow-network-effects",
            "true",
            "--allow-db-effects",
            "false",
            "--require-human-approval",
            "true",
        ],
    );
    ket(
        &root,
        &["policy", "set", "ci-1", "--allowed-nodes", "fn_m_pay"],
    );
    let policy: Value = serde_json::from_str(&ket(&root, &["policy", "show", "ci-1"])).unwrap();
    assert_eq!(policy["ci-1"]["allowNetworkEffects"], true);
    assert_eq!(policy["ci-1"]["allowDbEffects"], false);
    assert_eq!(policy["ci-1"]["requireHumanApproval"], true);
    assert_eq!(policy["ci-1"]["allowedNodes"], json!(["fn_m_pay"]));
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full).unwrap();
    ket(&root, &["actor", "revoke", "ci-1"]);
    let result = ws
        .call_tool("ket_land", &json!({"actorId":"ci-1"}))
        .unwrap();
    assert_eq!(result["reason"], "actor_revoked");
    assert!(!ws.policies.contains_key("ci-1"));
    assert!(ws.keys.get("ci-1").is_some());
    run(
        &root,
        &[
            "actor",
            "add",
            "ci-1",
            "--role",
            "ci",
            "--public-key",
            "../ci-1.pub",
        ],
        false,
    );
}

#[test]
fn certificates_limit_actual_patches_and_survive_daemon_reload() {
    let tmp = workspace();
    let root = tmp.path().join("project");
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full).unwrap();
    ket(
        &root,
        &[
            "actor",
            "keygen",
            "bot",
            "--key",
            "../bot.key",
            "--public-out",
            "../bot.pub",
        ],
    );
    let key: ActorKeyPair = serde_json::from_value(read(&tmp.path().join("bot.key"))).unwrap();
    let issue = [
        "cert",
        "issue",
        "bot",
        "--public-key",
        "../bot.pub",
        "--allowed-modules",
        "m",
        "--allowed-envs",
        "dev",
        "--out",
        "../bot.cert",
    ];
    for ttl in ["0", "86401"] {
        run(&root, &[&issue[..], &["--ttl", ttl]].concat(), false);
    }
    ket(&root, &issue);
    let cert = read(&tmp.path().join("bot.cert"));
    let claims: Value =
        serde_json::from_str(&ket(&root, &["cert", "inspect", "../bot.cert"])).unwrap();
    assert_eq!(claims, cert);
    ket(&root, &["cert", "verify", "../bot.cert"]);
    let mut args = json!({"actorId":"bot","symbol":"pay","module":"m","language":"py","code":"def pay():\n    return 42\n","prepareOnly":true});
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["reason"],
        "certificate_required"
    );
    args["cert"] = cert.clone();
    args["cert"]["scope"]["allowDbEffects"] = json!(true);
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["certDecision"]["kind"],
        "denied_invalid_signature"
    );
    args["cert"] = cert;
    args["targetEnv"] = json!("elsewhere");
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["decision"]["reason"],
        "environment_out_of_scope"
    );
    args["targetEnv"] = json!("dev");
    let mut outside = args.clone();
    outside["symbol"] = json!("tax");
    outside["module"] = json!("n");
    outside["code"] = json!("def tax():\n    return 73\n");
    assert_eq!(
        ws.call_tool("ket_land", &outside).unwrap()["decision"]["reason"],
        "module_out_of_scope"
    );
    ket(
        &root,
        &["policy", "set", "bot", "--require-human-approval", "true"],
    );
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["decision"]["reason"],
        "human_approval_required"
    );
    ket(
        &root,
        &["policy", "set", "bot", "--require-human-approval", "false"],
    );
    let prep = ws.call_tool("ket_land", &args).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(sign_patch(&mut patch, &key).unwrap());
    args["prepareOnly"] = json!(false);
    assert_eq!(ws.call_tool("ket_land", &args).unwrap()["ok"], true);
    args["prepareOnly"] = json!(true);
    args["code"] = json!("def pay():\n    return 43\n");
    args["solve"] = json!(false);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    let mut next: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(sign_patch(&mut next, &key).unwrap());
    args["prepareOnly"] = json!(false);
    assert_eq!(ws.call_tool("ket_land", &args).unwrap()["status"], "queued");
    ket(&root, &["cert", "issue", "bot", "--out", "../next.cert"]);
    let error = ws.call_tool("ket_solve", &json!({})).unwrap_err();
    assert!(error.contains(&next.id) && error.contains("no longer authorized"));
    assert!(run(&root, &["cert", "verify", "../bot.cert"], false).contains("revoked"));
    ket(&root, &["cert", "verify", "../next.cert"]);
    ket(&root, &["actor", "revoke", "bot"]);
    run(&root, &["cert", "verify", "../next.cert"], false);
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["reason"],
        "actor_revoked"
    );
    assert!(ws.repo.pending_patches.is_empty());
    assert_eq!(ws.log.entries.len(), 1);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(!ws.keys.has_private_key("bot"));
}

#[test]
fn persistence_lms_serializes_independent_workspaces_and_burns_failed_output() {
    let tmp = workspace();
    let root = tmp.path().join("project");
    let other = tmp.path().join("second");
    fs::create_dir(&other).unwrap();
    ket(&other, &["init"]);
    let sign = [
        "release",
        "sign",
        ".",
        "--tag",
        "test",
        "--key-file",
        "../shared.json",
        "--pubkey-out",
        "pub.json",
        "--out",
    ];
    let children: Vec<_> = [&root, &other]
        .into_iter()
        .map(|dir| {
            command(dir)
                .args(sign)
                .arg("att.json")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    let mut leaves = [&root, &other].map(|dir| {
        ket(
            dir,
            &["release", "verify", "att.json", "--pubkey", "pub.json"],
        );
        let att: LmsReleaseAttestation =
            serde_json::from_value(read(&dir.join("att.json"))).unwrap();
        att.leaf_index
    });
    leaves.sort_unstable();
    assert_eq!(leaves, [0, 1]);
    assert_eq!(read(&root.join("pub.json")), read(&other.join("pub.json")));
    run(&root, &[&sign[..], &["."]].concat(), false);
    assert_eq!(read(&tmp.path().join("shared.json"))["schemaVersion"], 1);
    assert_eq!(read(&tmp.path().join("shared.json"))["nextLeafIndex"], 3);
    ket(&root, &[&sign[..], &["last.json"]].concat());
    assert_eq!(read(&root.join("last.json"))["leafIndex"], 3);
}

#[test]
fn isolated_key_home_leaves_preexisting_user_keys_and_env_untouched() {
    use ket_daemon::{init_ket_workspace_in, land_human_lens, open_human_lens};

    let existing_home = tempfile::tempdir().unwrap();
    let existing_keys = existing_home.path().join("keys/preserved-checkout");
    fs::create_dir_all(&existing_keys).unwrap();
    let existing_key = existing_keys.join("human-key.json");
    let sentinel = b"{\"actorId\":\"existing-user\",\"sentinel\":true}";
    fs::write(&existing_key, sentinel).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let cli_root = tmp.path().join("cli-project");
    let cli_home = tmp.path().join("cli-home");
    fs::create_dir(&cli_root).unwrap();
    fs::write(cli_root.join("m.py"), "def f():\n    return 1\n").unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&cli_root)
        .env("KET_HOME", &cli_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["init", "--actor", "alice"])
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let inproc_root = tmp.path().join("inproc-project");
    let inproc_home = tmp.path().join("inproc-home");
    let lens = tmp.path().join("lens");
    fs::create_dir(&inproc_root).unwrap();
    fs::write(inproc_root.join("m.py"), "def g():\n    return 1\n").unwrap();
    let (_, key_path, _) =
        init_ket_workspace_in(&inproc_root, "bob", Some(&inproc_home)).unwrap();
    assert!(key_path.starts_with(inproc_home.canonicalize().unwrap()));
    let mut ws = KetWorkspaceServer::new(&inproc_root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&inproc_home);
    open_human_lens(&ws.registry, &ws.repo.graph, &lens, "F0").unwrap();
    fs::write(lens.join("m.py"), "def g():\n    return 2\n").unwrap();
    let (patches, _, _) = land_human_lens(&lens, &mut ws, "bob", "isolated").unwrap();
    assert_eq!(patches.len(), 1);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);

    assert_eq!(fs::read(&existing_key).unwrap(), sentinel);
    assert_eq!(
        fs::read_dir(existing_home.path().join("keys"))
            .unwrap()
            .count(),
        1
    );
}
