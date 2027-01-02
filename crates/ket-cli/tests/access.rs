use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, LmsReleaseAttestation};
use ket_workspace::{KetWorkspaceServer, McpProfile};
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
        .env_remove("KET_SIGNING_KEY")
        .env_remove("GITHUB_ACTIONS");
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
        .join("signer-key.json");
    assert_eq!(read(&key)["schemaVersion"], 1);
    assert!(read(&key)["privateKeyB64"].is_string());
    assert!(!root.join(".ket/signer-key.json").exists());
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
    assert!(run(&root, &["land"], false).contains("enrolled principal"));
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
    assert_eq!(policy["ci-1"]["requireApproval"], true);
    assert_eq!(policy["ci-1"]["allowedNodes"], json!(["fn_m_pay"]));
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("private"));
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
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("private"));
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
        "--allowed-tracks",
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
    args["targetTrack"] = json!("elsewhere");
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["decision"]["reason"],
        "track_out_of_scope"
    );
    args["targetTrack"] = json!("dev");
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
        &["policy", "set", "bot", "--require-approval", "true"],
    );
    assert_eq!(
        ws.call_tool("ket_land", &args).unwrap()["decision"]["reason"],
        "approval_required"
    );
    ket(
        &root,
        &["policy", "set", "bot", "--require-approval", "false"],
    );
    let prep = ws.call_tool("ket_land", &args).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(sign_patch(&mut patch, &key).unwrap());
    args["prepareOnly"] = json!(false);
    let landed = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    args["prepareOnly"] = json!(true);
    args["code"] = json!("def pay():\n    return 43\n");
    args["solve"] = json!(false);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    let mut next: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(sign_patch(&mut next, &key).unwrap());
    args["prepareOnly"] = json!(false);
    assert_eq!(ws.call_tool("ket_land", &args).unwrap()["status"], "queued");
    ket(&root, &["cert", "issue", "bot", "--out", "../next.cert"]);
    let alice_key = ws.local_signer().unwrap();
    let solve_prep = ws
        .call_tool(
            "ket_solve",
            &json!({"actorId": alice_key.actor_id, "prepareOnly": true}),
        )
        .unwrap();
    let solve_payload = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        solve_prep["canonicalPayloadB64"].as_str().unwrap(),
    )
    .unwrap();
    let solve_sig = alice_key.sign_bytes(&solve_payload).unwrap();
    let solve_res = ws
        .call_tool(
            "ket_solve",
            &json!({
                "actorId": alice_key.actor_id,
                "nonce": solve_prep["nonce"],
                "timestamp": solve_prep["timestamp"],
                "signature": solve_sig,
            }),
        )
        .unwrap();
    assert!(solve_res["report"]["advancedPatchIds"]
        .as_array()
        .unwrap()
        .is_empty());
    let quarantined = solve_res["quarantinedPatches"].as_array().unwrap();
    assert_eq!(quarantined.len(), 1, "{solve_res}");
    assert_eq!(quarantined[0]["patchId"], next.id);
    assert!(quarantined[0]["reason"]
        .as_str()
        .unwrap()
        .contains("no longer authorized"));
    assert!(ws.repo.pending_patches.is_empty());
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
        "--init",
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
    use ket_workspace::{init_ket_workspace_in, land_human_lens, open_human_lens};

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

#[test]
fn interrupted_init_recovery_refuses_mismatch_and_preserves_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("private");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def price():\n    return 1\n").unwrap();

    ket(&root, &["init", "--actor", "alice"]);
    let key_file = fs::read_dir(home.join("keys"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("signer-key.json");
    let key_bytes = fs::read(&key_file).unwrap();

    fs::remove_dir_all(root.join(".ket")).unwrap();

    let blocked = run(&root, &["init", "--actor", "alice"], false);
    assert!(
        blocked.contains("--recover-key") && blocked.contains("--new-identity"),
        "{blocked}"
    );
    assert!(!root.join(".ket/config.json").exists());
    assert_eq!(fs::read(&key_file).unwrap(), key_bytes);

    let key_str = key_file.to_str().unwrap();
    let mismatch = run(
        &root,
        &["init", "--recover-key", key_str, "--actor", "bob"],
        false,
    );
    assert!(mismatch.contains("Identity mismatch"), "{mismatch}");
    assert!(!root.join(".ket/config.json").exists());
    assert_eq!(fs::read(&key_file).unwrap(), key_bytes);

    let recovered = ket(
        &root,
        &["init", "--recover-key", key_str, "--actor", "alice"],
    );
    assert!(recovered.contains("actorId: alice"), "{recovered}");
    assert_eq!(fs::read(&key_file).unwrap(), key_bytes);

    fs::write(root.join("m.py"), "def price():\n    return 5\n").unwrap();
    assert!(ket(&root, &["land"]).contains("p_1_alice"));
}

#[test]
fn moved_checkout_path_reuse_and_legacy_reconnect_preserve_both_identities() {
    let tmp = tempfile::tempdir().unwrap();
    let original = tmp.path().join("project");
    let moved = tmp.path().join("project-moved");
    let home = tmp.path().join("private");
    fs::create_dir(&original).unwrap();
    fs::write(original.join("m.py"), "def pay():\n    return 1\n").unwrap();

    ket(&original, &["init", "--actor", "alice"]);
    let alice_key = fs::read_dir(home.join("keys"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("signer-key.json");
    let alice_bytes = fs::read(&alice_key).unwrap();

    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    fs::write(original.join("n.py"), "def tax():\n    return 2\n").unwrap();

    let reused_err = run(&original, &["init", "--actor", "bob"], false);
    assert!(
        reused_err.contains("--new-identity")
            && reused_err.contains("reconnect-key")
            && reused_err.contains("alice"),
        "{reused_err}"
    );
    assert_eq!(fs::read(&alice_key).unwrap(), alice_bytes);
    assert!(!original.join(".ket/config.json").exists());

    ket(&original, &["init", "--new-identity", "--actor", "bob"]);
    assert_eq!(fs::read(&alice_key).unwrap(), alice_bytes);
    assert_eq!(fs::read_dir(home.join("keys")).unwrap().count(), 2);

    fs::write(original.join("n.py"), "def tax():\n    return 9\n").unwrap();
    assert!(ket(&original, &["land"]).contains("p_1_bob"));

    fs::write(moved.join("m.py"), "def pay():\n    return 7\n").unwrap();
    assert!(ket(&moved, &["land"]).contains("p_1_alice"));

    let moved_cfg_path = moved.join(".ket/config.json");
    let mut cfg = read(&moved_cfg_path);
    cfg.as_object_mut().unwrap().remove("keyId");
    fs::write(&moved_cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    fs::write(moved.join("m.py"), "def pay():\n    return 8\n").unwrap();
    let missing_err = run(&moved, &["land"], false);
    assert!(missing_err.contains("reconnect-key"), "{missing_err}");

    let bob_key = fs::read_dir(home.join("keys"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("signer-key.json"))
        .find(|p| p != &alice_key && p.exists())
        .unwrap();
    assert_eq!(fs::read_dir(home.join("keys")).unwrap().count(), 2);
    let wrong_key = run(
        &moved,
        &["actor", "reconnect-key", "--key", bob_key.to_str().unwrap()],
        false,
    );
    assert!(wrong_key.contains("enrolled principal"), "{wrong_key}");

    let reconnected = ket(&moved, &["actor", "reconnect-key"]);
    assert!(reconnected.contains("alice"), "{reconnected}");
    assert_eq!(fs::read(&alice_key).unwrap(), alice_bytes);
    assert!(ket(&moved, &["land"]).contains("p_2_alice"));
}

#[test]
fn delegated_agent_lens_sync_subdelegation_and_legacy_store_compat() {
    let tmp = workspace();
    let root = tmp.path().join("project");

    ket(
        &root,
        &[
            "actor",
            "keygen",
            "ops-agent",
            "--key",
            "../ops-agent.key",
            "--public-out",
            "../ops-agent.pub",
        ],
    );
    ket(
        &root,
        &[
            "actor",
            "add",
            "ops-agent",
            "--role",
            "agent",
            "--public-key",
            "../ops-agent.pub",
        ],
    );

    let ops_key = tmp.path().join("ops-agent.key");
    fs::write(root.join("m.py"), "def pay():\n    return 11\n").unwrap();
    let land_out = command(&root)
        .env("KET_SIGNING_KEY", &ops_key)
        .args(["land", "-m", "agent local lens edit"])
        .output()
        .unwrap();
    assert!(
        land_out.status.success(),
        "agent local lens land failed: {land_out:?}"
    );
    assert!(String::from_utf8_lossy(&land_out.stdout).contains("p_1_ops-agent"));

    let remote = tmp.path().join("remote.ket");
    let push_denied = command(&root)
        .env("KET_SIGNING_KEY", &ops_key)
        .args(["push", ".", remote.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!push_denied.status.success());
    assert!(String::from_utf8_lossy(&push_denied.stderr).contains("canSyncRemote"));

    ket(
        &root,
        &["policy", "set", "ops-agent", "--can-sync-remote", "true"],
    );
    let push_ok = command(&root)
        .env("KET_SIGNING_KEY", &ops_key)
        .args(["push", ".", remote.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        push_ok.status.success(),
        "delegated agent push failed: {push_ok:?}"
    );

    ket(
        &root,
        &[
            "actor",
            "keygen",
            "orchestrator",
            "--key",
            "../orchestrator.key",
            "--public-out",
            "../orchestrator.pub",
        ],
    );
    ket(
        &root,
        &[
            "cert",
            "issue",
            "orchestrator",
            "--public-key",
            "../orchestrator.pub",
            "--out",
            "../orchestrator.cert",
            "--ttl",
            "1200",
            "--allowed-modules",
            "m",
            "--allowed-tracks",
            "dev",
            "--can-issue-certs",
        ],
    );
    ket(
        &root,
        &[
            "actor",
            "keygen",
            "worker-1",
            "--key",
            "../worker-1.key",
            "--public-out",
            "../worker-1.pub",
        ],
    );

    run(
        &root,
        &[
            "cert",
            "issue",
            "worker-1",
            "--public-key",
            "../worker-1.pub",
            "--out",
            "../worker-1.cert",
            "--issuer-key",
            "../orchestrator.key",
            "--issuer-cert",
            "../orchestrator.cert",
            "--ttl",
            "2400",
            "--allowed-modules",
            "m",
            "--allowed-tracks",
            "dev",
        ],
        false,
    );
    run(
        &root,
        &[
            "cert",
            "issue",
            "worker-1",
            "--public-key",
            "../worker-1.pub",
            "--out",
            "../worker-1.cert",
            "--issuer-key",
            "../orchestrator.key",
            "--issuer-cert",
            "../orchestrator.cert",
            "--ttl",
            "600",
            "--allowed-modules",
            "n",
            "--allowed-tracks",
            "dev",
        ],
        false,
    );
    run(
        &root,
        &[
            "cert",
            "issue",
            "worker-1",
            "--public-key",
            "../worker-1.pub",
            "--out",
            "../worker-1.cert",
            "--issuer-key",
            "../orchestrator.key",
            "--issuer-cert",
            "../orchestrator.cert",
            "--ttl",
            "600",
            "--allowed-modules",
            "m",
            "--allowed-tracks",
            "dev",
            "--allow-network-effects",
        ],
        false,
    );

    ket(
        &root,
        &[
            "cert",
            "issue",
            "worker-1",
            "--public-key",
            "../worker-1.pub",
            "--out",
            "../worker-1.cert",
            "--issuer-key",
            "../orchestrator.key",
            "--issuer-cert",
            "../orchestrator.cert",
            "--ttl",
            "600",
            "--allowed-modules",
            "m",
            "--allowed-tracks",
            "dev",
        ],
    );
    ket(&root, &["cert", "verify", "../worker-1.cert"]);

    let worker_key: ActorKeyPair =
        serde_json::from_value(read(&tmp.path().join("worker-1.key"))).unwrap();
    let worker_cert = read(&tmp.path().join("worker-1.cert"));
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(tmp.path().join("private"));
    let mut req = json!({
        "actorId": "worker-1",
        "cert": worker_cert,
        "symbol": "pay",
        "module": "m",
        "language": "py",
        "code": "def pay():\n    return 55\n",
        "prepareOnly": true
    });
    let prep = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    req["clientSignature"] = json!(sign_patch(&mut patch, &worker_key).unwrap());
    req["prepareOnly"] = json!(false);
    assert_eq!(ws.call_tool("ket_land", &req).unwrap()["ok"], true);
    drop(ws);

    ket(&root, &["actor", "revoke", "orchestrator"]);
    run(&root, &["cert", "verify", "../worker-1.cert"], false);

    ket(&root, &["track", "set-approval", "prod", "false"]);
    ket(&root, &["fsck"]);
    ket(&root, &["track", "set-approval", "prod", "true"]);

    let bucket_dir = fs::read_dir(tmp.path().join("private/keys"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::rename(
        bucket_dir.join("signer-key.json"),
        bucket_dir.join("human-key.json"),
    )
    .unwrap();
    let _ = fs::remove_file(bucket_dir.join("trust-anchor.key"));
    let cfg_path = root.join(".ket/config.json");
    let mut legacy_cfg = read(&cfg_path);
    legacy_cfg.as_object_mut().unwrap().remove("policyModelVersion");
    legacy_cfg.as_object_mut().unwrap().remove("trustAnchorMac");
    legacy_cfg["policies"]["alice"] = json!({
        "allowedNodes": ["*"],
        "allowNewNetworkEffect": true,
        "allowNewDbEffect": true,
        "protectedWitnesses": []
    });
    legacy_cfg["access"]["requireHumanApproval"] = json!(["ops-agent"]);
    legacy_cfg["access"]
        .as_object_mut()
        .unwrap()
        .remove("requireApproval");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&legacy_cfg).unwrap()).unwrap();

    ket(&root, &["fsck"]);
    ket(&root, &["sync"]);
    fs::write(root.join("m.py"), "def pay():\n    return 99\n").unwrap();
    assert!(ket(&root, &["land", "-m", "legacy key still signs"]).contains("alice"));
    let legacy_policy: Value =
        serde_json::from_str(&ket(&root, &["policy", "show", "ops-agent"])).unwrap();
    assert_eq!(legacy_policy["ops-agent"]["requireApproval"], true);
}
