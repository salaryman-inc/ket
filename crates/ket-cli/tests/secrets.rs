//! End-to-end CLI tests for `ket secret` (`set`, `grant`, `revoke`, `audit`, `run`),
//! stdin-only secret ingestion, zero-disk execution, `NeedsRotation` in `ket status`,
//! and zero-key `ket fsck` verification.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn ket_cmd(cwd: &Path, key_home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(cwd)
        .env("KET_HOME", key_home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_ENCRYPTION_KEY");
    cmd
}

fn run_ok(cmd: &mut Command) -> String {
    let out = cmd.output().expect("execute ket CLI");
    assert!(
        out.status.success(),
        "expected success:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn run_with_stdin(cmd: &mut Command, stdin_bytes: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ket CLI");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("wait for ket CLI")
}

fn tree_contains_substring(dir: &Path, needle: &str) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = fs::read(&p) {
                if String::from_utf8_lossy(&bytes).contains(needle) {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn cli_secret_lifecycle_zero_disk_run_honest_revocation_and_zero_key_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("app");
    let alice_home = tmp.path().join("alice-home");
    let bob_dir = tmp.path().join("bob-keys");
    let empty_home = tmp.path().join("zero-key-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&bob_dir).unwrap();
    fs::create_dir_all(&empty_home).unwrap();
    fs::write(
        repo.join("src/app.py"),
        "def ping() -> str:\n    return \"pong\"\n",
    )
    .unwrap();

    run_ok(ket_cmd(&repo, &alice_home).args(["init", "--actor", "alice"]));

    let argv_reject = ket_cmd(&repo, &alice_home)
        .args(["secret", "set", "secrets/prod", "STRIPE_KEY", "should-reject-argv"])
        .output()
        .unwrap();
    assert!(
        !argv_reject.status.success(),
        "ket secret set must never accept secret value via argv"
    );

    let secret_v1 = "super-secret-prod-token-alpha-12345";
    let set_out = run_with_stdin(
        ket_cmd(&repo, &alice_home).args([
            "secret",
            "set",
            "secrets/prod",
            "STRIPE_SECRET_KEY",
            "--type",
            "secret",
            "--required-tracks",
            "prod",
        ]),
        format!("{secret_v1}\n").as_bytes(),
    );
    assert!(
        set_out.status.success(),
        "ket secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    assert!(
        !tree_contains_substring(&repo, secret_v1),
        "plaintext secret must never appear anywhere on disk inside repo or .ket"
    );
    assert!(!repo.join(".env").exists());

    let run_out = run_ok(ket_cmd(&repo, &alice_home).args([
        "secret",
        "run",
        "--track",
        "prod",
        "--",
        "sh",
        "-c",
        "printf '%s' \"$STRIPE_SECRET_KEY\"",
    ]));
    assert_eq!(run_out, secret_v1);
    assert!(
        !tree_contains_substring(&repo, secret_v1),
        "ket secret run must inject strictly in memory with zero disk writes"
    );
    assert!(!repo.join(".env").exists());

    let bob_sign_priv = bob_dir.join("bob-sign.json");
    let bob_sign_pub = bob_dir.join("bob-sign.pub.json");
    let bob_enc_priv = bob_dir.join("bob-enc.json");
    let bob_enc_pub = bob_dir.join("bob-enc.pub.json");

    run_ok(ket_cmd(&repo, &alice_home).args([
        "actor",
        "keygen",
        "bob",
        "--key",
        bob_sign_priv.to_str().unwrap(),
        "--public-out",
        bob_sign_pub.to_str().unwrap(),
    ]));
    run_ok(ket_cmd(&repo, &alice_home).args([
        "actor",
        "add",
        "bob",
        "--role",
        "human",
        "--public-key",
        bob_sign_pub.to_str().unwrap(),
    ]));
    run_ok(ket_cmd(&repo, &alice_home).args([
        "secret",
        "keygen",
        "bob",
        "--signing-key",
        bob_sign_priv.to_str().unwrap(),
        "--key",
        bob_enc_priv.to_str().unwrap(),
        "--public-out",
        bob_enc_pub.to_str().unwrap(),
    ]));

    let bob_before_grant = ket_cmd(&repo, &empty_home)
        .args([
            "secret",
            "run",
            "--track",
            "prod",
            "--encryption-key",
            bob_enc_priv.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "printf '%s' \"$STRIPE_SECRET_KEY\"",
        ])
        .output()
        .unwrap();
    assert!(!bob_before_grant.status.success());

    run_ok(ket_cmd(&repo, &alice_home).args([
        "secret",
        "grant",
        "secrets/prod",
        "bob",
        "--public-encryption-key",
        bob_enc_pub.to_str().unwrap(),
    ]));

    let bob_after_grant = run_ok(ket_cmd(&repo, &empty_home).args([
        "secret",
        "run",
        "--track",
        "prod",
        "--encryption-key",
        bob_enc_priv.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "printf '%s' \"$STRIPE_SECRET_KEY\"",
    ]));
    assert_eq!(bob_after_grant, secret_v1);

    let revoke_out = run_ok(ket_cmd(&repo, &alice_home).args([
        "secret",
        "revoke",
        "secrets/prod",
        "bob",
    ]));
    assert!(revoke_out.contains("DEK_v1 -> DEK_v2"));
    assert!(revoke_out.contains("NeedsRotation"));

    let audit_out = run_ok(ket_cmd(&repo, &empty_home).args(["secret", "audit"]));
    assert!(audit_out.contains("ok=true"));
    assert!(audit_out.contains("NeedsRotation"));
    assert!(audit_out.contains("STRIPE_SECRET_KEY"));

    let status_out = run_ok(ket_cmd(&repo, &empty_home).args(["status"]));
    assert!(
        status_out.contains("NeedsRotation") && status_out.contains("STRIPE_SECRET_KEY"),
        "expected ket status to surface NeedsRotation: {status_out}"
    );

    let bob_after_revoke = ket_cmd(&repo, &empty_home)
        .args([
            "secret",
            "run",
            "--track",
            "prod",
            "--encryption-key",
            bob_enc_priv.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "printf '%s' \"$STRIPE_SECRET_KEY\"",
        ])
        .output()
        .unwrap();
    assert!(!bob_after_revoke.status.success());

    let fsck_out = run_ok(ket_cmd(&repo, &empty_home).args(["fsck"]));
    assert!(fsck_out.contains("OK."), "zero-key fsck failed: {fsck_out}");

    let secret_v2 = "rotated-secret-prod-token-beta-67890";
    let rotate_out = run_with_stdin(
        ket_cmd(&repo, &alice_home).args([
            "secret",
            "set",
            "secrets/prod",
            "STRIPE_SECRET_KEY",
            "--type",
            "secret",
            "--required-tracks",
            "prod",
        ]),
        format!("{secret_v2}\n").as_bytes(),
    );
    assert!(rotate_out.status.success());

    let audit_after_rot = run_ok(ket_cmd(&repo, &empty_home).args(["secret", "audit"]));
    assert!(audit_after_rot.contains("needsRotation=0"));

    let alice_run_v2 = run_ok(ket_cmd(&repo, &alice_home).args([
        "secret",
        "run",
        "--track",
        "prod",
        "--",
        "sh",
        "-c",
        "printf '%s' \"$STRIPE_SECRET_KEY\"",
    ]));
    assert_eq!(alice_run_v2, secret_v2);

    let keyring_path = repo.join(".ket/keyring.json");
    let tampered = fs::read_to_string(&keyring_path)
        .unwrap()
        .replace("secrets/prod", "secrets/tampered");
    fs::write(&keyring_path, tampered).unwrap();
    let bad_fsck = ket_cmd(&repo, &empty_home)
        .args(["fsck"])
        .output()
        .unwrap();
    assert!(
        !bad_fsck.status.success(),
        "zero-key fsck must fail closed on tampered keyring manifest"
    );
}

#[test]
fn cli_recovers_with_sealed_approvals_and_no_original_decapsulation_key() {
    use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair};
    use ket_workspace::workspace::ActorRole;
    use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("keys");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.py"), "x = 1\n").unwrap();
    let (_, _, alice) = init_ket_workspace_in(&repo, "alice", Some(&home)).unwrap();
    let cmd = || ket_cmd(&repo, &home);
    let scope = "secrets/prod";
    let set = run_with_stdin(
        cmd().args(["secret", "set", scope, "FIXTURE"]),
        b"synthetic-value\n",
    );
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    let mut ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)
        .unwrap()
        .with_key_home(home.clone());
    let replacement = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let target = home.join("target.json");
    let private = home.join("replacement.json");
    fs::write(
        &target,
        serde_json::to_vec(&replacement.public_only()).unwrap(),
    )
    .unwrap();
    fs::write(&private, serde_json::to_vec(&replacement).unwrap()).unwrap();
    let mut custodians = Vec::new();
    for actor in ["bob", "carol", "dave"] {
        let signer = ActorKeyPair::generate(actor).unwrap();
        let key = ActorEncryptionKeyPair::generate_bound(&signer).unwrap();
        ws.enroll_actor(&signer.public_only(), ActorRole::Agent)
            .unwrap();
        ws.register_actor_encryption_key(&key.public_only(), Some(&alice))
            .unwrap();
        let signing = home.join(format!("{actor}.sign"));
        let encryption = home.join(format!("{actor}.enc"));
        fs::write(&signing, serde_json::to_vec(&signer).unwrap()).unwrap();
        fs::write(&encryption, serde_json::to_vec(&key).unwrap()).unwrap();
        custodians.push((signing, encryption, home.join(format!("{actor}.approval"))));
    }
    run_ok(cmd().args([
        "secret",
        "configure-recovery",
        scope,
        "--threshold",
        "2",
        "--custodian",
        "bob,carol,dave",
    ]));
    fs::remove_file(ws.default_encryption_key_path(false).unwrap()).unwrap();
    for (signing, encryption, approval) in &custodians[..2] {
        run_ok(
            cmd()
                .args(["secret", "approve-recovery", scope, "--key-file"])
                .arg(signing)
                .arg("--encryption-key")
                .arg(encryption)
                .arg("--target-public-key")
                .arg(&target)
                .arg("--out")
                .arg(approval),
        );
    }
    let mut recover = cmd();
    recover
        .args(["secret", "recover", scope, "--encryption-key"])
        .arg(&private)
        .arg("--approval")
        .arg(&custodians[0].2);
    assert!(!recover.output().unwrap().status.success());
    recover.arg("--approval").arg(&custodians[1].2);
    assert!(run_ok(&mut recover).contains("DEK_v2"));
    assert!(!recover.output().unwrap().status.success());
    let audit = run_ok(cmd().args(["secret", "audit", "--json"]));
    assert!(audit.contains("\"recover\""));
    assert!(!audit.contains("sealedShare"));
    assert!(!tree_contains_substring(&repo, "synthetic-value"));
    run_ok(ket_cmd(&repo, &tmp.path().join("empty")).arg("fsck"));
}
